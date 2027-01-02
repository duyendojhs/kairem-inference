//! CLI entrypoint for `kairem-gateway`, the multi-dialect fail-closed AI inference gateway.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;

use kairem_gateway::routing::GatewayRouter;
use kairem_gateway::server::{
    FailClosedUpstreamClient, GatewayHttpServer, GatewayRuntime, GatewayServerConfig,
};
use kairem_profiles::CompiledPolicy;
use kairem_registry::ModelRegistry;
use kairem_router::{PrefixAffinityKey, Router, RouterHandle, RoutingSnapshot, prefix_fingerprint};
use kairem_security::Zeroizing;
use kairem_security::auth::Authenticator;
use kairem_storage::lua::InMemoryQuotaStore;
use kairem_storage::outbox::InMemorySettlementOutbox;
use tokio::sync::watch;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let mut raw_args = std::env::args();
    let _program = raw_args.next();
    let args: Vec<String> = raw_args.collect();

    match args.as_slice() {
        [flag] if flag == "--version" || flag == "-V" => {
            println!("kairem-gateway {VERSION}");
            ExitCode::SUCCESS
        }
        [flag] if flag == "--help" || flag == "-h" => {
            print_usage();
            ExitCode::SUCCESS
        }
        [flag] if flag == "--check-config" => match GatewayServerConfig::from_env() {
            Ok(cfg) => {
                println!("{}", cfg.redacted_summary());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("kairem-gateway config error: {err}");
                ExitCode::FAILURE
            }
        },
        [] => run_gateway(),
        _ => {
            eprintln!("usage: kairem-gateway [--check-config | --version | --help]");
            ExitCode::from(2)
        }
    }
}

fn print_usage() {
    println!(
        "kairem-gateway {VERSION}\n\
usage: kairem-gateway [--check-config | --version | --help]\n\
\n\
Environment variables:\n\
  KAIREM_GATEWAY_BIND_ADDR           HTTP listen address (default: 127.0.0.1:8080)\n\
  KAIREM_TUNNEL_BIND_ADDR            Optional mTLS WSS tunnel listen address (disabled when unset)\n\
  REDIS_URL / KAIREM_REDIS_URL       Required Redis 7 connection URL\n\
  DATABASE_URL / KAIREM_DATABASE_URL Required PostgreSQL 16 connection URL\n\
  KAIREM_API_KEY_HMAC_SECRET         Optional 64-char hex (or secret) HMAC pepper for API keys\n\
  KAIREM_RECONCILE_INTERVAL_MS       Outbox reconciliation interval ms (default: 15000, min: 10)\n\
  KAIREM_MAX_HEADER_BYTES            Max HTTP request header bytes (default: 65536)\n\
  KAIREM_MAX_BODY_BYTES              Max HTTP request body bytes (default: 4194304)\n\
  KAIREM_TLS_HANDSHAKE_TIMEOUT_MS    Tunnel mTLS handshake timeout ms (default: 5000)\n\
  KAIREM_SHUTDOWN_TIMEOUT_MS         Graceful shutdown drain timeout ms (default: 5000)\n\
  KAIREM_WRITE_TIMEOUT_MS            Response write/shutdown timeout ms (default: 30000)\n\
  KAIREM_MAX_CONCURRENT_CONNECTIONS  Max concurrent client connections (default: 1024)\n\
\n\
Note: Standalone CLI startup boots with a fail-closed in-memory/stub runtime until\n\
live storage and upstream provider drivers are wired into GatewayRuntime."
    );
}

fn generate_csprng_key() -> Result<Zeroizing<[u8; 32]>, &'static str> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut key = Zeroizing::new([0u8; 32]);
    provider
        .secure_random
        .fill(key.as_mut())
        .map_err(|_| "system CSPRNG failed to generate 32-byte key")?;
    if *key == [0u8; 32] {
        return Err("system CSPRNG returned all-zero key material");
    }
    Ok(key)
}

fn decode_hex_32(hex: &str) -> Option<Zeroizing<[u8; 32]>> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (idx, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn load_auth_pepper() -> Result<Zeroizing<[u8; 32]>, &'static str> {
    match std::env::var("KAIREM_API_KEY_HMAC_SECRET") {
        Ok(raw) => {
            let trimmed = Zeroizing::new(raw.trim().to_owned());
            if trimmed.is_empty() {
                return Err("KAIREM_API_KEY_HMAC_SECRET must not be empty");
            }
            let key = if let Some(decoded) = decode_hex_32(&trimmed) {
                decoded
            } else {
                // Derive a fixed 32-byte HMAC-SHA256 key when a non-hex secret string is supplied.
                let domain_key = PrefixAffinityKey::new(*b"kairem.gateway.auth.pepper.v1\0\0\0");
                Zeroizing::new(prefix_fingerprint(
                    &domain_key,
                    *b"kairem-gateway01",
                    trimmed.as_bytes(),
                ))
            };
            if *key == [0u8; 32] {
                return Err("KAIREM_API_KEY_HMAC_SECRET must not be all zeros");
            }
            Ok(key)
        }
        Err(_) => generate_csprng_key(),
    }
}

fn run_gateway() -> ExitCode {
    let cfg = match GatewayServerConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("kairem-gateway config error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let auth_pepper = match load_auth_pepper() {
        Ok(pepper) => pepper,
        Err(err) => {
            eprintln!("kairem-gateway auth key error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let affinity_key_bytes = match generate_csprng_key() {
        Ok(key) => key,
        Err(err) => {
            eprintln!("kairem-gateway affinity key error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let auth = match Authenticator::new(auth_pepper, std::iter::empty()) {
        Ok(auth) => Arc::new(auth),
        Err(err) => {
            eprintln!("kairem-gateway auth initialization error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let policy = match CompiledPolicy::compile_rules(Vec::new()) {
        Ok(policy) => policy,
        Err(err) => {
            eprintln!("kairem-gateway policy initialization error: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Standalone binary boots with a fail-closed in-memory/stub runtime (empty auth registry,
    // empty model policy, FailClosedUpstreamClient) until live storage/upstream drivers are wired.
    // KAIREM_TUNNEL_BIND_ADDR is optional and validated in config; mTLS tunnel listener requires
    // TLS server certificates wired via `spawn_tunnel_listener`.
    eprintln!(
        "kairem-gateway starting in fail-closed stub runtime ({})",
        cfg.redacted_summary()
    );

    let outbox = Arc::new(InMemorySettlementOutbox::new());
    let store = InMemoryQuotaStore::new();
    let router = Router::new(
        RouterHandle::new(RoutingSnapshot::new(policy, ModelRegistry::new())),
        store,
    )
    .with_settlement_outbox(Arc::clone(&outbox));
    let gateway_router = GatewayRouter::new(router, PrefixAffinityKey::new(*affinity_key_bytes));

    let runtime = Arc::new(
        GatewayRuntime::new(
            cfg,
            gateway_router,
            auth,
            Arc::new(FailClosedUpstreamClient),
        )
        .with_outbox(outbox),
    );

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            eprintln!("kairem-gateway runtime initialization failed");
            return ExitCode::FAILURE;
        }
    };

    // Keep the watch sender alive for the lifetime of the server loop; avoids pulling
    // signal-hook-registry outside the locked workspace dependency set.
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);

    rt.block_on(async move {
        let server = match GatewayHttpServer::bind(runtime).await {
            Ok(server) => server,
            Err(err) => {
                eprintln!("kairem-gateway startup error: {err}");
                return ExitCode::FAILURE;
            }
        };
        match server.serve(shutdown_rx).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("kairem-gateway terminated with error: {err}");
                ExitCode::FAILURE
            }
        }
    })
}
