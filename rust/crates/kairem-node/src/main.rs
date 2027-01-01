//! CLI entrypoint for `kairem-node`, the outbound-only local inference tunnel agent.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use kairem_node::config::NodeConfig;
use kairem_node::tunnel_client::{NodeExitReason, NodeTunnelClient};
use tokio::sync::watch;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let mut raw_args = std::env::args();
    let _program = raw_args.next();
    let args: Vec<String> = raw_args.collect();
    match args.as_slice() {
        [flag] if flag == "--version" || flag == "-V" => {
            println!("kairem-node {VERSION}");
            ExitCode::SUCCESS
        }
        [flag] if flag == "--check-config" => match NodeConfig::from_env() {
            Ok(cfg) => {
                println!(
                    "kairem-node config ok: gateway={} backends={} models={} max_concurrent_streams={}",
                    cfg.gateway().url(),
                    cfg.backends().len(),
                    cfg.models().len(),
                    cfg.max_concurrent_streams()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("kairem-node config error: {err}");
                ExitCode::FAILURE
            }
        },
        [] => run_agent(),
        _ => {
            eprintln!("usage: kairem-node [--version | --check-config]");
            ExitCode::from(2)
        }
    }
}

fn run_agent() -> ExitCode {
    let cfg = match NodeConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("kairem-node config error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let client = match NodeTunnelClient::new(cfg) {
        Ok(client) => client,
        Err(err) => {
            eprintln!("kairem-node startup error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            eprintln!("kairem-node runtime initialization failed");
            return ExitCode::FAILURE;
        }
    };

    // Keep the watch sender alive for the lifetime of the agent loop; avoids pulling
    // signal-hook-registry outside the locked workspace dependency set.
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);

    runtime.block_on(async move {
        match client.run_with_reconnect(shutdown_rx).await {
            Ok(NodeExitReason::Shutdown) => ExitCode::SUCCESS,
            Ok(NodeExitReason::Revoked { reason }) => {
                eprintln!("kairem-node revoked by gateway: {reason}");
                ExitCode::FAILURE
            }
            Ok(NodeExitReason::AuthRejected) => {
                eprintln!("kairem-node authentication rejected by gateway");
                ExitCode::FAILURE
            }
            Ok(NodeExitReason::Fatal(msg)) => {
                eprintln!("kairem-node fatal error: {msg}");
                ExitCode::FAILURE
            }
            Err(err) => {
                eprintln!("kairem-node terminated with error: {err}");
                ExitCode::FAILURE
            }
        }
    })
}
