//! Offline deterministic Rust differential parity oracle and I-19 benchmark CLI
//! (ADR-002, ADR-004, ADR-012, I-01, I-02, I-05, I-06, I-07, I-09, I-12, I-17, I-18, I-19).
//!
//! Subcommands:
//! - `oracle_harness parity-ir`
//! - `oracle_harness parity-stream`
//! - `oracle_harness parity-router`
//! - `oracle_harness parity-errors`
//! - `oracle_harness bench <B1|B2|B3|B4> <samples>`

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use kairem_gateway::pipeline::{GatewayRoute, ProtocolError, StreamTranslator, translate_request};
use kairem_gateway::routing::GatewayRouteError;
use kairem_ir::{CodecError, Dialect, Route};
use kairem_profiles::{
    CircuitBreakerPolicy, CompiledPolicy, HardBudgetCap, RetryPolicy, RoutingRule, SpendMode,
};
use kairem_registry::{
    Capabilities, CostTier, EndpointQuota, ModelEndpoint, ModelPricing, ModelRegistry,
    RequiredCapabilities,
};
use kairem_router::{
    OperatorAlert, RouteRequest, Router, RouterHandle, RoutingSnapshot, UpstreamOutcome,
};
use kairem_sse::{FrameTap, SseDecoder};
use kairem_storage::lua::{InMemoryQuotaStore, QuotaStore};
use kairem_storage::redis::TenantNamespace;
use serde::{Deserialize, Serialize};

const FIXED_TENANT_ID: [u8; 16] = [0xAA; 16];
const FIXED_NOW_MS: u64 = 1_700_000_000_000;
const FIXED_JITTER_SEED: u64 = 42;
const CANONICAL_MODEL: &str = "gpt-4o";
const B1_BATCH_REPEATS: usize = 64;
const B2_STREAM_CHUNK_SIZE: usize = 7;

fn read_stdin_bytes() -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    io::stdin()
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read stdin: {err}"))?;
    Ok(buf)
}

fn write_stdout_bytes(bytes: &[u8]) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(bytes)
        .map_err(|err| format!("failed to write stdout: {err}"))?;
    stdout
        .flush()
        .map_err(|err| format!("failed to flush stdout: {err}"))
}

fn write_json_stdout<T: Serialize>(value: &T) -> Result<(), String> {
    let mut encoded = serde_json::to_vec(value)
        .map_err(|err| format!("failed to serialize JSON output: {err}"))?;
    encoded.push(b'\n');
    write_stdout_bytes(&encoded)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = decode_hex_nibble(pair[0])?;
        let lo = decode_hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn map_protocol_error_kind(err: &ProtocolError) -> &'static str {
    match err {
        ProtocolError::Codec(CodecError::InvalidJson(_)) => "invalid_json",
        ProtocolError::Codec(CodecError::MissingField(_) | CodecError::InvalidUtf8) => {
            "invalid_request"
        }
        ProtocolError::Codec(CodecError::UnsupportedFeature(_)) | ProtocolError::Sse(_) => {
            "protocol_error"
        }
    }
}

#[derive(Serialize)]
struct ErrorKindOut {
    ok: bool,
    error_kind: &'static str,
}

fn write_error_kind(error_kind: &'static str) -> Result<(), String> {
    write_json_stdout(&ErrorKindOut {
        ok: false,
        error_kind,
    })
}

// ---------------------------------------------------------------------------
// A.1: parity-ir
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ParityIrInput {
    ingress: String,
    egress: String,
    profile_rewrite: bool,
    content_middleware: bool,
    stream_rewrite: bool,
    payload: String,
}

#[derive(Serialize)]
struct ParityIrOkOut {
    ok: bool,
    fast_path: bool,
    output: String,
}

fn run_parity_ir() -> Result<(), String> {
    let raw = read_stdin_bytes()?;
    let Ok(input) = serde_json::from_slice::<ParityIrInput>(&raw) else {
        return write_error_kind("invalid_json");
    };

    let Some(ingress) = Dialect::from_name(&input.ingress) else {
        return write_error_kind("unsupported_dialect");
    };
    let Some(egress) = Dialect::from_name(&input.egress) else {
        return write_error_kind("unsupported_dialect");
    };

    let ir_route = Route {
        ingress: input.ingress.as_str(),
        egress: input.egress.as_str(),
        profile_rewrite: input.profile_rewrite,
        content_middleware: input.content_middleware,
        stream_rewrite: input.stream_rewrite,
    };
    let gw_route = GatewayRoute {
        ingress,
        egress,
        profile_rewrite: input.profile_rewrite,
        content_middleware: input.content_middleware,
        stream_rewrite: input.stream_rewrite,
    };

    let payload_bytes = input.payload.as_bytes();
    let fast_path = ir_route.passthrough(payload_bytes).is_some();

    match translate_request(&gw_route, payload_bytes) {
        Ok(translated) => {
            let Ok(output) = String::from_utf8(translated.into_owned()) else {
                return write_error_kind("protocol_error");
            };
            write_json_stdout(&ParityIrOkOut {
                ok: true,
                fast_path,
                output,
            })
        }
        Err(err) => write_error_kind(map_protocol_error_kind(&err)),
    }
}

// ---------------------------------------------------------------------------
// A.2: parity-stream
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ParityStreamInput {
    ingress: String,
    egress: String,
    chunk_size: usize,
    wire_hex: String,
}

#[derive(Serialize)]
struct ParityStreamOkOut {
    ok: bool,
    wire_hex: String,
}

fn run_parity_stream() -> Result<(), String> {
    let raw = read_stdin_bytes()?;
    let Ok(input) = serde_json::from_slice::<ParityStreamInput>(&raw) else {
        return write_error_kind("invalid_json");
    };

    let Some(ingress) = Dialect::from_name(&input.ingress) else {
        return write_error_kind("unsupported_dialect");
    };
    let Some(egress) = Dialect::from_name(&input.egress) else {
        return write_error_kind("unsupported_dialect");
    };

    let Some(wire) = decode_hex(&input.wire_hex) else {
        return write_error_kind("invalid_request");
    };

    let chunk_size = input.chunk_size.max(1);
    let mut translator = StreamTranslator::new(GatewayRoute::direct(ingress, egress));
    let mut out = Vec::new();

    for chunk in wire.chunks(chunk_size) {
        match translator.feed(chunk) {
            Ok(bytes) => out.extend_from_slice(&bytes),
            Err(err) => return write_error_kind(map_protocol_error_kind(&err)),
        }
    }
    match translator.finish() {
        Ok(tail) => out.extend_from_slice(&tail),
        Err(err) => return write_error_kind(map_protocol_error_kind(&err)),
    }

    write_json_stdout(&ParityStreamOkOut {
        ok: true,
        wire_hex: encode_hex(&out),
    })
}

// ---------------------------------------------------------------------------
// A.3: parity-router
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RequiredCapsInput {
    tools: bool,
    vision: bool,
    structured_json: bool,
    min_context_tokens: u32,
}

#[derive(Deserialize)]
struct EndpointInput {
    provider_id: String,
    key_id: String,
    cost_tier: String,
    weight: u32,
    tools: bool,
    vision: bool,
    structured_json: bool,
    max_context_tokens: u32,
    input_micro_usd_per_1k: u64,
    output_micro_usd_per_1k: u64,
    rpm: u64,
    tpm: u64,
    rpd: u64,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum OutcomeInput {
    Success {
        actual_prompt_tokens: u64,
        actual_output_tokens: u64,
    },
    Failed {
        status: u16,
        #[serde(default)]
        first_byte_emitted: bool,
        #[serde(default)]
        actual_prompt_tokens: u64,
        #[serde(default)]
        actual_output_tokens: u64,
    },
}

#[derive(Deserialize)]
struct ParityRouterInput {
    spend_mode: String,
    #[serde(default)]
    hard_budget_cap: Option<u64>,
    max_attempts: u8,
    failure_threshold: u32,
    cooldown_ms: u64,
    required: RequiredCapsInput,
    estimated_prompt_tokens: u64,
    max_output_tokens: u64,
    endpoints: Vec<EndpointInput>,
    #[serde(default)]
    warmup_calls: usize,
    #[serde(default)]
    outcomes: Vec<OutcomeInput>,
    #[serde(default)]
    preferred_providers: Vec<String>,
    #[serde(default)]
    store_unavailable: bool,
}

#[derive(Serialize)]
struct ParityRouterOkOut {
    ok: bool,
    provider_id: String,
    key_id: String,
    cost_tier: &'static str,
    attempts: u8,
    reserved_micro_usd: u64,
    actual_micro_usd: u64,
    refunded_micro_usd: u64,
    spent_micro_usd: u64,
    alerts: Vec<String>,
}

#[derive(Serialize)]
struct ParityRouterErrOut {
    ok: bool,
    status: u16,
    error: &'static str,
    spent_micro_usd: u64,
    alerts: Vec<String>,
}

fn parse_spend_mode(raw: &str) -> Option<SpendMode> {
    match raw {
        "strict-free" | "strict_free" => Some(SpendMode::StrictFree),
        "free-then-paid" | "free_then_paid" => Some(SpendMode::FreeThenPaid),
        "paid-only" | "paid_only" => Some(SpendMode::PaidOnly),
        _ => None,
    }
}

fn parse_cost_tier(raw: &str) -> Option<CostTier> {
    match raw {
        "free" | "tier1-free" => Some(CostTier::Tier1Free),
        "paid" | "tier2-paid" => Some(CostTier::Tier2Paid),
        _ => None,
    }
}

const fn cost_tier_label(tier: CostTier) -> &'static str {
    match tier {
        CostTier::Tier1Free => "free",
        CostTier::Tier2Paid => "paid",
    }
}

const fn gateway_error_variant(err: &GatewayRouteError) -> &'static str {
    match err {
        GatewayRouteError::Unauthorized => "Unauthorized",
        GatewayRouteError::UnknownModel => "UnknownModel",
        GatewayRouteError::BudgetExceeded => "BudgetExceeded",
        GatewayRouteError::BudgetCapUnset => "BudgetCapUnset",
        GatewayRouteError::BudgetStoreUnavailable => "BudgetStoreUnavailable",
        GatewayRouteError::NoEligibleCandidate => "NoEligibleCandidate",
        GatewayRouteError::RetriesExhausted { .. } => "RetriesExhausted",
        GatewayRouteError::UpstreamFailedAfterFirstByte { .. } => "UpstreamFailedAfterFirstByte",
        GatewayRouteError::UpstreamNonRetryable { .. } => "UpstreamNonRetryable",
        GatewayRouteError::SettlementFailed { .. } => "SettlementFailed",
        GatewayRouteError::PricingOverflow => "PricingOverflow",
        GatewayRouteError::InvalidRequest => "InvalidRequest",
        GatewayRouteError::InvalidTenant => "InvalidTenant",
    }
}

fn format_alerts(alerts: &[OperatorAlert]) -> Vec<String> {
    alerts
        .iter()
        .map(|alert| match alert {
            OperatorAlert::KeyDisabled {
                provider_id,
                key_id,
                status,
                ..
            } => format!("KeyDisabled:{provider_id}:{key_id}:{status}"),
            OperatorAlert::BudgetCapExceeded {
                spent_micro_usd,
                cap_micro_usd,
                ..
            } => format!("BudgetCapExceeded:{spent_micro_usd}:{cap_micro_usd}"),
            OperatorAlert::SettlementPending {
                provider_id,
                key_id,
                actual_micro_usd,
                ..
            } => format!("SettlementPending:{provider_id}:{key_id}:{actual_micro_usd}"),
        })
        .collect()
}

fn build_snapshot(
    spend_mode: SpendMode,
    hard_budget_cap: Option<HardBudgetCap>,
    retry: RetryPolicy,
    breaker: CircuitBreakerPolicy,
    preferred_providers: Vec<String>,
    endpoints: &[EndpointInput],
) -> Result<RoutingSnapshot, GatewayRouteError> {
    let mut registry = ModelRegistry::new();
    for ep in endpoints {
        let Some(cost_tier) = parse_cost_tier(&ep.cost_tier) else {
            return Err(GatewayRouteError::InvalidRequest);
        };
        let quota = EndpointQuota::try_new(ep.rpm, ep.tpm, ep.rpd)
            .map_err(|_| GatewayRouteError::InvalidRequest)?;
        let model_ep = ModelEndpoint {
            provider_id: ep.provider_id.clone(),
            key_id: ep.key_id.clone(),
            canonical_model: CANONICAL_MODEL.to_owned(),
            upstream_model: format!("{}/{CANONICAL_MODEL}", ep.provider_id),
            dialect: Dialect::OpenAi,
            cost_tier,
            tenant_owner: None,
            weight: ep.weight,
            capabilities: Capabilities {
                tools: ep.tools,
                vision: ep.vision,
                structured_json: ep.structured_json,
                max_context_tokens: ep.max_context_tokens,
            },
            pricing: ModelPricing {
                input_micro_usd_per_1k: ep.input_micro_usd_per_1k,
                output_micro_usd_per_1k: ep.output_micro_usd_per_1k,
            },
            quota,
        };
        registry
            .register(model_ep)
            .map_err(|_| GatewayRouteError::InvalidRequest)?;
    }

    let rule = RoutingRule {
        name: "oracle-default".to_owned(),
        canonical_model: CANONICAL_MODEL.to_owned(),
        priority: 1,
        spend_mode,
        hard_budget_cap,
        retry,
        breaker,
        preferred_providers,
    };
    let policy =
        CompiledPolicy::compile_rules(vec![rule]).map_err(|_| GatewayRouteError::InvalidRequest)?;
    Ok(RoutingSnapshot::new(policy, registry))
}

fn write_router_error(err: GatewayRouteError, spent_micro_usd: u64) -> Result<(), String> {
    let alerts = format_alerts(err.alerts());
    write_json_stdout(&ParityRouterErrOut {
        ok: false,
        status: err.status_code(),
        error: gateway_error_variant(&err),
        spent_micro_usd,
        alerts,
    })
}

fn run_parity_router() -> Result<(), String> {
    let raw = read_stdin_bytes()?;
    let Ok(input) = serde_json::from_slice::<ParityRouterInput>(&raw) else {
        return write_router_error(GatewayRouteError::InvalidRequest, 0);
    };

    let Some(spend_mode) = parse_spend_mode(&input.spend_mode) else {
        return write_router_error(GatewayRouteError::InvalidRequest, 0);
    };
    let hard_budget_cap = match input.hard_budget_cap {
        Some(v) => match HardBudgetCap::try_new(v) {
            Ok(cap) => Some(cap),
            Err(_) => return write_router_error(GatewayRouteError::InvalidRequest, 0),
        },
        None => None,
    };
    let Ok(retry) = RetryPolicy::try_new(input.max_attempts, 10, 100) else {
        return write_router_error(GatewayRouteError::InvalidRequest, 0);
    };
    let Ok(breaker) = CircuitBreakerPolicy::try_new(input.failure_threshold, input.cooldown_ms, 1)
    else {
        return write_router_error(GatewayRouteError::InvalidRequest, 0);
    };

    let snapshot = match build_snapshot(
        spend_mode,
        hard_budget_cap,
        retry,
        breaker,
        input.preferred_providers,
        &input.endpoints,
    ) {
        Ok(s) => s,
        Err(err) => return write_router_error(err, 0),
    };

    let tenant = TenantNamespace::try_new(FIXED_TENANT_ID)
        .map_err(|err| format!("fixed tenant namespace error: {err}"))?;
    let required = RequiredCapabilities {
        tools: input.required.tools,
        vision: input.required.vision,
        structured_json: input.required.structured_json,
        min_context_tokens: input.required.min_context_tokens,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|err| format!("failed to build tokio runtime: {err}"))?;

    let store = InMemoryQuotaStore::new();
    let router = Router::with_virtual_clock(RouterHandle::new(snapshot), store.clone());

    rt.block_on(async {
        for idx in 0..input.warmup_calls {
            let warm_req = RouteRequest {
                tenant,
                tenant_id: FIXED_TENANT_ID,
                canonical_model: CANONICAL_MODEL.to_owned(),
                required,
                estimated_prompt_tokens: input.estimated_prompt_tokens,
                max_output_tokens: input.max_output_tokens,
                prefix_fingerprint: None,
                now_ms: FIXED_NOW_MS.saturating_add(idx as u64),
                jitter_seed: FIXED_JITTER_SEED,
            };
            let prompt_tokens = input.estimated_prompt_tokens;
            let output_tokens = input.max_output_tokens;
            if let Err(err) = router
                .dispatch(&warm_req, |_| async move {
                    UpstreamOutcome::Success {
                        value: (),
                        actual_prompt_tokens: prompt_tokens,
                        actual_output_tokens: output_tokens,
                    }
                })
                .await
            {
                let spent = store
                    .budget_snapshot(tenant)
                    .await
                    .map_or(0, |s| s.spent_micro_usd);
                return write_router_error(GatewayRouteError::from(err), spent);
            }
        }

        if input.store_unavailable {
            store.set_unavailable(true);
        }

        let measured_req = RouteRequest {
            tenant,
            tenant_id: FIXED_TENANT_ID,
            canonical_model: CANONICAL_MODEL.to_owned(),
            required,
            estimated_prompt_tokens: input.estimated_prompt_tokens,
            max_output_tokens: input.max_output_tokens,
            prefix_fingerprint: None,
            now_ms: FIXED_NOW_MS.saturating_add(input.warmup_calls as u64),
            jitter_seed: FIXED_JITTER_SEED,
        };

        let outcome_idx = AtomicUsize::new(0);
        let outcomes = &input.outcomes;
        let dispatch_res = router
            .dispatch(&measured_req, |target| {
                let idx = outcome_idx.fetch_add(1, Ordering::Relaxed);
                let chosen = outcomes.get(idx).or_else(|| outcomes.last());
                let outcome = match chosen {
                    Some(OutcomeInput::Success {
                        actual_prompt_tokens,
                        actual_output_tokens,
                    }) => UpstreamOutcome::Success {
                        value: (),
                        actual_prompt_tokens: *actual_prompt_tokens,
                        actual_output_tokens: *actual_output_tokens,
                    },
                    Some(OutcomeInput::Failed {
                        status,
                        first_byte_emitted,
                        actual_prompt_tokens,
                        actual_output_tokens,
                    }) => {
                        if *first_byte_emitted {
                            target.mark_first_byte_emitted();
                        }
                        UpstreamOutcome::Failed {
                            status: *status,
                            first_byte_emitted: *first_byte_emitted,
                            actual_prompt_tokens: *actual_prompt_tokens,
                            actual_output_tokens: *actual_output_tokens,
                        }
                    }
                    None => UpstreamOutcome::Success {
                        value: (),
                        actual_prompt_tokens: input.estimated_prompt_tokens,
                        actual_output_tokens: input.max_output_tokens,
                    },
                };
                async move { outcome }
            })
            .await;

        let spent = store
            .budget_snapshot(tenant)
            .await
            .map_or(0, |s| s.spent_micro_usd);

        match dispatch_res {
            Ok(res) => write_json_stdout(&ParityRouterOkOut {
                ok: true,
                provider_id: res.provider_id,
                key_id: res.key_id,
                cost_tier: cost_tier_label(res.cost_tier),
                attempts: res.attempts,
                reserved_micro_usd: res.reserved_micro_usd,
                actual_micro_usd: res.actual_micro_usd,
                refunded_micro_usd: res.refunded_micro_usd,
                spent_micro_usd: spent,
                alerts: format_alerts(&res.alerts),
            }),
            Err(err) => write_router_error(GatewayRouteError::from(err), spent),
        }
    })
}

// ---------------------------------------------------------------------------
// A.4: parity-errors
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ParityErrorsInput {
    variants: Vec<String>,
}

fn error_for_variant(name: &str) -> Option<GatewayRouteError> {
    match name {
        "Unauthorized" => Some(GatewayRouteError::Unauthorized),
        "UnknownModel" => Some(GatewayRouteError::UnknownModel),
        "BudgetExceeded" => Some(GatewayRouteError::BudgetExceeded),
        "BudgetCapUnset" => Some(GatewayRouteError::BudgetCapUnset),
        "BudgetStoreUnavailable" => Some(GatewayRouteError::BudgetStoreUnavailable),
        "NoEligibleCandidate" => Some(GatewayRouteError::NoEligibleCandidate),
        "RetriesExhausted" => Some(GatewayRouteError::RetriesExhausted {
            last_status: 503,
            attempts: 3,
            alerts: Vec::new(),
        }),
        "UpstreamFailedAfterFirstByte" => Some(GatewayRouteError::UpstreamFailedAfterFirstByte {
            status: 503,
            alerts: Vec::new(),
        }),
        "SettlementFailed" => Some(GatewayRouteError::SettlementFailed { alerts: Vec::new() }),
        "PricingOverflow" => Some(GatewayRouteError::PricingOverflow),
        "InvalidRequest" => Some(GatewayRouteError::InvalidRequest),
        "InvalidTenant" => Some(GatewayRouteError::InvalidTenant),
        other => other
            .strip_prefix("UpstreamNonRetryable")
            .and_then(|s| s.parse::<u16>().ok())
            .map(|status| GatewayRouteError::UpstreamNonRetryable {
                status,
                alerts: Vec::new(),
            }),
    }
}

fn run_parity_errors() -> Result<(), String> {
    let raw = read_stdin_bytes()?;
    let Ok(input) = serde_json::from_slice::<ParityErrorsInput>(&raw) else {
        return write_error_kind("invalid_json");
    };

    let mut mapped = BTreeMap::new();
    for variant in input.variants {
        let Some(err) = error_for_variant(&variant) else {
            return write_error_kind("invalid_request");
        };
        mapped.insert(variant, err.status_code());
    }
    write_json_stdout(&mapped)
}

// ---------------------------------------------------------------------------
// B: bench <B1|B2|B3|B4> <samples>
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum BenchCase {
    B1,
    B2,
    B3,
    B4,
}

impl BenchCase {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "B1" => Some(Self::B1),
            "B2" => Some(Self::B2),
            "B3" => Some(Self::B3),
            "B4" => Some(Self::B4),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::B1 => "B1",
            Self::B2 => "B2",
            Self::B3 => "B3",
            Self::B4 => "B4",
        }
    }
}

#[derive(Deserialize)]
struct B2Fixture {
    request: Box<serde_json::value::RawValue>,
    stream_sse: String,
}

#[derive(Deserialize)]
struct B4CallSpec {
    required: RequiredCapsInput,
    estimated_prompt_tokens: u64,
    max_output_tokens: u64,
    outcomes: Vec<OutcomeInput>,
}

#[derive(Deserialize)]
struct B4Fixture {
    spend_mode: String,
    #[serde(default)]
    hard_budget_cap: Option<u64>,
    max_attempts: u8,
    failure_threshold: u32,
    cooldown_ms: u64,
    endpoints: Vec<EndpointInput>,
    call1: B4CallSpec,
    call2: B4CallSpec,
}

#[derive(Serialize)]
struct B4CallSummary {
    provider_id: String,
    key_id: String,
    cost_tier: &'static str,
    attempts: u8,
    reserved_micro_usd: u64,
    actual_micro_usd: u64,
    refunded_micro_usd: u64,
}

#[derive(Serialize)]
struct B4Output {
    call1: B4CallSummary,
    call2: B4CallSummary,
    spent_micro_usd: u64,
}

fn peak_rss_kib() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:")
            && let Some(token) = rest.split_whitespace().next()
            && let Ok(kib) = token.parse::<u64>()
        {
            return kib;
        }
    }
    0
}

fn p99_ns(latencies: &mut [u64]) -> u64 {
    if latencies.is_empty() {
        return 0;
    }
    latencies.sort_unstable();
    let idx = ((latencies.len().saturating_mul(99)).saturating_sub(1) / 100)
        .min(latencies.len().saturating_sub(1));
    latencies[idx]
}

fn execute_b1_unit<'a>(route: &Route<'_>, payload: &'a [u8]) -> Result<&'a [u8], String> {
    let mut last = payload;
    for _ in 0..B1_BATCH_REPEATS {
        let out = route
            .passthrough(black_box(payload))
            .ok_or_else(|| String::from("route ineligible for lossless fast-path"))?;
        last = black_box(out);
    }
    Ok(last)
}

fn execute_b2_unit(req_bytes: &[u8], stream_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let route = GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic);
    let translated_req = translate_request(&route, black_box(req_bytes))
        .map_err(|err| format!("B2 request translation failed: {err}"))?;

    let mut translator = StreamTranslator::new(route);
    let mut translated_stream = Vec::with_capacity(stream_bytes.len() * 2);
    for chunk in stream_bytes.chunks(B2_STREAM_CHUNK_SIZE) {
        let piece = translator
            .feed(black_box(chunk))
            .map_err(|err| format!("B2 stream feed failed: {err}"))?;
        translated_stream.extend_from_slice(&piece);
    }
    let tail = translator
        .finish()
        .map_err(|err| format!("B2 stream finish failed: {err}"))?;
    translated_stream.extend_from_slice(&tail);

    let mut combined = Vec::with_capacity(translated_req.len() + 5 + translated_stream.len());
    combined.extend_from_slice(&translated_req);
    combined.extend_from_slice(b"\n---\n");
    combined.extend_from_slice(&translated_stream);
    Ok(combined)
}

fn execute_b3_unit(wire: &[u8]) -> Result<(usize, usize, usize), String> {
    let mut tap = FrameTap::new();
    let mut decoder = SseDecoder::new();
    let mut tap_frames = 0usize;
    let mut decoded_events = 0usize;
    let mut total_data_bytes = 0usize;

    for byte in wire.chunks(1) {
        let slice = black_box(byte);
        tap_frames += tap.observe(slice);
        let events = decoder
            .feed(slice)
            .map_err(|err| format!("B3 SseDecoder feed failed: {err}"))?;
        for ev in events {
            decoded_events += 1;
            total_data_bytes += ev.data.len();
        }
    }
    if let Some(ev) = decoder
        .finish()
        .map_err(|err| format!("B3 SseDecoder finish failed: {err}"))?
    {
        decoded_events += 1;
        total_data_bytes += ev.data.len();
    }
    Ok((tap_frames, decoded_events, total_data_bytes))
}

async fn run_b4_call(
    router: &Router<InMemoryQuotaStore>,
    tenant: TenantNamespace,
    call: &B4CallSpec,
    now_ms: u64,
) -> Result<B4CallSummary, String> {
    let req = RouteRequest {
        tenant,
        tenant_id: FIXED_TENANT_ID,
        canonical_model: CANONICAL_MODEL.to_owned(),
        required: RequiredCapabilities {
            tools: call.required.tools,
            vision: call.required.vision,
            structured_json: call.required.structured_json,
            min_context_tokens: call.required.min_context_tokens,
        },
        estimated_prompt_tokens: call.estimated_prompt_tokens,
        max_output_tokens: call.max_output_tokens,
        prefix_fingerprint: None,
        now_ms,
        jitter_seed: FIXED_JITTER_SEED,
    };

    let idx = AtomicUsize::new(0);
    let outcomes = &call.outcomes;
    let res = router
        .dispatch(&req, |target| {
            let pos = idx.fetch_add(1, Ordering::Relaxed);
            let chosen = outcomes.get(pos).or_else(|| outcomes.last());
            let outcome = match chosen {
                Some(OutcomeInput::Success {
                    actual_prompt_tokens,
                    actual_output_tokens,
                }) => UpstreamOutcome::Success {
                    value: (),
                    actual_prompt_tokens: *actual_prompt_tokens,
                    actual_output_tokens: *actual_output_tokens,
                },
                Some(OutcomeInput::Failed {
                    status,
                    first_byte_emitted,
                    actual_prompt_tokens,
                    actual_output_tokens,
                }) => {
                    if *first_byte_emitted {
                        target.mark_first_byte_emitted();
                    }
                    UpstreamOutcome::Failed {
                        status: *status,
                        first_byte_emitted: *first_byte_emitted,
                        actual_prompt_tokens: *actual_prompt_tokens,
                        actual_output_tokens: *actual_output_tokens,
                    }
                }
                None => UpstreamOutcome::Success {
                    value: (),
                    actual_prompt_tokens: call.estimated_prompt_tokens,
                    actual_output_tokens: call.max_output_tokens,
                },
            };
            async move { outcome }
        })
        .await
        .map_err(|err| format!("B4 dispatch failed: {err}"))?;

    Ok(B4CallSummary {
        provider_id: res.provider_id,
        key_id: res.key_id,
        cost_tier: cost_tier_label(res.cost_tier),
        attempts: res.attempts,
        reserved_micro_usd: res.reserved_micro_usd,
        actual_micro_usd: res.actual_micro_usd,
        refunded_micro_usd: res.refunded_micro_usd,
    })
}

fn run_bench(case: BenchCase, samples: usize) -> Result<(), String> {
    let payload = read_stdin_bytes()?;
    let mut latencies = Vec::with_capacity(samples);
    let output_bytes: Vec<u8>;
    let total_ns: u128;

    match case {
        BenchCase::B1 => {
            let route = Route {
                ingress: "openai",
                egress: "openai",
                profile_rewrite: false,
                content_middleware: false,
                stream_rewrite: false,
            };
            let mut last = execute_b1_unit(&route, &payload)?;

            let start = Instant::now();
            for _ in 0..samples {
                let iter_start = Instant::now();
                last = execute_b1_unit(&route, &payload)?;
                let elapsed = u64::try_from(iter_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                latencies.push(elapsed);
            }
            total_ns = start.elapsed().as_nanos().max(1);
            output_bytes = last.to_vec();
        }
        BenchCase::B2 => {
            let fixture: B2Fixture = serde_json::from_slice(&payload)
                .map_err(|err| format!("invalid B2 fixture JSON: {err}"))?;
            let req_bytes = fixture.request.get().as_bytes();
            let stream_bytes = fixture.stream_sse.as_bytes();

            let mut last = execute_b2_unit(req_bytes, stream_bytes)?;

            let start = Instant::now();
            for _ in 0..samples {
                let iter_start = Instant::now();
                last = black_box(execute_b2_unit(req_bytes, stream_bytes)?);
                let elapsed = u64::try_from(iter_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                latencies.push(elapsed);
            }
            total_ns = start.elapsed().as_nanos().max(1);
            output_bytes = last;
        }
        BenchCase::B3 => {
            let mut last = execute_b3_unit(&payload)?;

            let start = Instant::now();
            for _ in 0..samples {
                let iter_start = Instant::now();
                last = black_box(execute_b3_unit(&payload)?);
                let elapsed = u64::try_from(iter_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                latencies.push(elapsed);
            }
            total_ns = start.elapsed().as_nanos().max(1);
            output_bytes = format!("{}:{}:{}\n", last.0, last.1, last.2).into_bytes();
        }
        BenchCase::B4 => {
            let fixture: B4Fixture = serde_json::from_slice(&payload)
                .map_err(|err| format!("invalid B4 fixture JSON: {err}"))?;
            let spend_mode = parse_spend_mode(&fixture.spend_mode)
                .ok_or_else(|| String::from("invalid spend_mode in B4 fixture"))?;
            let hard_budget_cap = match fixture.hard_budget_cap {
                Some(v) => Some(
                    HardBudgetCap::try_new(v)
                        .map_err(|_| String::from("invalid hard_budget_cap in B4 fixture"))?,
                ),
                None => None,
            };
            let retry = RetryPolicy::try_new(fixture.max_attempts, 10, 100)
                .map_err(|_| String::from("invalid retry policy in B4 fixture"))?;
            let breaker =
                CircuitBreakerPolicy::try_new(fixture.failure_threshold, fixture.cooldown_ms, 1)
                    .map_err(|_| String::from("invalid breaker policy in B4 fixture"))?;
            let snapshot = build_snapshot(
                spend_mode,
                hard_budget_cap,
                retry,
                breaker,
                Vec::new(),
                &fixture.endpoints,
            )
            .map_err(|err| format!("invalid B4 snapshot: {err}"))?;
            let handle = RouterHandle::new(snapshot);
            let tenant = TenantNamespace::try_new(FIXED_TENANT_ID)
                .map_err(|err| format!("fixed tenant error: {err}"))?;

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .map_err(|err| format!("failed to build tokio runtime: {err}"))?;

            let (last, elapsed_total) = rt.block_on(async {
                let run_once = || async {
                    let store = InMemoryQuotaStore::new();
                    let router = Router::with_virtual_clock(handle.clone(), store.clone());
                    let call1 = run_b4_call(&router, tenant, &fixture.call1, FIXED_NOW_MS).await?;
                    let call2 =
                        run_b4_call(&router, tenant, &fixture.call2, FIXED_NOW_MS + 1).await?;
                    let snap = store
                        .budget_snapshot(tenant)
                        .await
                        .map_err(|err| format!("B4 snapshot failed: {err}"))?;
                    Ok::<B4Output, String>(B4Output {
                        call1,
                        call2,
                        spent_micro_usd: snap.spent_micro_usd,
                    })
                };

                let mut last = run_once().await?;

                let start = Instant::now();
                for _ in 0..samples {
                    let iter_start = Instant::now();
                    last = black_box(run_once().await?);
                    let elapsed =
                        u64::try_from(iter_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    latencies.push(elapsed);
                }
                Ok::<(B4Output, u128), String>((last, start.elapsed().as_nanos().max(1)))
            })?;
            total_ns = elapsed_total;
            let mut encoded = serde_json::to_vec(&last)
                .map_err(|err| format!("failed to serialize B4 output: {err}"))?;
            encoded.push(b'\n');
            output_bytes = encoded;
        }
    }

    let ops_per_sec = (samples as f64) * 1_000_000_000.0 / (total_ns as f64);
    let p99 = p99_ns(&mut latencies);
    let rss_kib = peak_rss_kib();

    eprintln!(
        r#"{{"impl":"rust","case":"{}","ops_per_sec":{ops_per_sec:.2},"p99_ns":{p99},"peak_rss_kib":{rss_kib}}}"#,
        case.as_str()
    );

    write_stdout_bytes(&output_bytes)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "ERROR: usage: oracle_harness <parity-ir|parity-stream|parity-router|parity-errors|bench <B1|B2|B3|B4> <samples>>"
        );
        return ExitCode::FAILURE;
    }

    let result = match args[1].as_str() {
        "parity-ir" if args.len() == 2 => run_parity_ir(),
        "parity-stream" if args.len() == 2 => run_parity_stream(),
        "parity-router" if args.len() == 2 => run_parity_router(),
        "parity-errors" if args.len() == 2 => run_parity_errors(),
        "bench" if args.len() == 4 => {
            let Some(case) = BenchCase::parse(&args[2]) else {
                eprintln!(
                    "ERROR: invalid case '{}'; expected B1, B2, B3, or B4",
                    args[2]
                );
                return ExitCode::FAILURE;
            };
            let Ok(samples) = args[3].parse::<usize>() else {
                eprintln!(
                    "ERROR: invalid samples '{}'; expected integer >= 1",
                    args[3]
                );
                return ExitCode::FAILURE;
            };
            if samples == 0 {
                eprintln!("ERROR: samples must be >= 1");
                return ExitCode::FAILURE;
            }
            run_bench(case, samples)
        }
        _ => {
            eprintln!(
                "ERROR: invalid arguments; expected parity-ir, parity-stream, parity-router, parity-errors, or bench <B1|B2|B3|B4> <samples>"
            );
            return ExitCode::FAILURE;
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("ERROR: {message}");
            ExitCode::FAILURE
        }
    }
}
