"""Reference implementation of the 2-tier key pool, routing engine & error taxonomy (I-09, I-17, I-18, I-19).

Speaks the exact JSON contracts of `oracle_harness parity-router` and `oracle_harness parity-errors`
using pure Python 3.12 stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

FIXED_NOW_MS: int = 1_700_000_000_000
FIXED_JITTER_SEED: int = 42
MS_PER_MINUTE: int = 60_000
MS_PER_DAY: int = 86_400_000
DEFAULT_PREEMPTIVE_PCT: int = 85
DEFAULT_LEASE_TTL_MS: int = 300_000
SETTLED_MARKER_TTL_MS: int = 3_600_000
MIN_RETRY_ATTEMPTS: int = 1
MAX_RETRY_ATTEMPTS: int = 10
U64_MAX: int = (1 << 64) - 1
U32_MAX: int = (1 << 32) - 1
U16_MAX: int = (1 << 16) - 1
MAX_LUA_SAFE_INT: int = (1 << 53) - 1
MAX_LUA_QUOTA_VALUE: int = MAX_LUA_SAFE_INT // 100
RETRY_BASE_DELAY_MS: int = 10
RETRY_MAX_DELAY_MS: int = 100

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

ERROR_STATUS_MAP: dict[str, int] = {
    "Unauthorized": 401,
    "UnknownModel": 404,
    "BudgetExceeded": 402,
    "BudgetCapUnset": 503,
    "BudgetStoreUnavailable": 503,
    "NoEligibleCandidate": 503,
    "RetriesExhausted": 503,
    "UpstreamFailedAfterFirstByte": 502,
    "SettlementFailed": 503,
    "PricingOverflow": 500,
    "InvalidRequest": 400,
    "InvalidTenant": 401,
}


def _is_uint(val: Any, upper: int = U64_MAX) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= upper


def _ceil_per_1k(tokens: int, rate: int) -> int:
    return (tokens * rate + 999) // 1000


def _worst_case_micro_usd(prompt_tokens: int, max_output_tokens: int, in_rate: int, out_rate: int) -> int | None:
    total = _ceil_per_1k(prompt_tokens, in_rate) + _ceil_per_1k(max_output_tokens, out_rate)
    return total if total <= U64_MAX else None


def _retryable_status(status: int) -> bool:
    return status in (408, 429) or 500 <= status <= 599


def _splitmix64(x: int) -> int:
    x = (x + 0x9E37_79B9_7F4A_7C15) & U64_MAX
    x = ((x ^ (x >> 30)) * 0xBF58_476D_1CE4_E5B9) & U64_MAX
    x = ((x ^ (x >> 27)) * 0x94D0_49BB_1331_11EB) & U64_MAX
    return (x ^ (x >> 31)) & U64_MAX


def compute_backoff_ms(attempt: int, jitter_seed: int) -> int:
    """Exact mirror of `kairem_profiles::RetryPolicy::backoff_ms` (base=10, max=100)."""
    shift = min(max(0, attempt - 1), 63)
    exp_delay = RETRY_BASE_DELAY_MS * (1 << shift)
    cap = min(exp_delay, RETRY_MAX_DELAY_MS)
    if cap == 0:
        return 0
    half = cap // 2
    span = cap - half
    mixed = _splitmix64((jitter_seed ^ ((attempt * 0x9E37_79B9_7F4A_7C15) & U64_MAX)) & U64_MAX)
    return half + (mixed % (span + 1))


def parse_spend_mode(raw: str) -> str | None:
    if raw in ("strict-free", "strict_free"):
        return "strict-free"
    if raw in ("free-then-paid", "free_then_paid"):
        return "free-then-paid"
    if raw in ("paid-only", "paid_only"):
        return "paid-only"
    return None


def parse_cost_tier(raw: str) -> str | None:
    if raw in ("free", "tier1-free"):
        return "free"
    if raw in ("paid", "tier2-paid"):
        return "paid"
    return None


def is_tier_allowed(spend_mode: str, cost_tier: str, hard_budget_cap: int | None) -> bool:
    if spend_mode == "strict-free":
        return cost_tier == "free"
    if spend_mode == "free-then-paid":
        return cost_tier == "free" or hard_budget_cap is not None
    if spend_mode == "paid-only":
        return cost_tier == "paid" and hard_budget_cap is not None
    return False


@dataclass(slots=True)
class Endpoint:
    provider_id: str
    key_id: str
    cost_tier: str
    weight: int
    tools: bool
    vision: bool
    structured_json: bool
    max_context_tokens: int
    input_micro_usd_per_1k: int
    output_micro_usd_per_1k: int
    rpm: int
    tpm: int
    rpd: int

    def satisfies(self, req: dict[str, Any]) -> bool:
        return (
            (not req["tools"] or self.tools)
            and (not req["vision"] or self.vision)
            and (not req["structured_json"] or self.structured_json)
            and self.max_context_tokens >= req["min_context_tokens"]
        )


@dataclass(slots=True)
class KeyHealth:
    disabled: bool = False
    failures: int = 0
    cooldown_until_ms: int = 0
    probe_leases: dict[str, int] = field(default_factory=dict)


class QuotaStoreOracle:
    """Deterministic in-memory mirror of Rust `InMemoryQuotaStore` (I-03, I-09, I-17)."""

    def __init__(self) -> None:
        self.unavailable = False
        self.spent_micro_usd = 0
        self.reserved_micro_usd = 0
        self.key_health: dict[tuple[str, str], KeyHealth] = {}
        self.rpm: dict[tuple[str, str, int], int] = {}
        self.tpm: dict[tuple[str, str, int], int] = {}
        self.rpd: dict[tuple[str, str, int], int] = {}
        self.budget_leases: dict[str, tuple[int, int]] = {}
        self.settled: dict[str, int] = {}
        self.lease_seq = 0

    def next_lease_id(self, attempt: int) -> str:
        self.lease_seq += 1
        return f"rt-oracle-{self.lease_seq}-a{attempt}"

    def _reap(self, scope: tuple[str, str], now_ms: int) -> int:
        expired_budget = [lid for lid, (_, exp) in self.budget_leases.items() if exp <= now_ms]
        for lid in expired_budget:
            amt, _ = self.budget_leases.pop(lid)
            self.reserved_micro_usd -= min(self.reserved_micro_usd, amt)

        expired_settled = [lid for lid, exp in self.settled.items() if exp <= now_ms]
        for lid in expired_settled:
            del self.settled[lid]

        health = self.key_health.get(scope)
        if health is None:
            return 0
        expired_probes = [lid for lid, exp in health.probe_leases.items() if exp <= now_ms]
        for lid in expired_probes:
            del health.probe_leases[lid]
        return len(health.probe_leases)

    def lease_and_reserve(
        self,
        ep: Endpoint,
        lease_id: str,
        now_ms: int,
        estimated_tokens: int,
        is_paid: bool,
        budget_cap: int | None,
        reserve_micro_usd: int,
    ) -> tuple[str, int]:
        if not _SEGMENT_RE.match(ep.provider_id) or not _SEGMENT_RE.match(ep.key_id):
            return ("INVALID_KEY", 0)
        if (
            now_ms > MAX_LUA_SAFE_INT
            or estimated_tokens > MAX_LUA_SAFE_INT
            or reserve_micro_usd > MAX_LUA_SAFE_INT
            or (budget_cap or 0) > MAX_LUA_SAFE_INT
            or now_ms + DEFAULT_LEASE_TTL_MS > MAX_LUA_SAFE_INT
            or ep.rpm > MAX_LUA_QUOTA_VALUE
            or ep.tpm > MAX_LUA_QUOTA_VALUE
            or ep.rpd > MAX_LUA_QUOTA_VALUE
        ):
            return ("INVALID_INPUT", 0)
        if self.unavailable:
            return ("STORE_UNAVAILABLE", 0)

        scope = (ep.provider_id, ep.key_id)
        active_probes = self._reap(scope, now_ms)
        health = self.key_health.get(scope)
        if health is not None and health.disabled:
            return ("KEY_DISABLED", 0)

        is_half_open_probe = False
        if health is not None and health.cooldown_until_ms > now_ms:
            return ("COOLDOWN", 0)
        if health is not None and health.cooldown_until_ms > 0:
            if active_probes >= 1:
                return ("COOLDOWN", 0)
            is_half_open_probe = True

        min_bucket = now_ms // MS_PER_MINUTE
        day_bucket = now_ms // MS_PER_DAY
        rpm_key = (ep.provider_id, ep.key_id, min_bucket)
        tpm_key = rpm_key
        rpd_key = (ep.provider_id, ep.key_id, day_bucket)

        rpm_used = self.rpm.get(rpm_key, 0)
        tpm_used = self.tpm.get(tpm_key, 0)
        rpd_used = self.rpd.get(rpd_key, 0)

        if (
            rpm_used >= ep.rpm
            or rpm_used + 1 > ep.rpm
            or tpm_used >= ep.tpm
            or tpm_used + estimated_tokens > ep.tpm
            or rpd_used >= ep.rpd
            or rpd_used + 1 > ep.rpd
        ):
            return ("RATE_LIMITED", 0)

        if (
            rpm_used * 100 >= ep.rpm * DEFAULT_PREEMPTIVE_PCT
            or tpm_used * 100 >= ep.tpm * DEFAULT_PREEMPTIVE_PCT
            or rpd_used * 100 >= ep.rpd * DEFAULT_PREEMPTIVE_PCT
        ):
            return ("PREEMPTED_85PCT", 0)

        actual_reserved = 0
        if is_paid:
            cap = budget_cap or 0
            if cap == 0:
                return ("CAP_UNSET", 0)
            committed = self.spent_micro_usd + self.reserved_micro_usd
            if committed + reserve_micro_usd > cap:
                return ("BUDGET_EXCEEDED", committed)
            actual_reserved = reserve_micro_usd

        expires_at = now_ms + DEFAULT_LEASE_TTL_MS
        if is_paid and actual_reserved > 0:
            self.reserved_micro_usd += actual_reserved
            self.budget_leases[lease_id] = (actual_reserved, expires_at)

        self.rpm[rpm_key] = rpm_used + 1
        if estimated_tokens > 0:
            self.tpm[tpm_key] = tpm_used + estimated_tokens
        self.rpd[rpd_key] = rpd_used + 1

        if is_half_open_probe:
            h = self.key_health.setdefault(scope, KeyHealth())
            h.probe_leases[lease_id] = expires_at

        return ("LEASED", actual_reserved)

    def record_outcome(
        self,
        ep: Endpoint,
        lease_id: str,
        now_ms: int,
        actual_micro_usd: int,
        budget_cap: int | None,
        estimated_tokens: int,
        actual_tokens: int,
        outcome_kind: str,
        failure_threshold: int,
        cooldown_ms: int,
    ) -> dict[str, Any]:
        if self.unavailable:
            return {"error": "STORE_UNAVAILABLE"}
        if lease_id in self.settled and self.settled[lease_id] > now_ms:
            return {
                "refunded_micro_usd": 0,
                "key_disabled_alert": False,
                "budget_cap_exceeded": False,
                "new_spent_micro_usd": self.spent_micro_usd,
            }
        self.settled[lease_id] = now_ms + SETTLED_MARKER_TTL_MS

        removed = self.budget_leases.pop(lease_id, None)
        lease_reserved = removed[0] if removed is not None else 0
        release = min(self.reserved_micro_usd, lease_reserved) if lease_reserved > 0 else 0
        self.reserved_micro_usd -= release

        if actual_micro_usd > 0:
            self.spent_micro_usd = min(U64_MAX, self.spent_micro_usd + actual_micro_usd)

        refunded = max(0, release - actual_micro_usd)
        budget_cap_exceeded = (
            budget_cap is not None
            and budget_cap > 0
            and actual_micro_usd > 0
            and self.spent_micro_usd > budget_cap
        )

        if actual_tokens > estimated_tokens:
            delta = actual_tokens - estimated_tokens
            tpm_key = (ep.provider_id, ep.key_id, now_ms // MS_PER_MINUTE)
            self.tpm[tpm_key] = min(U64_MAX, self.tpm.get(tpm_key, 0) + delta)

        scope = (ep.provider_id, ep.key_id)
        health = self.key_health.setdefault(scope, KeyHealth())
        removed_probe = health.probe_leases.pop(lease_id, None) is not None
        key_disabled_alert = False

        if outcome_kind == "success":
            health.probe_leases.clear()
            health.failures = 0
            health.cooldown_until_ms = 0
        elif outcome_kind == "transient":
            was_half_open = removed_probe or (
                health.cooldown_until_ms > 0 and health.cooldown_until_ms <= now_ms
            )
            health.failures += 1
            if health.failures >= failure_threshold or was_half_open:
                health.probe_leases.clear()
                health.cooldown_until_ms = now_ms + cooldown_ms
        elif outcome_kind == "permanent_auth":
            health.probe_leases.clear()
            health.disabled = True
            key_disabled_alert = True

        return {
            "refunded_micro_usd": refunded,
            "key_disabled_alert": key_disabled_alert,
            "budget_cap_exceeded": budget_cap_exceeded,
            "new_spent_micro_usd": self.spent_micro_usd,
        }


def _err_response(
    error_name: str,
    spent_micro_usd: int,
    alerts: list[str] | None = None,
    status_override: int | None = None,
) -> dict[str, Any]:
    status = status_override if status_override is not None else ERROR_STATUS_MAP[error_name]
    return {
        "ok": False,
        "status": status,
        "error": error_name,
        "spent_micro_usd": spent_micro_usd,
        "alerts": alerts if alerts is not None else [],
    }


def _dispatch_once(
    store: QuotaStoreOracle,
    endpoints: list[Endpoint],
    spend_mode: str,
    hard_budget_cap: int | None,
    max_attempts: int,
    failure_threshold: int,
    cooldown_ms: int,
    preferred_providers: list[str],
    required: dict[str, Any],
    estimated_prompt_tokens: int,
    max_output_tokens: int,
    now_ms: int,
    outcomes: list[dict[str, Any]],
) -> dict[str, Any]:
    if spend_mode == "paid-only" and hard_budget_cap is None:
        return _err_response("BudgetCapUnset", store.spent_micro_usd)

    cap_matching = [ep for ep in endpoints if ep.satisfies(required)]
    candidates = [
        ep for ep in cap_matching if is_tier_allowed(spend_mode, ep.cost_tier, hard_budget_cap)
    ]

    pref_index = {p: i for i, p in enumerate(preferred_providers)}
    candidates.sort(
        key=lambda ep: (
            0 if ep.cost_tier == "free" else 1,
            pref_index.get(ep.provider_id, len(preferred_providers)),
            -ep.weight,
            ep.provider_id,
            ep.key_id,
        )
    )

    has_unconfigured_paid_fallback = (
        spend_mode == "free-then-paid"
        and hard_budget_cap is None
        and any(ep.cost_tier == "paid" for ep in cap_matching)
    )
    if not candidates:
        err = "BudgetCapUnset" if has_unconfigured_paid_fallback else "NoEligibleCandidate"
        return _err_response(err, store.spent_micro_usd)

    estimated_tokens = estimated_prompt_tokens + max_output_tokens
    if estimated_tokens > U64_MAX:
        return _err_response("InvalidRequest", store.spent_micro_usd)

    attempt = 0
    start_idx = 0
    outcome_idx = 0
    last_status: int | None = None
    alerts: list[str] = []

    while True:
        chosen: tuple[int, Endpoint, int, str] | None = None
        saw_budget_exceeded = False

        for offset in range(len(candidates)):
            idx = (start_idx + offset) % len(candidates)
            ep = candidates[idx]
            is_paid = ep.cost_tier == "paid"
            if is_paid:
                reserve = _worst_case_micro_usd(
                    estimated_prompt_tokens,
                    max_output_tokens,
                    ep.input_micro_usd_per_1k,
                    ep.output_micro_usd_per_1k,
                )
                if reserve is None:
                    return _err_response("PricingOverflow", store.spent_micro_usd)
            else:
                reserve = 0

            lease_id = store.next_lease_id(attempt + 1)
            decision, reserved_amt = store.lease_and_reserve(
                ep, lease_id, now_ms, estimated_tokens, is_paid, hard_budget_cap, reserve
            )
            if decision == "LEASED":
                chosen = (idx, ep, reserved_amt, lease_id)
                break
            if decision == "STORE_UNAVAILABLE":
                return _err_response("BudgetStoreUnavailable", store.spent_micro_usd)
            if decision == "INVALID_KEY":
                return _err_response("InvalidTenant", store.spent_micro_usd)
            if decision == "INVALID_INPUT":
                return _err_response("InvalidRequest", store.spent_micro_usd)
            if decision == "CAP_UNSET":
                return _err_response("BudgetCapUnset", store.spent_micro_usd)
            if decision == "BUDGET_EXCEEDED":
                saw_budget_exceeded = True
                continue

        if chosen is None:
            if alerts and last_status is not None:
                return _err_response("RetriesExhausted", store.spent_micro_usd, alerts)
            if saw_budget_exceeded:
                return _err_response("BudgetExceeded", store.spent_micro_usd)
            if last_status is not None:
                return _err_response("RetriesExhausted", store.spent_micro_usd, alerts)
            if has_unconfigured_paid_fallback:
                return _err_response("BudgetCapUnset", store.spent_micro_usd)
            return _err_response("NoEligibleCandidate", store.spent_micro_usd)

        chosen_idx, ep, reserved_micro_usd, lease_id = chosen
        attempt += 1
        if outcomes:
            outcome = outcomes[outcome_idx] if outcome_idx < len(outcomes) else outcomes[-1]
        else:
            outcome = {
                "kind": "success",
                "actual_prompt_tokens": estimated_prompt_tokens,
                "actual_output_tokens": max_output_tokens,
            }
        outcome_idx += 1
        is_paid = ep.cost_tier == "paid"

        if outcome["kind"] == "success":
            act_p = int(outcome["actual_prompt_tokens"])
            act_o = int(outcome["actual_output_tokens"])
            if is_paid:
                actual_micro_usd = _worst_case_micro_usd(
                    act_p, act_o, ep.input_micro_usd_per_1k, ep.output_micro_usd_per_1k
                )
                if actual_micro_usd is None:
                    return _err_response("PricingOverflow", store.spent_micro_usd)
            else:
                actual_micro_usd = 0

            res = store.record_outcome(
                ep,
                lease_id,
                now_ms,
                actual_micro_usd,
                hard_budget_cap,
                estimated_tokens,
                min(U64_MAX, act_p + act_o),
                "success",
                failure_threshold,
                cooldown_ms,
            )
            if res.get("budget_cap_exceeded") and hard_budget_cap is not None:
                alerts.append(f"BudgetCapExceeded:{res['new_spent_micro_usd']}:{hard_budget_cap}")
            return {
                "ok": True,
                "provider_id": ep.provider_id,
                "key_id": ep.key_id,
                "cost_tier": ep.cost_tier,
                "attempts": attempt,
                "reserved_micro_usd": reserved_micro_usd,
                "actual_micro_usd": actual_micro_usd,
                "refunded_micro_usd": res["refunded_micro_usd"],
                "spent_micro_usd": store.spent_micro_usd,
                "alerts": alerts,
            }

        status = int(outcome["status"])
        first_byte = bool(outcome.get("first_byte_emitted", False))
        act_p = int(outcome.get("actual_prompt_tokens", 0))
        act_o = int(outcome.get("actual_output_tokens", 0))
        if is_paid:
            computed = _worst_case_micro_usd(
                act_p, act_o, ep.input_micro_usd_per_1k, ep.output_micro_usd_per_1k
            )
            if computed is None:
                return _err_response("PricingOverflow", store.spent_micro_usd)
            actual_micro_usd = reserved_micro_usd if (first_byte and computed == 0) else computed
        else:
            actual_micro_usd = 0

        if status in (401, 403):
            o_kind = "permanent_auth"
        elif _retryable_status(status):
            o_kind = "transient"
        else:
            o_kind = "success"

        res = store.record_outcome(
            ep,
            lease_id,
            now_ms,
            actual_micro_usd,
            hard_budget_cap,
            estimated_tokens,
            min(U64_MAX, act_p + act_o),
            o_kind,
            failure_threshold,
            cooldown_ms,
        )
        if res.get("key_disabled_alert"):
            alerts.append(f"KeyDisabled:{ep.provider_id}:{ep.key_id}:{status}")
        if res.get("budget_cap_exceeded") and hard_budget_cap is not None:
            alerts.append(f"BudgetCapExceeded:{res['new_spent_micro_usd']}:{hard_budget_cap}")

        if first_byte:
            return _err_response("UpstreamFailedAfterFirstByte", store.spent_micro_usd, alerts)
        if not _retryable_status(status):
            return _err_response(
                "UpstreamNonRetryable", store.spent_micro_usd, alerts, status_override=status
            )

        last_status = status
        if attempt >= max_attempts:
            return _err_response("RetriesExhausted", store.spent_micro_usd, alerts)

        now_ms = min(U64_MAX, now_ms + compute_backoff_ms(attempt, FIXED_JITTER_SEED))
        start_idx = (chosen_idx + 1) % len(candidates)


def run_parity_router(spec: dict[str, Any]) -> dict[str, Any]:
    """Execute a `parity-router` scenario matching `oracle_harness parity-router` 100%."""
    if not isinstance(spec, dict):
        return _err_response("InvalidRequest", 0)

    raw_mode = spec.get("spend_mode")
    spend_mode = parse_spend_mode(raw_mode) if isinstance(raw_mode, str) else None
    if spend_mode is None:
        return _err_response("InvalidRequest", 0)

    raw_cap = spec.get("hard_budget_cap")
    if raw_cap is not None:
        if not _is_uint(raw_cap) or raw_cap == 0:
            return _err_response("InvalidRequest", 0)
        hard_budget_cap: int | None = int(raw_cap)
    else:
        hard_budget_cap = None

    max_attempts = spec.get("max_attempts")
    failure_threshold = spec.get("failure_threshold")
    cooldown_ms = spec.get("cooldown_ms")
    if (
        not _is_uint(max_attempts, MAX_RETRY_ATTEMPTS)
        or max_attempts < MIN_RETRY_ATTEMPTS
        or not _is_uint(failure_threshold, U32_MAX)
        or failure_threshold == 0
        or not _is_uint(cooldown_ms)
        or cooldown_ms == 0
    ):
        return _err_response("InvalidRequest", 0)

    required = spec.get("required")
    if not isinstance(required, dict) or not (
        isinstance(required.get("tools"), bool)
        and isinstance(required.get("vision"), bool)
        and isinstance(required.get("structured_json"), bool)
        and _is_uint(required.get("min_context_tokens"), U32_MAX)
    ):
        return _err_response("InvalidRequest", 0)

    est_prompt = spec.get("estimated_prompt_tokens")
    max_out = spec.get("max_output_tokens")
    if not _is_uint(est_prompt) or not _is_uint(max_out):
        return _err_response("InvalidRequest", 0)

    raw_eps = spec.get("endpoints")
    if not isinstance(raw_eps, list):
        return _err_response("InvalidRequest", 0)

    endpoints: list[Endpoint] = []
    seen_ids: set[tuple[str, str]] = set()
    for raw_ep in raw_eps:
        if not isinstance(raw_ep, dict):
            return _err_response("InvalidRequest", 0)
        pid = raw_ep.get("provider_id")
        kid = raw_ep.get("key_id")
        raw_tier = raw_ep.get("cost_tier")
        tier = parse_cost_tier(raw_tier) if isinstance(raw_tier, str) else None
        if (
            not isinstance(pid, str)
            or not pid.strip()
            or not isinstance(kid, str)
            or not kid.strip()
            or tier is None
            or not _is_uint(raw_ep.get("weight"), U32_MAX)
            or raw_ep["weight"] == 0
            or not isinstance(raw_ep.get("tools"), bool)
            or not isinstance(raw_ep.get("vision"), bool)
            or not isinstance(raw_ep.get("structured_json"), bool)
            or not _is_uint(raw_ep.get("max_context_tokens"), U32_MAX)
            or not _is_uint(raw_ep.get("input_micro_usd_per_1k"))
            or not _is_uint(raw_ep.get("output_micro_usd_per_1k"))
            or not _is_uint(raw_ep.get("rpm"))
            or raw_ep["rpm"] == 0
            or not _is_uint(raw_ep.get("tpm"))
            or raw_ep["tpm"] == 0
            or not _is_uint(raw_ep.get("rpd"))
            or raw_ep["rpd"] == 0
            or (pid, kid) in seen_ids
        ):
            return _err_response("InvalidRequest", 0)
        seen_ids.add((pid, kid))
        endpoints.append(
            Endpoint(
                provider_id=pid,
                key_id=kid,
                cost_tier=tier,
                weight=int(raw_ep["weight"]),
                tools=raw_ep["tools"],
                vision=raw_ep["vision"],
                structured_json=raw_ep["structured_json"],
                max_context_tokens=int(raw_ep["max_context_tokens"]),
                input_micro_usd_per_1k=int(raw_ep["input_micro_usd_per_1k"]),
                output_micro_usd_per_1k=int(raw_ep["output_micro_usd_per_1k"]),
                rpm=int(raw_ep["rpm"]),
                tpm=int(raw_ep["tpm"]),
                rpd=int(raw_ep["rpd"]),
            )
        )

    warmup_calls = spec.get("warmup_calls", 0)
    outcomes = spec.get("outcomes", [])
    preferred_providers = spec.get("preferred_providers", [])
    store_unavailable = spec.get("store_unavailable", False)
    if (
        not _is_uint(warmup_calls)
        or not isinstance(outcomes, list)
        or not isinstance(preferred_providers, list)
        or not all(isinstance(p, str) for p in preferred_providers)
        or not isinstance(store_unavailable, bool)
    ):
        return _err_response("InvalidRequest", 0)

    store = QuotaStoreOracle()
    for idx in range(warmup_calls):
        warm_res = _dispatch_once(
            store,
            endpoints,
            spend_mode,
            hard_budget_cap,
            max_attempts,
            failure_threshold,
            cooldown_ms,
            preferred_providers,
            required,
            est_prompt,
            max_out,
            FIXED_NOW_MS + idx,
            [
                {
                    "kind": "success",
                    "actual_prompt_tokens": est_prompt,
                    "actual_output_tokens": max_out,
                }
            ],
        )
        if not warm_res["ok"]:
            return warm_res

    if store_unavailable:
        store.unavailable = True

    return _dispatch_once(
        store,
        endpoints,
        spend_mode,
        hard_budget_cap,
        max_attempts,
        failure_threshold,
        cooldown_ms,
        preferred_providers,
        required,
        est_prompt,
        max_out,
        FIXED_NOW_MS + warmup_calls,
        outcomes,
    )


def run_parity_errors(spec: dict[str, Any]) -> dict[str, Any]:
    """Execute a `parity-errors` query matching `oracle_harness parity-errors` 100%."""
    if not isinstance(spec, dict):
        return {"ok": False, "error_kind": "invalid_json"}
    variants = spec.get("variants")
    if not isinstance(variants, list) or not all(isinstance(v, str) for v in variants):
        return {"ok": False, "error_kind": "invalid_json"}

    mapped: dict[str, int] = {}
    for variant in variants:
        if variant in ERROR_STATUS_MAP:
            mapped[variant] = ERROR_STATUS_MAP[variant]
        elif variant.startswith("UpstreamNonRetryable"):
            suffix = variant.removeprefix("UpstreamNonRetryable")
            if not suffix.isascii() or not suffix.isdigit():
                return {"ok": False, "error_kind": "invalid_request"}
            code = int(suffix)
            if code > U16_MAX:
                return {"ok": False, "error_kind": "invalid_request"}
            mapped[variant] = code
        else:
            return {"ok": False, "error_kind": "invalid_request"}
    return dict(sorted(mapped.items()))
