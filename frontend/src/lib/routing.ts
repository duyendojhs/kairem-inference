/**
 * I-17 Zero Unintended Spend & I-18 Tenant Key Pool Isolation + Capability Parity.
 * Pure TypeScript policy validator and candidate selector mirroring kairem-profiles & kairem-router.
 */

export type SpendMode = "strict-free" | "free-then-paid" | "paid-only";
export type CostTier = "tier1-free" | "tier2-paid";
export type Dialect = "openai" | "anthropic" | "gemini" | "ollama";

export interface CapabilityRequirements {
  tools: boolean;
  vision: boolean;
  structuredJson: boolean;
  minContextTokens: number;
}

export interface ModelCapabilities {
  tools: boolean;
  vision: boolean;
  structuredJson: boolean;
  maxContextTokens: number;
}

export interface ModelCandidate {
  id: string;
  provider: string;
  model: string;
  costTier: CostTier;
  capabilities: ModelCapabilities;
  quotaUsagePct: number;
  circuitOpen?: boolean;
  latencyMs: number;
  localNodeId?: string;
}

export interface RoutingPolicy {
  name: string;
  spendMode: SpendMode;
  hardBudgetCapMicroUsd: number | null;
  budgetStoreReachable: boolean;
  preemptiveRotationPct: number;
  requiredCapabilities: CapabilityRequirements;
  maxRetries: number;
  preferLocalNodes: boolean;
}

export type PolicyErrorCode =
  | "HARD_CAP_REQUIRED"
  | "BUDGET_STORE_UNREACHABLE"
  | "INVALID_PREEMPTIVE_PCT"
  | "INVALID_RETRIES"
  | "INVALID_CONTEXT_TOKENS";

export interface PolicyValidationError {
  code: PolicyErrorCode;
  invariant: "I-09" | "I-17" | "I-18";
  message: string;
}

export interface PolicyValidationResult {
  valid: boolean;
  allowsPaidFailover: boolean;
  errors: PolicyValidationError[];
  warnings: string[];
}

export interface CandidateEvaluation {
  eligible: ModelCandidate[];
  skipped: Array<{ candidate: ModelCandidate; reason: string }>;
  blockedReason: string | null;
}

export const DEFAULT_ROUTING_POLICY: RoutingPolicy = {
  name: "default-strict-free",
  spendMode: "strict-free",
  hardBudgetCapMicroUsd: null,
  budgetStoreReachable: true,
  preemptiveRotationPct: 85,
  requiredCapabilities: {
    tools: true,
    vision: false,
    structuredJson: false,
    minContextTokens: 32_000,
  },
  maxRetries: 2,
  preferLocalNodes: true,
};

/**
 * Validates a tenant routing policy with strict fail-closed semantics (I-17).
 * - `strict-free`: never allows paid failover under any condition.
 * - `free-then-paid` / `paid-only`: FAIL-CLOSED unless `hardBudgetCapMicroUsd` is a positive integer
 *   AND the atomic budget store is reachable.
 */
export function validateRoutingPolicy(policy: RoutingPolicy): PolicyValidationResult {
  const errors: PolicyValidationError[] = [];
  const warnings: string[] = [];

  if (
    !Number.isInteger(policy.preemptiveRotationPct) ||
    policy.preemptiveRotationPct < 50 ||
    policy.preemptiveRotationPct > 99
  ) {
    errors.push({
      code: "INVALID_PREEMPTIVE_PCT",
      invariant: "I-09",
      message: "Pre-emptive key rotation threshold must be an integer between 50% and 99%.",
    });
  }

  if (!Number.isInteger(policy.maxRetries) || policy.maxRetries < 0 || policy.maxRetries > 5) {
    errors.push({
      code: "INVALID_RETRIES",
      invariant: "I-09",
      message: "Bounded retries must be an integer between 0 and 5 (pre-first-byte only).",
    });
  }

  if (
    !Number.isFinite(policy.requiredCapabilities.minContextTokens) ||
    policy.requiredCapabilities.minContextTokens < 0
  ) {
    errors.push({
      code: "INVALID_CONTEXT_TOKENS",
      invariant: "I-18",
      message: "Minimum context window must be zero or positive.",
    });
  }

  const requiresPaidBudget =
    policy.spendMode === "free-then-paid" || policy.spendMode === "paid-only";

  if (requiresPaidBudget) {
    const cap = policy.hardBudgetCapMicroUsd;
    if (cap === null || !Number.isFinite(cap) || !Number.isInteger(cap) || cap <= 0) {
      errors.push({
        code: "HARD_CAP_REQUIRED",
        invariant: "I-17",
        message: `Fail-closed (I-17): "${policy.spendMode}" requires a positive hard budget cap (hardBudgetCapMicroUsd > 0) before any Tier-2 paid dispatch is allowed.`,
      });
    }
    if (!policy.budgetStoreReachable) {
      errors.push({
        code: "BUDGET_STORE_UNREACHABLE",
        invariant: "I-17",
        message: `Fail-closed (I-17): atomic Redis budget store is unreachable; "${policy.spendMode}" paid dispatch is blocked.`,
      });
    }
  } else if (policy.hardBudgetCapMicroUsd !== null && policy.hardBudgetCapMicroUsd > 0) {
    warnings.push(
      "strict-free ignores paid failover even when a hard budget cap is configured; Tier-2 paid keys remain locked."
    );
  }

  const valid = errors.length === 0;
  const allowsPaidFailover = valid && requiresPaidBudget;

  return {
    valid,
    allowsPaidFailover,
    errors,
    warnings,
  };
}

/**
 * Evaluates and orders candidate routes enforcing I-17 spend gating, I-09 circuit-breaker
 * & 85% pre-emptive rotation, and I-18 strict capability parity.
 */
export function filterEligibleCandidates(
  candidates: readonly ModelCandidate[],
  policy: RoutingPolicy
): CandidateEvaluation {
  const validation = validateRoutingPolicy(policy);
  if (!validation.valid) {
    const primaryError = validation.errors[0]?.message ?? "Policy failed validation (I-17).";
    return {
      eligible: [],
      skipped: candidates.map((candidate) => ({
        candidate,
        reason: primaryError,
      })),
      blockedReason: primaryError,
    };
  }

  const eligible: ModelCandidate[] = [];
  const skipped: Array<{ candidate: ModelCandidate; reason: string }> = [];

  for (const candidate of candidates) {
    if (policy.spendMode === "strict-free" && candidate.costTier === "tier2-paid") {
      skipped.push({
        candidate,
        reason: "I-17: strict-free forbids Tier-2 paid failover",
      });
      continue;
    }

    if (policy.spendMode === "paid-only" && candidate.costTier === "tier1-free") {
      skipped.push({
        candidate,
        reason: "paid-only skips Tier-1 free pool",
      });
      continue;
    }

    if (candidate.circuitOpen) {
      skipped.push({
        candidate,
        reason: "I-09: upstream circuit breaker is open",
      });
      continue;
    }

    const req = policy.requiredCapabilities;
    if (req.tools && !candidate.capabilities.tools) {
      skipped.push({
        candidate,
        reason: "I-18: missing required tools capability",
      });
      continue;
    }
    if (req.vision && !candidate.capabilities.vision) {
      skipped.push({
        candidate,
        reason: "I-18: missing required vision capability",
      });
      continue;
    }
    if (req.structuredJson && !candidate.capabilities.structuredJson) {
      skipped.push({
        candidate,
        reason: "I-18: missing required structured JSON capability",
      });
      continue;
    }
    if (candidate.capabilities.maxContextTokens < req.minContextTokens) {
      skipped.push({
        candidate,
        reason: `I-18: context window ${candidate.capabilities.maxContextTokens.toLocaleString()} < required ${req.minContextTokens.toLocaleString()}`,
      });
      continue;
    }

    eligible.push(candidate);
  }

  eligible.sort((a, b) => {
    // 1. Tier-1 free always precedes Tier-2 paid in free-then-paid
    if (a.costTier !== b.costTier) {
      return a.costTier === "tier1-free" ? -1 : 1;
    }
    // 2. 85% pre-emptive quota rotation pushes hot keys behind cooler ones
    const aHot = a.quotaUsagePct >= policy.preemptiveRotationPct ? 1 : 0;
    const bHot = b.quotaUsagePct >= policy.preemptiveRotationPct ? 1 : 0;
    if (aHot !== bHot) {
      return aHot - bHot;
    }
    // 3. Local node preference when enabled
    if (policy.preferLocalNodes) {
      const aLocal = a.localNodeId ? 0 : 1;
      const bLocal = b.localNodeId ? 0 : 1;
      if (aLocal !== bLocal) {
        return aLocal - bLocal;
      }
    }
    // 4. Lower latency wins, then deterministic id tie-break
    if (a.latencyMs !== b.latencyMs) {
      return a.latencyMs - b.latencyMs;
    }
    return a.id.localeCompare(b.id);
  });

  return {
    eligible,
    skipped,
    blockedReason: null,
  };
}

/**
 * Formats integer micro-USD (1,000,000 micro-USD = $1.00) deterministically.
 */
export function formatMicroUsd(microUsd: number): string {
  const safe = Math.max(0, Math.trunc(microUsd));
  const dollars = Math.floor(safe / 1_000_000);
  const cents = Math.floor((safe % 1_000_000) / 10_000);
  return `$${dollars.toLocaleString("en-US")}.${cents.toString().padStart(2, "0")}`;
}

/**
 * Converts a USD numeric input string into integer micro-USD, returning null if empty/invalid.
 */
export function parseUsdToMicroUsd(usdInput: string): number | null {
  const trimmed = usdInput.trim();
  if (trimmed === "") {
    return null;
  }
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed)) {
    return null;
  }
  return Math.round(parsed * 1_000_000);
}
