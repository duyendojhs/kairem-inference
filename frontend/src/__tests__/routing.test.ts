import { describe, expect, it } from "vitest";
import { INITIAL_MODEL_CANDIDATES } from "@/lib/data";
import {
  DEFAULT_ROUTING_POLICY,
  filterEligibleCandidates,
  formatMicroUsd,
  parseUsdToMicroUsd,
  validateRoutingPolicy,
  type RoutingPolicy,
} from "@/lib/routing";

describe("I-17 Fail-Closed Spend Policy & I-18 Capability Parity", () => {
  it("allows strict-free with no hard cap and forbids Tier-2 paid failover", () => {
    const validation = validateRoutingPolicy(DEFAULT_ROUTING_POLICY);
    expect(validation.valid).toBe(true);
    expect(validation.allowsPaidFailover).toBe(false);
    expect(validation.errors).toHaveLength(0);

    // Even when a budget cap is set, strict-free never permits paid failover
    const withCap: RoutingPolicy = {
      ...DEFAULT_ROUTING_POLICY,
      hardBudgetCapMicroUsd: 25_000_000,
    };
    const withCapValidation = validateRoutingPolicy(withCap);
    expect(withCapValidation.valid).toBe(true);
    expect(withCapValidation.allowsPaidFailover).toBe(false);

    const evaluation = filterEligibleCandidates(INITIAL_MODEL_CANDIDATES, withCap);
    expect(evaluation.blockedReason).toBeNull();
    expect(evaluation.eligible.every((c) => c.costTier === "tier1-free")).toBe(true);
    expect(evaluation.skipped.some((s) => s.candidate.costTier === "tier2-paid")).toBe(true);
  });

  it("fails closed for free-then-paid and paid-only when hardBudgetCapMicroUsd is unset or <= 0", () => {
    for (const spendMode of ["free-then-paid", "paid-only"] as const) {
      for (const badCap of [null, 0, -500_000]) {
        const policy: RoutingPolicy = {
          ...DEFAULT_ROUTING_POLICY,
          spendMode,
          hardBudgetCapMicroUsd: badCap,
        };
        const result = validateRoutingPolicy(policy);
        expect(result.valid).toBe(false);
        expect(result.allowsPaidFailover).toBe(false);
        expect(result.errors.some((e) => e.code === "HARD_CAP_REQUIRED")).toBe(true);

        const evaluation = filterEligibleCandidates(INITIAL_MODEL_CANDIDATES, policy);
        expect(evaluation.eligible).toHaveLength(0);
        expect(evaluation.blockedReason).toContain("Fail-closed (I-17)");
      }
    }
  });

  it("fails closed when the atomic Redis budget store is unreachable for paid modes", () => {
    const policy: RoutingPolicy = {
      ...DEFAULT_ROUTING_POLICY,
      spendMode: "free-then-paid",
      hardBudgetCapMicroUsd: 10_000_000,
      budgetStoreReachable: false,
    };
    const result = validateRoutingPolicy(policy);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.code === "BUDGET_STORE_UNREACHABLE")).toBe(true);
  });

  it("orders Tier-1 free ahead of Tier-2 paid and rotates >=85% keys behind cooler keys", () => {
    const policy: RoutingPolicy = {
      ...DEFAULT_ROUTING_POLICY,
      spendMode: "free-then-paid",
      hardBudgetCapMicroUsd: 15_000_000,
      requiredCapabilities: {
        tools: true,
        vision: false,
        structuredJson: true,
        minContextTokens: 32_000,
      },
    };
    const evaluation = filterEligibleCandidates(INITIAL_MODEL_CANDIDATES, policy);
    expect(evaluation.blockedReason).toBeNull();

    const ids = evaluation.eligible.map((c) => c.id);
    // local-qwen-32b (tier1, 31% quota, local) -> t1-gemini-flash (tier1, 62%) -> t1-groq-llama (tier1, 87% rotating) -> tier2 paid
    expect(ids[0]).toBe("local-qwen-32b");
    expect(ids[1]).toBe("t1-gemini-flash");
    expect(ids[2]).toBe("t1-groq-llama");
    expect(evaluation.eligible[3]?.costTier).toBe("tier2-paid");
  });

  it("enforces I-18 capability parity across tools, vision, structuredJson, and minContextTokens", () => {
    const policy: RoutingPolicy = {
      ...DEFAULT_ROUTING_POLICY,
      spendMode: "free-then-paid",
      hardBudgetCapMicroUsd: 50_000_000,
      requiredCapabilities: {
        tools: true,
        vision: true,
        structuredJson: true,
        minContextTokens: 500_000,
      },
    };

    const evaluation = filterEligibleCandidates(INITIAL_MODEL_CANDIDATES, policy);
    const eligibleModels = evaluation.eligible.map((c) => c.model);
    expect(eligibleModels).toEqual(["gemini-2.5-flash", "gpt-4.1"]);
    expect(evaluation.skipped.some((s) => s.reason.includes("I-18"))).toBe(true);
  });

  it("formats and parses integer micro-USD deterministically", () => {
    expect(formatMicroUsd(0)).toBe("$0.00");
    expect(formatMicroUsd(25_000_000)).toBe("$25.00");
    expect(formatMicroUsd(1_250_000)).toBe("$1.25");
    expect(parseUsdToMicroUsd("25.50")).toBe(25_500_000);
    expect(parseUsdToMicroUsd("")).toBeNull();
  });
});
