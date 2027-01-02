import { describe, expect, it } from "vitest";
import {
  REDACTED_VALUE,
  computeKeyFingerprint,
  maskApiKey,
  redactObject,
  redactSecrets,
} from "@/lib/redaction";

describe("I-02 Secret Redaction", () => {
  it("redacts Authorization Bearer headers, x-api-key, sk-*, km_*, and ntok_* tokens", () => {
    const openaiKey = ["sk", "proj", "fixture0000000000"].join("-");
    const anthropicKey = ["sk", "ant", "api03", "fixture0000000"].join("-");
    const googleKey = ["AIzaSy", "FixtureKeyValue000000000000"].join("");
    const kairemKey = ["km", "live", "fixture", "00000000"].join("_");
    const nodeToken = ["ntok", "live", "fixture00000000"].join("_");

    const rawLog = [
      `Authorization: Bearer ${openaiKey}`,
      `x-api-key: ${anthropicKey}`,
      `x-goog-api-key=${googleKey}`,
      `kairem_key=${kairemKey}`,
      `node_token=${nodeToken}`,
    ].join("\n");

    const sanitized = redactSecrets(rawLog);

    expect(sanitized).not.toContain(openaiKey);
    expect(sanitized).not.toContain(anthropicKey);
    expect(sanitized).not.toContain(googleKey);
    expect(sanitized).not.toContain(kairemKey);
    expect(sanitized).not.toContain(nodeToken);
    expect(sanitized).toContain(REDACTED_VALUE);
  });

  it("redacts JSON secret values containing escaped quotes completely", () => {
    const rawJson = `{"api_key":"part1\\"still-secret\\\\tail","password":"pw\\"12345","ok":"visible"}`;
    const sanitized = redactSecrets(rawJson);

    expect(sanitized).not.toContain("part1");
    expect(sanitized).not.toContain("still-secret");
    expect(sanitized).not.toContain("tail");
    expect(sanitized).not.toContain("pw");
    expect(sanitized).not.toContain("12345");
    expect(sanitized).toBe(`{"api_key":"${REDACTED_VALUE}","password":"${REDACTED_VALUE}","ok":"visible"}`);
  });

  it("redacts secrets inside nested objects and blocks prototype pollution keys", () => {
    const apiKey = ["sk", "live", "fixture00000000"].join("-");
    const kairemKey = ["km", "prod", "fixture0000"].join("_");
    const nodeToken = ["ntok", "fixture0000"].join("_");
    const untrusted = JSON.parse(
      `{"__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"bad":2},"headers":{"authorization":"Bearer fixture-bearer-value","x-api-key":"${apiKey}"},"detail":"Rejected ${kairemKey} and ${nodeToken}"}`
    ) as Record<string, unknown>;

    const redacted = redactObject(untrusted) as {
      headers: { authorization: string; "x-api-key": string };
      detail: string;
    };

    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(redacted, "__proto__")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(redacted, "constructor")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(redacted, "prototype")).toBe(false);
    expect(redacted.headers.authorization).toBe(REDACTED_VALUE);
    expect(redacted.headers["x-api-key"]).toBe(REDACTED_VALUE);
    expect(redacted.detail).not.toContain(kairemKey);
    expect(redacted.detail).not.toContain(nodeToken);
  });

  it("masks BYOK keys to only the final 4 characters and hides short keys entirely", () => {
    const masked = maskApiKey(["sk", "live", "fixture", "key", "9f4a"].join("-"));
    expect(masked).toBe("••••••••9f4a");
    expect(masked).not.toContain("sk-live");
    expect(masked).not.toContain("fixture");

    expect(maskApiKey("short")).toBe("••••••••");
    expect(maskApiKey("   ")).toBe("");
  });

  it("produces deterministic non-reversible key fingerprints", () => {
    const secret = ["sk", "ant", "fixture", "value", "2027"].join("-");
    const fp1 = computeKeyFingerprint(secret);
    const fp2 = computeKeyFingerprint(secret);
    const fpOther = computeKeyFingerprint(["sk", "ant", "fixture", "value", "2028"].join("-"));

    expect(fp1).toBe(fp2);
    expect(fp1).not.toBe(fpOther);
    expect(fp1.startsWith("fp_")).toBe(true);
    expect(fp1).not.toContain("fixture");
  });
});
