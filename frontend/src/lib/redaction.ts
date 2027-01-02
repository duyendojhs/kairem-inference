/**
 * I-02 Zero Secret Leakage helpers.
 * Redacts credentials from logs, errors, previews, and UI displays,
 * and masks BYOK provider keys immediately after submission.
 */

export const REDACTED_VALUE = "[REDACTED]";

const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const SECRET_PATTERNS: ReadonlyArray<{ pattern: RegExp; replacement: string }> = [
  // JSON-quoted sensitive keys (supports escaped quotes inside string values)
  {
    pattern:
      /("(?:authorization|x-api-key|x-goog-api-key|api_key|apiKey|node_token|nodeToken|secret|password)"\s*:\s*")((?:\\.|[^"\\])*)(")/gi,
    replacement: `$1${REDACTED_VALUE}$3`,
  },
  // HTTP headers & key-value pairs (Authorization, x-api-key, x-goog-api-key, api_key)
  {
    pattern: /(\bauthorization\b\s*[:=]\s*)(["']?)(?:bearer\s+|basic\s+)?[^\s"',;}\]]+\2/gi,
    replacement: `$1$2${REDACTED_VALUE}$2`,
  },
  {
    pattern:
      /(\b(?:x-api-key|x-goog-api-key|api[-_]?key|node[-_]?token|client[-_]?secret)\b\s*[:=]\s*)(["']?)[^\s"',;}\]]+\2/gi,
    replacement: `$1$2${REDACTED_VALUE}$2`,
  },
  // Standalone Bearer tokens
  {
    pattern: /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}/gi,
    replacement: `$1${REDACTED_VALUE}`,
  },
  // Provider & Kairem secret prefixes: sk-*, km_*, ntok_*, AIza*, gsk_*, xai-*, ghp_*
  {
    pattern: /\bsk-(?:proj-|ant-|live-|test-|svcacct-)?[A-Za-z0-9._-]{8,}\b/g,
    replacement: REDACTED_VALUE,
  },
  {
    pattern: /\bkm_[A-Za-z0-9._-]{4,}\b/g,
    replacement: REDACTED_VALUE,
  },
  {
    pattern: /\bntok_[A-Za-z0-9._-]{4,}\b/g,
    replacement: REDACTED_VALUE,
  },
  {
    pattern: /\bAIza[0-9A-Za-z_-]{16,}\b/g,
    replacement: REDACTED_VALUE,
  },
  {
    pattern: /\b(?:gsk_|ghp_|gho_|xai-)[A-Za-z0-9._-]{10,}\b/g,
    replacement: REDACTED_VALUE,
  },
];

const SENSITIVE_FIELD_RE =
  /^(?:authorization|x-api-key|x-goog-api-key|api[-_]?key|apikey|secret|token|node[-_]?token|nodetoken|password|private[-_]?key)$/i;

/**
 * Redacts Authorization headers, x-api-key values, sk-*, km_*, ntok_*, and provider secrets
 * from any displayed log, preview, or error string (I-02).
 */
export function redactSecrets(input: string): string {
  if (!input) {
    return input;
  }
  let output = input;
  for (const { pattern, replacement } of SECRET_PATTERNS) {
    output = output.replace(pattern, replacement);
  }
  return output;
}

/**
 * Masks a BYOK API key or node token immediately after submission.
 * Never exposes more than the final 4 characters (and returns a fixed mask for short values).
 */
export function maskApiKey(rawKey: string): string {
  const trimmed = rawKey.trim();
  if (trimmed.length === 0) {
    return "";
  }
  if (trimmed.length <= 8) {
    return "••••••••";
  }
  const last4 = trimmed.slice(-4);
  return `••••••••${last4}`;
}

/**
 * Computes a deterministic, non-reversible display fingerprint (FNV-1a 64-bit hex)
 * so the UI can identify keys without retaining raw secrets in component state.
 */
export function computeKeyFingerprint(rawKey: string): string {
  const trimmed = rawKey.trim();
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask64 = 0xffffffffffffffffn;
  for (let i = 0; i < trimmed.length; i += 1) {
    hash ^= BigInt(trimmed.charCodeAt(i));
    hash = (hash * prime) & mask64;
  }
  return `fp_${hash.toString(16).padStart(16, "0").slice(0, 12)}`;
}

/**
 * Recursively redacts sensitive fields and secret tokens in plain objects/arrays
 * while stripping dangerous prototype keys to prevent prototype pollution.
 */
export function redactObject<T>(value: T): T {
  if (typeof value === "string") {
    return redactSecrets(value) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactObject(item)) as T;
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_OBJECT_KEYS.has(k)) {
        continue;
      }
      const nextVal = SENSITIVE_FIELD_RE.test(k) ? REDACTED_VALUE : redactObject(v);
      Object.defineProperty(out, k, {
        value: nextVal,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out as T;
  }
  return value;
}
