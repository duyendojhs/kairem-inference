-- Phase 2 — Post-Outcome atomic budget reconciliation & circuit-breaker update (ADR-006, I-03, I-09, I-17).
--
-- KEYS:
--   KEYS[1] = kairem:v1:{<tid>}:budget
--   KEYS[2] = kairem:v1:{<tid>}:key:<provider>:<key_id>:state
--   KEYS[3] = kairem:v1:{<tid>}:key:<provider>:<key_id>:tpm:<min_bucket>
--   KEYS[4] = kairem:v1:{<tid>}:budget_leases
--   KEYS[5] = kairem:v1:{<tid>}:key:<provider>:<key_id>:probe_leases
--   KEYS[6] = kairem:v1:{<tid>}:settled:<lease_id>
--   KEYS[7] = kairem:v1:{<tid>}:budget_lease_exp
--   KEYS[8] = kairem:v1:{<tid>}:key:<provider>:<key_id>:probe_lease_exp
--
-- ARGV:
--   ARGV[1]  = tenant_prefix ("kairem:v1:{<32-hex>}:")
--   ARGV[2]  = now_ms
--   ARGV[3]  = reserved_micro_usd
--   ARGV[4]  = actual_micro_usd
--   ARGV[5]  = estimated_tokens
--   ARGV[6]  = actual_tokens
--   ARGV[7]  = outcome_code (0 = Success, 1 = TransientError, 2 = PermanentAuthError)
--   ARGV[8]  = failure_threshold
--   ARGV[9]  = cooldown_ms
--   ARGV[10] = lease_id (non-empty segment, no ':')
--   ARGV[11] = budget_cap_micro_usd (<=0 means unset)

local prefix = ARGV[1]
if #KEYS ~= 8
  or type(prefix) ~= "string"
  or #prefix ~= 45
  or not string.match(prefix, "^kairem:v1:{[0-9a-f]+}:$")
  or prefix == "kairem:v1:{00000000000000000000000000000000}:"
then
  return redis.error_reply("ERR_CROSS_TENANT_KEY")
end

for i = 1, #KEYS do
  local key = KEYS[i]
  if type(key) ~= "string" or string.sub(key, 1, #prefix) ~= prefix then
    return redis.error_reply("ERR_CROSS_TENANT_KEY")
  end
end

local now_ms = tonumber(ARGV[2]) or 0
local reserved_micro_usd = tonumber(ARGV[3]) or 0
local actual_micro_usd = tonumber(ARGV[4]) or 0
local estimated_tokens = tonumber(ARGV[5]) or 0
local actual_tokens = tonumber(ARGV[6]) or 0
local outcome_code = tonumber(ARGV[7])
local failure_threshold = tonumber(ARGV[8]) or 1
local cooldown_ms = tonumber(ARGV[9]) or 0
local lease_id = ARGV[10]
local budget_cap = tonumber(ARGV[11]) or 0

if now_ms < 0
  or reserved_micro_usd < 0
  or actual_micro_usd < 0
  or estimated_tokens < 0
  or actual_tokens < 0
  or failure_threshold < 1
  or cooldown_ms < 0
  or budget_cap < 0
  or type(lease_id) ~= "string"
  or #lease_id == 0
  or string.find(lease_id, ":", 1, true) ~= nil
then
  return redis.error_reply("ERR_INVALID_ARG")
end

if outcome_code ~= 0 and outcome_code ~= 1 and outcome_code ~= 2 then
  return redis.error_reply("ERR_INVALID_OUTCOME")
end

local MAX_SAFE_INT = 9007199254740991

-- Pre-validate Redis key types before ANY read/write mutation (I-17).
local function key_type_ok(key, expected)
  local reply = redis.call("TYPE", key)
  local actual = type(reply) == "table" and reply.ok or reply
  return actual == "none" or actual == expected
end

if not key_type_ok(KEYS[1], "hash")
  or not key_type_ok(KEYS[2], "hash")
  or not key_type_ok(KEYS[3], "string")
  or not key_type_ok(KEYS[4], "hash")
  or not key_type_ok(KEYS[5], "hash")
  or not key_type_ok(KEYS[6], "string")
  or not key_type_ok(KEYS[7], "zset")
  or not key_type_ok(KEYS[8], "zset")
then
  return redis.error_reply("ERR_CORRUPT_KEY_TYPE")
end

-- 0. Idempotency check: if this lease_id was already settled or released, return preserved summary.
local existing = redis.call("GET", KEYS[6])
if existing then
  local s_ref, s_brk, s_dis, s_cap, s_spent = string.match(
    existing,
    "^S:(%d+):([01]):([01]):([01]):(%d+)$"
  )
  if s_ref then
    return {
      tonumber(s_ref),
      tonumber(s_brk),
      tonumber(s_dis),
      1,
      tonumber(s_cap),
      tonumber(s_spent),
    }
  end
  local current_spent = tonumber(redis.call("HGET", KEYS[1], "spent_micro_usd")) or 0
  return {0, 0, 0, 1, 0, current_spent}
end

-- Pre-validate cumulative spent bound before ANY mutation so HINCRBY cannot overflow halfway through (I-17).
local current_spent = tonumber(redis.call("HGET", KEYS[1], "spent_micro_usd")) or 0
if actual_micro_usd > MAX_SAFE_INT
  or current_spent < 0
  or current_spent > MAX_SAFE_INT
  or (MAX_SAFE_INT - current_spent) < actual_micro_usd
then
  return redis.error_reply("ERR_SPENT_OVERFLOW")
end

-- 1. Reconcile exact per-lease micro-USD reservation atomically (never underflows or steals other leases).
-- Format large integers with "%.0f" so Lua 5.1 never emits "%.14g" scientific notation (>= 1e14).
local lease_val = redis.call("HGET", KEYS[4], lease_id)
local lease_reserved = 0
if lease_val then
  redis.call("HDEL", KEYS[4], lease_id)
  redis.call("ZREM", KEYS[7], lease_id)
  local res_str = string.match(lease_val, "^(%d+):")
  lease_reserved = tonumber(res_str) or 0
end

local release = 0
if lease_reserved > 0 then
  local current_reserved = tonumber(redis.call("HGET", KEYS[1], "reserved_micro_usd")) or 0
  release = math.min(current_reserved, lease_reserved)
  if release > 0 then
    redis.call("HINCRBY", KEYS[1], "reserved_micro_usd", string.format("%.0f", -release))
  end
end

local new_spent = current_spent
if actual_micro_usd > 0 then
  new_spent = tonumber(
    redis.call("HINCRBY", KEYS[1], "spent_micro_usd", string.format("%.0f", actual_micro_usd))
  ) or (new_spent + actual_micro_usd)
end

local refunded = 0
if release > actual_micro_usd then
  refunded = release - actual_micro_usd
end

local budget_cap_exceeded = 0
if budget_cap > 0 and actual_micro_usd > 0 and new_spent > budget_cap then
  budget_cap_exceeded = 1
end

-- 2. Reconcile TPM delta if actual token usage exceeded estimate.
if actual_tokens > estimated_tokens then
  local delta_tokens = actual_tokens - estimated_tokens
  redis.call("INCRBY", KEYS[3], string.format("%.0f", delta_tokens))
  redis.call("EXPIRE", KEYS[3], 120)
end

-- 3. Remove probe lease (if any) and update key health / circuit-breaker state.
local removed_probe = redis.call("HDEL", KEYS[5], lease_id)
if removed_probe > 0 then
  redis.call("ZREM", KEYS[8], lease_id)
end
local remaining_probes = tonumber(redis.call("HLEN", KEYS[5])) or 0

local breaker_opened = 0
local key_disabled_alert = 0

if outcome_code == 0 then
  if remaining_probes > 0 then
    redis.call("DEL", KEYS[5])
    redis.call("DEL", KEYS[8])
  end
  redis.call("HSET", KEYS[2], "failures", 0, "cooldown_until_ms", 0, "half_open_inflight", 0)
elseif outcome_code == 1 then
  local prev_cooldown = tonumber(redis.call("HGET", KEYS[2], "cooldown_until_ms")) or 0
  local was_half_open = (removed_probe > 0) or (prev_cooldown > 0 and prev_cooldown <= now_ms)

  local failures = redis.call("HINCRBY", KEYS[2], "failures", 1)
  if failures >= failure_threshold or was_half_open then
    if remaining_probes > 0 then
      redis.call("DEL", KEYS[5])
      redis.call("DEL", KEYS[8])
    end
    redis.call(
      "HSET",
      KEYS[2],
      "cooldown_until_ms",
      string.format("%.0f", now_ms + cooldown_ms),
      "half_open_inflight",
      0
    )
    breaker_opened = 1
  elseif removed_probe > 0 then
    redis.call("HSET", KEYS[2], "half_open_inflight", remaining_probes)
  end
elseif outcome_code == 2 then
  if remaining_probes > 0 then
    redis.call("DEL", KEYS[5])
    redis.call("DEL", KEYS[8])
  end
  redis.call("HSET", KEYS[2], "disabled", 1, "half_open_inflight", 0)
  key_disabled_alert = 1
end

-- Persist idempotent settlement summary so replays preserve refund & operator alert flags.
redis.call(
  "SET",
  KEYS[6],
  string.format(
    "S:%.0f:%d:%d:%d:%.0f",
    refunded,
    breaker_opened,
    key_disabled_alert,
    budget_cap_exceeded,
    new_spent
  ),
  "EX",
  3600
)

return {refunded, breaker_opened, key_disabled_alert, 0, budget_cap_exceeded, new_spent}
