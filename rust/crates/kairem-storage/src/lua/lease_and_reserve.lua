-- Phase 1 — Pre-Dispatch atomic lease & budget reservation (ADR-006, I-03, I-09, I-17).
--
-- KEYS:
--   KEYS[1] = kairem:v1:{<tid>}:budget
--   KEYS[2] = kairem:v1:{<tid>}:key:<provider>:<key_id>:state
--   KEYS[3] = kairem:v1:{<tid>}:key:<provider>:<key_id>:rpm:<min_bucket>
--   KEYS[4] = kairem:v1:{<tid>}:key:<provider>:<key_id>:tpm:<min_bucket>
--   KEYS[5] = kairem:v1:{<tid>}:key:<provider>:<key_id>:rpd:<day_bucket>
--
-- ARGV:
--   ARGV[1]  = tenant_prefix ("kairem:v1:{<32-hex>}:")
--   ARGV[2]  = now_ms
--   ARGV[3]  = rpm_limit (<0 disables check)
--   ARGV[4]  = tpm_limit (<0 disables check)
--   ARGV[5]  = rpd_limit (<0 disables check)
--   ARGV[6]  = estimated_tokens
--   ARGV[7]  = preemptive_pct (1..=100, default 85)
--   ARGV[8]  = half_open_probes
--   ARGV[9]  = is_paid (0 or 1)
--   ARGV[10] = budget_cap_micro_usd (<=0 means unset)
--   ARGV[11] = reserve_micro_usd

local prefix = ARGV[1]
if #KEYS ~= 5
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
local rpm_limit = tonumber(ARGV[3]) or -1
local tpm_limit = tonumber(ARGV[4]) or -1
local rpd_limit = tonumber(ARGV[5]) or -1
local estimated_tokens = tonumber(ARGV[6]) or 0
local preemptive_pct = tonumber(ARGV[7]) or 85
local half_open_probes = tonumber(ARGV[8]) or 1
local is_paid = tonumber(ARGV[9]) or 0
local budget_cap = tonumber(ARGV[10]) or 0
local reserve_micro_usd = tonumber(ARGV[11]) or 0

if now_ms < 0
  or estimated_tokens < 0
  or preemptive_pct < 1
  or preemptive_pct > 100
  or half_open_probes < 0
  or reserve_micro_usd < 0
then
  return redis.error_reply("ERR_INVALID_ARG")
end

-- 1. Key disabled check (permanent 401/403).
local state = redis.call("HMGET", KEYS[2], "disabled", "cooldown_until_ms", "half_open_inflight")
local disabled = tonumber(state[1]) or 0
local cooldown_until_ms = tonumber(state[2]) or 0
local half_open_inflight = tonumber(state[3]) or 0

if disabled ~= 0 then
  return {"KEY_DISABLED", 0}
end

-- 2. Cooldown / circuit breaker & half-open probe gate.
local is_half_open_probe = false
if cooldown_until_ms > now_ms then
  return {"COOLDOWN", cooldown_until_ms}
elseif cooldown_until_ms > 0 then
  if half_open_probes <= 0 or half_open_inflight >= half_open_probes then
    return {"COOLDOWN", cooldown_until_ms}
  end
  is_half_open_probe = true
end

-- 3. RPM / TPM / RPD checks: hard limits first, then pre-emptive rotation threshold.
local rpm_used = tonumber(redis.call("GET", KEYS[3])) or 0
local tpm_used = tonumber(redis.call("GET", KEYS[4])) or 0
local rpd_used = tonumber(redis.call("GET", KEYS[5])) or 0

if rpm_limit >= 0 and (rpm_used >= rpm_limit or (rpm_used + 1) > rpm_limit) then
  return {"RATE_LIMITED", 0}
end
if tpm_limit >= 0 and (tpm_used >= tpm_limit or (tpm_used + estimated_tokens) > tpm_limit) then
  return {"RATE_LIMITED", 0}
end
if rpd_limit >= 0 and (rpd_used >= rpd_limit or (rpd_used + 1) > rpd_limit) then
  return {"RATE_LIMITED", 0}
end

if rpm_limit >= 0 and (rpm_used * 100) >= (rpm_limit * preemptive_pct) then
  return {"PREEMPTED_85PCT", 0}
end
if tpm_limit >= 0 and (tpm_used * 100) >= (tpm_limit * preemptive_pct) then
  return {"PREEMPTED_85PCT", 0}
end
if rpd_limit >= 0 and (rpd_used * 100) >= (rpd_limit * preemptive_pct) then
  return {"PREEMPTED_85PCT", 0}
end

-- 4. Paid budget reservation check (fail-closed per I-17).
local actual_reserved = 0
if is_paid == 1 then
  if budget_cap <= 0 then
    return {"CAP_UNSET", 0}
  end
  local budget = redis.call("HMGET", KEYS[1], "spent_micro_usd", "reserved_micro_usd")
  local spent = tonumber(budget[1]) or 0
  local reserved = tonumber(budget[2]) or 0
  local committed = spent + reserved
  if (committed + reserve_micro_usd) > budget_cap then
    return {"BUDGET_EXCEEDED", committed}
  end
  actual_reserved = reserve_micro_usd
end

-- 5. All checks passed: commit budget reservation, quota counters, and half-open probe atomically.
-- Format large integers with "%.0f" so Lua 5.1 never emits "%.14g" scientific notation (>= 1e14).
if is_paid == 1 and actual_reserved > 0 then
  redis.call("HINCRBY", KEYS[1], "reserved_micro_usd", string.format("%.0f", actual_reserved))
end

redis.call("INCRBY", KEYS[3], 1)
redis.call("EXPIRE", KEYS[3], 120)

if estimated_tokens > 0 then
  redis.call("INCRBY", KEYS[4], string.format("%.0f", estimated_tokens))
  redis.call("EXPIRE", KEYS[4], 120)
end

redis.call("INCRBY", KEYS[5], 1)
redis.call("EXPIRE", KEYS[5], 172800)

if is_half_open_probe then
  redis.call("HINCRBY", KEYS[2], "half_open_inflight", 1)
end

return {"LEASED", actual_reserved}
