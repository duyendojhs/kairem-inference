-- Phase 1 — Pre-Dispatch atomic lease & budget reservation (ADR-006, I-03, I-09, I-17).
--
-- KEYS:
--   KEYS[1] = kairem:v1:{<tid>}:budget
--   KEYS[2] = kairem:v1:{<tid>}:key:<provider>:<key_id>:state
--   KEYS[3] = kairem:v1:{<tid>}:key:<provider>:<key_id>:rpm:<min_bucket>
--   KEYS[4] = kairem:v1:{<tid>}:key:<provider>:<key_id>:tpm:<min_bucket>
--   KEYS[5] = kairem:v1:{<tid>}:key:<provider>:<key_id>:rpd:<day_bucket>
--   KEYS[6]  = kairem:v1:{<tid>}:budget_leases
--   KEYS[7]  = kairem:v1:{<tid>}:key:<provider>:<key_id>:probe_leases
--   KEYS[8]  = kairem:v1:{<tid>}:settled:<lease_id>
--   KEYS[9]  = kairem:v1:{<tid>}:budget_lease_exp
--   KEYS[10] = kairem:v1:{<tid>}:key:<provider>:<key_id>:probe_lease_exp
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
--   ARGV[12] = lease_id (non-empty segment, no ':')
--   ARGV[13] = lease_ttl_ms (>= 1)

local prefix = ARGV[1]
if #KEYS ~= 10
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
local lease_id = ARGV[12]
local lease_ttl_ms = tonumber(ARGV[13]) or 0

if now_ms < 0
  or estimated_tokens < 0
  or preemptive_pct < 1
  or preemptive_pct > 100
  or half_open_probes < 0
  or reserve_micro_usd < 0
  or type(lease_id) ~= "string"
  or #lease_id == 0
  or string.find(lease_id, ":", 1, true) ~= nil
  or lease_ttl_ms < 1
then
  return redis.error_reply("ERR_INVALID_ARG")
end

-- 0. Lazy O(log N) bounded orphan reaping before duplicate/cooldown/budget checks.
-- Format large integers with "%.0f" so Lua 5.1 never emits "%.14g" scientific notation (>= 1e14).
local now_score = string.format("%.0f", now_ms)
local expired_budget = redis.call("ZRANGEBYSCORE", KEYS[9], "-inf", now_score, "LIMIT", 0, 32)
if #expired_budget > 0 then
  local current_reserved = nil
  local total_release = 0
  for i = 1, #expired_budget do
    local lid = expired_budget[i]
    redis.call("ZREM", KEYS[9], lid)
    local val = redis.call("HGET", KEYS[6], lid)
    if val then
      redis.call("HDEL", KEYS[6], lid)
      local res_str = string.match(val, "^(%d+):")
      local entry_res = tonumber(res_str) or 0
      if entry_res > 0 then
        if current_reserved == nil then
          current_reserved = tonumber(redis.call("HGET", KEYS[1], "reserved_micro_usd")) or 0
        end
        local release = math.min(current_reserved, entry_res)
        current_reserved = current_reserved - release
        total_release = total_release + release
      end
    end
  end
  if total_release > 0 then
    redis.call("HINCRBY", KEYS[1], "reserved_micro_usd", string.format("%.0f", -total_release))
  end
end

local expired_probes = redis.call("ZRANGEBYSCORE", KEYS[10], "-inf", now_score, "LIMIT", 0, 32)
local reaped_probes = 0
for i = 1, #expired_probes do
  local lid = expired_probes[i]
  redis.call("ZREM", KEYS[10], lid)
  if redis.call("HDEL", KEYS[7], lid) > 0 then
    reaped_probes = reaped_probes + 1
  end
end
local active_probes = tonumber(redis.call("HLEN", KEYS[7])) or 0
if reaped_probes > 0 then
  redis.call("HSET", KEYS[2], "half_open_inflight", active_probes)
end

-- Duplicate active or already-settled lease guard.
if redis.call("HEXISTS", KEYS[6], lease_id) == 1
  or redis.call("HEXISTS", KEYS[7], lease_id) == 1
  or redis.call("EXISTS", KEYS[8]) == 1
then
  return redis.error_reply("ERR_DUPLICATE_LEASE")
end

-- 1. Key disabled check (permanent 401/403).
local state = redis.call("HMGET", KEYS[2], "disabled", "cooldown_until_ms")
local disabled = tonumber(state[1]) or 0
local cooldown_until_ms = tonumber(state[2]) or 0

if disabled ~= 0 then
  return {"KEY_DISABLED", 0}
end

-- 2. Cooldown / circuit breaker & half-open probe gate.
local is_half_open_probe = false
if cooldown_until_ms > now_ms then
  return {"COOLDOWN", cooldown_until_ms}
elseif cooldown_until_ms > 0 then
  if half_open_probes <= 0 or active_probes >= half_open_probes then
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

-- 5. All checks passed: commit budget reservation, lease records, quota counters, and probe atomically.
local expires_at_ms = now_ms + lease_ttl_ms
local expires_at_str = string.format("%.0f", expires_at_ms)
if is_paid == 1 and actual_reserved > 0 then
  redis.call("HINCRBY", KEYS[1], "reserved_micro_usd", string.format("%.0f", actual_reserved))
  redis.call(
    "HSET",
    KEYS[6],
    lease_id,
    string.format("%.0f:%s", actual_reserved, expires_at_str)
  )
  redis.call("ZADD", KEYS[9], expires_at_str, lease_id)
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
  redis.call("HSET", KEYS[7], lease_id, expires_at_str)
  redis.call("ZADD", KEYS[10], expires_at_str, lease_id)
  redis.call("HSET", KEYS[2], "half_open_inflight", active_probes + 1)
end

return {"LEASED", actual_reserved}
