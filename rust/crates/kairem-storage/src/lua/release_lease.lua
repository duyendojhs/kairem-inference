-- Cancel / Drop-safe atomic lease release without circuit-breaker penalty (ADR-006, I-03, I-17).
--
-- KEYS:
--   KEYS[1] = kairem:v1:{<tid>}:budget
--   KEYS[2] = kairem:v1:{<tid>}:key:<provider>:<key_id>:state
--   KEYS[3] = kairem:v1:{<tid>}:budget_leases
--   KEYS[4] = kairem:v1:{<tid>}:key:<provider>:<key_id>:probe_leases
--   KEYS[5] = kairem:v1:{<tid>}:settled:<lease_id>
--   KEYS[6] = kairem:v1:{<tid>}:budget_lease_exp
--   KEYS[7] = kairem:v1:{<tid>}:key:<provider>:<key_id>:probe_lease_exp
--
-- ARGV:
--   ARGV[1] = tenant_prefix ("kairem:v1:{<32-hex>}:")
--   ARGV[2] = lease_id (non-empty segment, no ':')

local prefix = ARGV[1]
if #KEYS ~= 7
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

local lease_id = ARGV[2]
if type(lease_id) ~= "string"
  or #lease_id == 0
  or string.find(lease_id, ":", 1, true) ~= nil
then
  return redis.error_reply("ERR_INVALID_ARG")
end

-- 0. Idempotency claim: if this lease_id was already settled or released, return immediately.
local claimed = redis.call("SET", KEYS[5], "1", "NX", "EX", 3600)
if not claimed then
  return {0, 0, 1}
end

-- 1. Release exact per-lease micro-USD reservation (never underflows or touches other leases).
local lease_val = redis.call("HGET", KEYS[3], lease_id)
local lease_reserved = 0
if lease_val then
  redis.call("HDEL", KEYS[3], lease_id)
  redis.call("ZREM", KEYS[6], lease_id)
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

-- 2. Release half-open probe slot (if any) without incrementing failures or opening breaker.
local removed_probe = redis.call("HDEL", KEYS[4], lease_id)
if removed_probe > 0 then
  redis.call("ZREM", KEYS[7], lease_id)
  local remaining_probes = tonumber(redis.call("HLEN", KEYS[4])) or 0
  redis.call("HSET", KEYS[2], "half_open_inflight", remaining_probes)
end

return {release, removed_probe > 0 and 1 or 0, 0}
