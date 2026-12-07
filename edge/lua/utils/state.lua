-- Valkey persistence for actor state.
-- The hot path uses ngx.shared (bounded, in-memory, fail-open). Valkey holds a
-- durable snapshot so an edge restart does not reset an actor's tier or world.
-- Every call is bounded to 100 ms and failures are ignored: a Valkey outage
-- must never take the decoy perimeter down.
local redis = require("resty.redis")
local cjson = require("cjson.safe")
local _M = {}

function _M.connect(timeout_ms)
  local r = redis:new()
  r:set_timeout(tonumber(timeout_ms) or 100)
  local host = os.getenv("VALKEY_HOST") or "valkey"
  local port = tonumber(os.getenv("VALKEY_PORT")) or 6379
  local ok = r:connect(host, port)
  if not ok then
    r:close()
    return nil
  end
  local user = os.getenv("VALKEY_USER")
  local pass = os.getenv("VALKEY_PASS")
  if pass and #pass > 0 then
    local aok
    if user and #user > 0 then
      aok = r:auth(user, pass)
    else
      aok = r:auth(pass)
    end
    if not aok then
      r:close()
      return nil
    end
  end
  return r
end

local function release(r)
  if r then
    pcall(r.set_keepalive, r, 1000, 100)
  end
end

-- Hydration MERGES, never overwrites: concurrent requests may have escalated
-- the actor while this cosocket round-trip was in flight, so a stale snapshot
-- must not downgrade tier/turns/probes or switch a locked seed.
local function raise(cache, key, value, ttl)
  local cur = tonumber(cache:get(key))
  if cur == nil or value > cur then
    cache:set(key, value, ttl)
  end
end

local function keep(cache, key, value, ttl)
  if cache:get(key) == nil and value ~= nil then
    cache:set(key, value, ttl)
  end
end

function _M.hydrate(actor_key, ttl)
  local cache = ngx.shared.mirage_sessions
  local r = _M.connect(100)
  if not r then
    return nil
  end
  local ok, raw = pcall(r.get, r, "sess:" .. actor_key)
  release(r)
  if not ok or type(raw) ~= "string" then
    return nil
  end
  local decoded = cjson.decode(raw)
  if type(decoded) ~= "table" then
    return nil
  end
  local state = {
    tier = tonumber(decoded.tier) or 0,
    seed = decoded.seed,
    turns = tonumber(decoded.turns) or 0,
    probes = tonumber(decoded.probes) or 0,
    own_tier = tonumber(decoded.own_tier) or 0,
    first_seen = tonumber(decoded.first_seen) or ngx.time(),
  }
  raise(cache, "tier:" .. actor_key, state.tier, ttl)
  raise(cache, "turns:" .. actor_key, state.turns, ttl)
  raise(cache, "probes:" .. actor_key, state.probes, ttl)
  raise(cache, "owntier:" .. actor_key, state.own_tier, ttl)
  keep(cache, "first_seen:" .. actor_key, state.first_seen, ttl)
  if type(state.seed) == "string" and state.seed ~= "" then
    keep(cache, "seed:" .. actor_key, state.seed, ttl)
  end
  return state
end

function _M.hydrate_ip(ip, ttl)
  local cache = ngx.shared.mirage_sessions
  local r = _M.connect(100)
  if not r then
    return nil
  end
  local ok, raw = pcall(r.get, r, "sess:ip:" .. ip)
  release(r)
  if not ok then
    return nil
  end
  local tier = tonumber(raw) or 0
  raise(cache, "iptier:" .. ip, tier, ttl)
  return tier
end

function _M.save_ip(r, ip, tier, ttl)
  if not r then
    return false
  end
  local ok = pcall(r.set, r, "sess:ip:" .. ip, tostring(tier), "EX", ttl)
  return ok == true
end

function _M.save(r, actor_key, snapshot, ttl)
  if not r then
    return false
  end
  local ok = pcall(r.set, r, "sess:" .. actor_key, cjson.encode(snapshot), "EX", ttl)
  return ok == true
end

return _M
