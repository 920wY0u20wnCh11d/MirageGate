-- Asynchronous telemetry: XADD to the Valkey stream and persist a session
-- snapshot. Runs in ngx.timer.at(0) so the request path never blocks on Redis.
local cjson = require("cjson.safe")
local redis = require("resty.redis")
local state = require("utils.state")

-- resty.redis only auto-generates methods for a small common command set.
-- Register the stream command we need (Redis Streams API).
redis.add_commands("xadd")

local ctx = ngx.ctx.mirage
if not ctx or ctx.allow then
  return
end
local verbose = package.loaded["mirage_verbose"] == true

local function emit(premature, payload)
  if premature then
    return
  end
  local r, conn_err = state.connect(100)
  if not r then
    ngx.shared.mirage_cache:incr("telemetry_errors", 1, 0, 60)
    if verbose then
      ngx.log(ngx.WARN, "miragegate: [verbose] valkey connect failed: ", tostring(conn_err or "unknown"))
    end
    return
  end
  local encoded = cjson.encode(payload)
  if type(encoded) ~= "string" then
    pcall(r.set_keepalive, r, 1000, 100)
    return
  end
  local ok, xadd_err = pcall(r.xadd, r, "ioc:events", "MAXLEN", "~", 50000, "*", "payload", encoded)
  if not ok then
    ngx.shared.mirage_cache:incr("telemetry_errors", 1, 0, 60)
    if verbose then
      ngx.log(ngx.WARN, "miragegate: [verbose] valkey xadd failed: ", tostring(xadd_err or "unknown"))
    end
  end
  state.save_ip(r, ctx.ip_floor_key or ctx.ip, ctx.tier, ctx.ttl or 3600)
  if ctx.tier >= 1 then
    state.save(r, ctx.actor_key, {
      tier = ctx.tier,
      seed = ctx.seed,
      turns = ctx.turns,
      probes = ctx.probe_count,
      own_tier = ctx.own_tier,
      first_seen = ctx.first_seen,
      last_seen = ngx.time(),
    }, ctx.ttl or 3600)
  end
  pcall(r.set_keepalive, r, 1000, 100)
end

local payload = {
  tier = ctx.tier_name,
  tier_num = ctx.tier,
  score = ctx.score,
  independent = ctx.independent,
  turns = ctx.turns or 0,
  probe_count = ctx.probe_count or 0,
  signals = (ctx.signals and ctx.signals.list) or "",
  session_id = ctx.session_id,
  actor_key = ctx.actor_key,
  seed = ctx.seed or "",
  ip = ctx.ip,
  host = ctx.host or "",
  uri = ctx.uri,
  method = ctx.method,
  ua = ctx.ua,
  args = ctx.args_clean or "",
  rotation_hint = ctx.rotation_hint == true,
  own_tier = ctx.own_tier or 0,
  ip_floor_used = ctx.ip_floor_used == true,
  ja4 = (ctx.ja4 and ctx.ja4 ~= "") and ctx.ja4 or nil,
  status = ngx.status,
  ts = ngx.time(),
  request_id = require("utils.sanitize").clean(ngx.var.request_id, 64),
}

local ok, err = ngx.timer.at(0, emit, payload)
if not ok then
  ngx.shared.mirage_cache:incr("telemetry_timer_errors", 1, 0, 60)
  ngx.log(ngx.ERR, "miragegate: failed to schedule telemetry timer: ", err)
end
