-- Asynchronous telemetry: XADD to the Valkey stream and persist a session
-- snapshot. Runs in ngx.timer.at(0) so the request path never blocks on Redis.
local state = require("utils.state")
local telemetry = require("utils.telemetry")

local ctx = ngx.ctx.mirage
if not ctx or ctx.allow then
  return
end
local function save_session(r)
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
  hunt = require("utils.hunt").observe(ctx.route, ctx.method, ctx.signals,
    package.loaded["mirage_salt"] or "miragegate-dev-salt"),
}

telemetry.schedule(payload, save_session)
