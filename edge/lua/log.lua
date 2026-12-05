local redis = require("resty.redis")
local cjson = require("cjson.safe")

local function emit(premature, payload)
  if premature then
    return
  end
  local r = redis:new()
  r:set_timeout(100)
  local ok = r:connect(os.getenv("VALKEY_HOST") or "valkey", tonumber(os.getenv("VALKEY_PORT") or "6379"))
  if not ok then
    return
  end
  local user = os.getenv("VALKEY_USER")
  local pass = os.getenv("VALKEY_PASS")
  if user and pass and #user > 0 then
    r:auth(user, pass)
  end
  r:xadd("ioc:events", "MAXLEN", "~", 50000, "*", "payload", cjson.encode(payload))
  r:set_keepalive(5000, 20)
end

local ctx = ngx.ctx.mirage
if not ctx then
  return
end
ngx.timer.at(0, emit, {
  tier = ctx.tier,
  score = ctx.score,
  session_id = ctx.session_id,
  seed = ctx.seed,
  ip = ctx.ip,
  uri = ctx.uri,
  ua = ctx.ua,
  ts = ngx.now()
})
