-- Best-effort telemetry from the access and log phases.
local cjson = require("cjson.safe")
local redis = require("resty.redis")
local state = require("utils.state")
local _M = {}

redis.add_commands("xadd")

local function emit(premature, payload, save_session)
  if premature then return end
  local cache = ngx.shared.mirage_cache
  local encoded = cjson.encode(payload)
  if not encoded then return end
  local connection, err = state.connect(100)
  if not connection then
    cache:incr("telemetry_errors", 1, 0, 60)
    if package.loaded["mirage_verbose"] then
      ngx.log(ngx.WARN, "miragegate: [verbose] valkey connect failed: ", tostring(err or "unknown"))
    end
    return
  end
  local called, id, xadd_err = pcall(connection.xadd, connection, "ioc:events", "MAXLEN", "~", 50000, "*", "payload", encoded)
  if not called or not id or id == ngx.null then
    cache:incr("telemetry_errors", 1, 0, 60)
    if package.loaded["mirage_verbose"] then
      ngx.log(ngx.WARN, "miragegate: [verbose] valkey xadd failed: ", tostring(xadd_err or id or "unknown"))
    end
  end
  if save_session then save_session(connection) end
  pcall(connection.set_keepalive, connection, 1000, 100)
end

function _M.schedule(payload, save_session)
  local ok, err = ngx.timer.at(0, emit, payload, save_session)
  if not ok then
    ngx.shared.mirage_cache:incr("telemetry_timer_errors", 1, 0, 60)
    ngx.log(ngx.ERR, "miragegate: failed to schedule telemetry timer: ", err)
  end
  return ok
end

return _M
