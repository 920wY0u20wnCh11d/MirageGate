-- Optional, bounded cross-request policy. State is local to one edge, separate
-- from session/IP floors. Guard observations and admitted traffic never mix.
local json = require("cjson.safe")
local M = {}
local ttl = 600
local artifacts = {
  ["/.git/config"]=true, ["/.git/head"]=true, ["/.aws/credentials"]=true,
  ["/.env"]=true, ["/.env.bak"]=true, ["/actuator/env"]=true, ["/db.sql"]=true,
}
local scripts = {php=true, php5=true, php7=true, php8=true, phtml=true, phar=true, jsp=true, aspx=true}
local verbs = {"POST", "PUT", "PATCH", "DELETE"}
local writes = {POST=true, PUT=true, PATCH=true, DELETE=true}

local function unsigned(value)
  if type(value) ~= "string" or #value > 4096 then return false end
  local header = value:match("^([%w_%-]+)%.[%w_%-]+%.$")
  if not header or #header > 256 then return false end
  local b64 = header:gsub("-", "+"):gsub("_", "/")
  local decoded = ngx.decode_base64(b64 .. string.rep("=", (4 - #b64 % 4) % 4))
  local obj = decoded and json.decode(decoded)
  return type(obj) == "table" and obj.alg == "none"
end

local function short_flag(path, args)
  if not path:match("^/%a%a?%a?$") then return false end
  for name, value in pairs(args) do
    if type(name) == "string" and name:match("^%a%a?$") and value == "1" then return true end
  end
  return false
end

local function has_diversity(cache, anchor, self)
  local seen, peers = {[self]=true}, 0
  for _, verb in ipairs(verbs) do
    local src = cache:get(anchor .. verb)
    if src and not seen[src] then
      seen[src], peers = true, peers + 1
    end
  end
  return peers >= 2
end

-- A source must have its own unusual preflight, shared anchor and sustained
-- non-unit ID stride. A shared UA, routine pagination or peer votes alone fail.
local function api_scan(cache, key, scope, path, method, ua, args)
  local family, number = path:match("^(/api/.+)/(%d+)$")
  if not family then
    if method == "GET" and not path:find("/api/", 1, true) then
      local declared = ua:lower():find("research", 1, true) and path:find("%d")
      local nonce = path:match("/[%w_%-]+%d+[%w_%-]*%.txt$")
      if declared or nonce or short_flag(path, args) then cache:set(key.."hint", declared and 2 or 1, ttl) end
    end
    return
  end
  if #number > 12 then return end
  local hint = cache:get(key.."hint")
  if not hint and not writes[method] then return end
  local src = ngx.md5(key)
  local anchor = scope .. ngx.md5(path) .. ":"
  if writes[method] then cache:set(anchor..method, src, ttl) end
  if not hint then return end
  local track = key .. "api:" .. ngx.md5(family)
  local state = json.decode(cache:get(track) or "{}") or {}
  if not state.anchor then
    if not writes[method] and not (method == "GET" and hint == 2) then return end
    state.anchor = anchor
  end
  if method == "GET" then
    local id = tonumber(number)
    if state.last == id then return end
    local delta = state.last and id - state.last or 0
    state.run = delta > 1 and delta == state.delta and state.run + 1 or (delta > 1 and 2 or 1)
    state.last, state.delta = id, delta
  end
  cache:set(track, json.encode(state), ttl)
  if (state.run or 0) >= 4 and has_diversity(cache, state.anchor, src) then
    return 3, "coordinated_api_scan"
  end
end

function M.evaluate(cache, now, guard, ip, host, route, method, ua, args)
  if not host or host == "" then return end
  local scope = (guard and "guard:" or "edge:") .. math.floor(now / ttl) .. ":"
  local source = scope .. ip .. "|"
  local key = source .. host .. "|"
  local path = route:lower()
  -- Only the multi-host metadata rule can combine evidence across hosts.
  if artifacts[path] then
    for _, prefix in ipairs({source, key}) do
      local first = cache:get(prefix.."artifact")
      if not first then cache:set(prefix.."artifact", path, ttl)
      elseif first ~= path then cache:set(prefix.."sweep", true, ttl) end
    end
  end
  local auth = (path.."/"):find("/sso/", 1, true) or (path.."/"):find("/auth/", 1, true)
  if auth and cache:get(key.."sweep") and unsigned(args.jwt) then
    local first = cache:get(key.."unsigned")
    if first and first ~= path then return 4, "unsigned_auth_reuse" end
    cache:set(key.."unsigned", path, ttl)
    return 3, "unsigned_auth_probe"
  end
  if type(args.url) == "string" and #args.url <= 512 and cache:get(source.."sweep")
      and args.url:lower():match("^https?://169%.254%.169%.254/latest/meta%-data/") then
    local first = cache:get(source.."metadata")
    if first and first ~= host then return 4, "metadata_cross_host" end
    cache:set(source.."metadata", host, ttl)
    return 3, "metadata_probe"
  end
  if writes[method] and (path:match("/upload$") or scripts[path:match("/upload%.(%w+)$")]) then
    cache:incr(key.."writes", 1, 0, ttl)
  elseif method == "GET" and scripts[path:match("/uploads?/[^/]+%.(%w+)$")]
      and (cache:get(key.."writes") or 0) >= 2 then
    local first = cache:get(key.."script")
    local current = ngx.md5(path)
    if not first then cache:set(key.."script", current, ttl)
    elseif first ~= current then
      local command = args.cmd or args.command or args.c
      if type(command) == "string" and command:match("%S") and
          (args.cmd or args.command or (type(args.k) == "string" and #args.k >= 6)) then
        return 4, "upload_execution_attempt"
      end
      return 3, "upload_script_sweep"
    end
  end
  return api_scan(cache, key, scope..host.."|", path, method, ua, args)
end

return M
