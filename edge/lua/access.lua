local signals = require("utils.signals")
local sanitize = require("utils.sanitize")
local bit = require("bit")

local function ipv4_to_u32(ip)
  local a, b, c, d = string.match(ip or "", "^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then
    return nil
  end
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  if not a or not b or not c or not d then
    return nil
  end
  if a > 255 or b > 255 or c > 255 or d > 255 then
    return nil
  end
  return bit.bor(bit.lshift(a, 24), bit.lshift(b, 16), bit.lshift(c, 8), d)
end

local function cidr_match(ip, cidr)
  local base, prefix = string.match(cidr or "", "^([%d%.]+)/(%d+)$")
  prefix = tonumber(prefix)
  if not base or not prefix or prefix < 0 or prefix > 32 then
    return false
  end
  local ip_u32 = ipv4_to_u32(ip)
  local base_u32 = ipv4_to_u32(base)
  if not ip_u32 or not base_u32 then
    return false
  end
  if prefix == 0 then
    return true
  end
  local mask = bit.lshift(0xffffffff, 32 - prefix)
  return bit.band(ip_u32, mask) == bit.band(base_u32, mask)
end

local function ip_allowed(ip)
  local allow = package.loaded["mirage_allowlist"] or {}
  for _, cidr in ipairs(allow) do
    if cidr_match(ip, cidr) or cidr == ip then
      return true
    end
  end
  return false
end

local uri = sanitize.clean(ngx.var.uri, 512)
local ua = sanitize.clean(ngx.var.http_user_agent, 256)
local ip = sanitize.clean(ngx.var.remote_addr, 64)
local dry_run = (os.getenv("MIRAGE_DRY_RUN") or "true") == "true"

if ip_allowed(ip) then
  ngx.ctx.mirage = { tier = "ALLOW", score = 0, signals = {}, dry_run = dry_run }
  return
end

local session_id = ngx.var.cookie_mirage_sid
if not session_id or #session_id < 8 then
  session_id = ngx.md5(ip .. ":" .. (ngx.var.http_user_agent or "") .. ":" .. tostring(ngx.time()))
  ngx.header["Set-Cookie"] = "mirage_sid=" .. session_id .. "; Path=/; HttpOnly; SameSite=Lax"
end

local cache = ngx.shared.mirage_sessions
local hits = cache:incr("hits:" .. session_id, 1, 0, 3600)
local s, score, independent = signals.detect(uri, ua, hits or 0)
local tier = "T0"

if independent >= 2 and score >= 2 then
  tier = "T1"
end
if s.trap_probe then
  tier = "T2"
end
if score >= 6 then
  tier = "T3"
end
if score >= 9 then
  tier = "T4"
end

local seeds = package.loaded["mirage_seeds"] or {}
local seed = "seed_01"
if #seeds > 0 then
  local seed_idx = (tonumber(string.sub(ngx.md5(session_id), 1, 2), 16) % #seeds) + 1
  seed = seeds[seed_idx]
end
cache:set("seed:" .. session_id, seed, 3600)

ngx.ctx.mirage = {
  tier = tier,
  score = score,
  independent = independent,
  signals = s,
  dry_run = dry_run,
  session_id = session_id,
  seed = seed,
  ip = ip,
  uri = uri,
  ua = ua
}
