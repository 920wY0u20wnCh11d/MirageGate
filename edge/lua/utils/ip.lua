-- Minimal IPv4/IPv6 parsing and CIDR matching without external dependencies.
local _M = {}

local function parse_ipv4(s)
  local a, b, c, d = tostring(s):match("^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$")
  if not a then
    return nil
  end
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  if not (a and b and c and d) then
    return nil
  end
  if a > 255 or b > 255 or c > 255 or d > 255 then
    return nil
  end
  return a * 16777216 + b * 65536 + c * 256 + d
end

local function parse_ipv6(s)
  s = tostring(s):gsub("%%.*$", "")
  if s == "" then
    return nil
  end
  -- Convert a trailing embedded IPv4 address into two hex groups.
  if s:find(".", 1, true) then
    local v4 = s:match("([%d%.]+)$")
    local n = v4 and parse_ipv4(v4)
    if not n then
      return nil
    end
    local hi = math.floor(n / 65536)
    local lo = n % 65536
    s = s:sub(1, #s - #v4) .. string.format("%x:%x", hi, lo)
  end

  local double = s:find("::", 1, true)
  local left, right
  if double then
    if s:find("::", double + 2, true) then
      return nil
    end
    left = s:sub(1, double - 1)
    right = s:sub(double + 2)
  else
    left = s
    right = ""
  end

  local groups = {}
  local function add(part)
    if part == "" then
      return true
    end
    for g in part:gmatch("[^:]+") do
      if #g < 1 or #g > 4 or not g:match("^%x+$") then
        return false
      end
      groups[#groups + 1] = tonumber(g, 16)
    end
    return true
  end

  if not add(left) then
    return nil
  end
  local left_count = #groups
  local right_groups = {}
  if right ~= "" then
    local save = groups
    groups = right_groups
    if not add(right) then
      return nil
    end
    groups = save
  end

  local total = left_count + #right_groups
  if double then
    if total > 7 then
      return nil
    end
    for _ = total + 1, 8 do
      groups[#groups + 1] = 0
    end
  elseif total ~= 8 then
    return nil
  end
  for _, g in ipairs(right_groups) do
    groups[#groups + 1] = g
  end
  if #groups ~= 8 then
    return nil
  end
  return groups
end

local function normalize(ip)
  ip = tostring(ip or "")
  local mapped = ip:match("^::ffff:(%d+%.%d+%.%d+%.%d+)$")
  if mapped then
    return mapped
  end
  return ip
end

function _M.normalize(ip)
  return normalize(ip)
end

function _M.parse(ip)
  ip = normalize(ip)
  if ip:find(":", 1, true) then
    return parse_ipv6(ip)
  end
  return parse_ipv4(ip)
end

function _M.cidr_match(ip, cidr)
  local base, prefix = tostring(cidr or ""):match("^%s*([^/]+)/(%d+)%s*$")
  if not base then
    return false
  end
  prefix = tonumber(prefix)
  ip = normalize(ip)
  base = normalize(base)

  local ip_is_v6 = ip:find(":", 1, true) ~= nil
  local base_is_v6 = base:find(":", 1, true) ~= nil
  if ip_is_v6 ~= base_is_v6 then
    return false
  end

  if not ip_is_v6 then
    if prefix < 0 or prefix > 32 then
      return false
    end
    local a, b = parse_ipv4(ip), parse_ipv4(base)
    if not a or not b then
      return false
    end
    if prefix == 0 then
      return true
    end
    local div = 2 ^ (32 - prefix)
    return math.floor(a / div) == math.floor(b / div)
  end

  if prefix < 0 or prefix > 128 then
    return false
  end
  local a, b = parse_ipv6(ip), parse_ipv6(base)
  if not a or not b then
    return false
  end
  for i = 1, 8 do
    local bits = math.max(0, math.min(16, prefix - (i - 1) * 16))
    if bits >= 16 then
      if a[i] ~= b[i] then
        return false
      end
    elseif bits > 0 then
      local div = 2 ^ (16 - bits)
      if math.floor(a[i] / div) ~= math.floor(b[i] / div) then
        return false
      end
    else
      break
    end
  end
  return true
end

function _M.cidr_match_any(ip, list)
  if type(list) ~= "table" then
    return false
  end
  for _, cidr in ipairs(list) do
    if _M.cidr_match(ip, cidr) then
      return true
    end
  end
  return false
end

return _M
