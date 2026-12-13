-- Minimal IPv4/IPv6 parsing and CIDR matching without external dependencies.
local _M = {}

local function parse_ipv4(s)
  local a, b, c, d = tostring(s):match("^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$")
  if not a then
    return nil
  end
  -- Reject leading zeros ("010.0.0.1"): Go netip rejects them too, and the
  -- two parsers must agree on what is a valid address.
  for _, octet in ipairs({ a, b, c, d }) do
    if #octet > 1 and octet:sub(1, 1) == "0" then
      return nil
    end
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
  -- A single leading/trailing colon is invalid; only "::" may touch the ends.
  if s:sub(1, 1) == ":" and s:sub(1, 2) ~= "::" then
    return nil
  end
  if s:sub(-1) == ":" and s:sub(-2) ~= "::" then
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
  -- Hex-form IPv4-mapped address (::ffff:7f00:1) -> dotted IPv4, so IPv4
  -- allowlist CIDRs match mapped clients the same way Go's Unmap() does.
  local hi, lo = ip:match("^::ffff:(%x+):(%x+)$")
  if hi and lo and #hi <= 4 and #lo <= 4 then
    local n = tonumber(hi, 16) * 65536 + tonumber(lo, 16)
    return string.format("%d.%d.%d.%d",
      math.floor(n / 16777216) % 256, math.floor(n / 65536) % 256,
      math.floor(n / 256) % 256, n % 256)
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

-- Format 8 16-bit IPv6 groups in RFC 5952 canonical lowercase compressed form,
-- matching Go's netip.Addr.String() so Valkey keys agree across Lua and Go.
local function format_ipv6(groups)
  local best_start, best_len = 0, 0
  local cur_start, cur_len = 0, 0
  for i = 1, 8 do
    if groups[i] == 0 then
      if cur_len == 0 then
        cur_start = i
      end
      cur_len = cur_len + 1
      if cur_len > best_len then
        best_start, best_len = cur_start, cur_len
      end
    else
      cur_len = 0
    end
  end
  if best_len < 2 then
    best_start, best_len = 0, 0
  end
  local parts = {}
  local i = 1
  while i <= 8 do
    if best_len >= 2 and i == best_start then
      if #parts == 0 then
        parts[#parts + 1] = ""
      end
      parts[#parts + 1] = ""
      i = i + best_len
      if i > 8 then
        parts[#parts + 1] = ""
      end
    else
      parts[#parts + 1] = string.format("%x", groups[i])
      i = i + 1
    end
  end
  return table.concat(parts, ":")
end

-- floor_key returns the IP tier-floor key: exact IPv4, or for IPv6 the masked
-- /<prefix_len> network (default /64) so rotating addresses inside one /64
-- allocation cannot reset the IP tier floor.
function _M.floor_key(ip, ipv6_prefix_len)
  ip = normalize(ip)
  if not ip:find(":", 1, true) then
    return ip
  end
  local prefix = tonumber(ipv6_prefix_len) or 64
  if prefix < 1 then
    prefix = 1
  elseif prefix > 128 then
    prefix = 128
  end
  local groups = parse_ipv6(ip)
  if not groups then
    return ip
  end
  if prefix == 128 then
    return format_ipv6(groups)
  end
  local masked = {}
  for i = 1, 8 do
    local bits = math.max(0, math.min(16, prefix - (i - 1) * 16))
    if bits >= 16 then
      masked[i] = groups[i]
    elseif bits > 0 then
      local div = 2 ^ (16 - bits)
      masked[i] = math.floor(groups[i] / div) * div
    else
      masked[i] = 0
    end
  end
  return format_ipv6(masked) .. "/" .. tostring(prefix)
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

-- Resolve the client IP from the socket peer and an optional X-Forwarded-For
-- header. XFF is honoured only when the direct peer is inside trusted_cidrs,
-- and the chain is walked RIGHT-TO-LEFT, skipping trusted hops: the rightmost
-- untrusted entry is the client. This is safe with both overwrite-style and
-- append-style proxies; taking the leftmost hop would let any client behind an
-- appending proxy spoof its source (and bypass allowlists/telemetry).
function _M.client_ip(remote, xff, trusted_cidrs)
  remote = normalize(remote)
  if type(trusted_cidrs) ~= "table" or #trusted_cidrs == 0 then
    return remote
  end
  if not _M.cidr_match_any(remote, trusted_cidrs) then
    return remote
  end
  if type(xff) == "table" then
    xff = xff[1]
  end
  if type(xff) ~= "string" or xff == "" then
    return remote
  end
  local hops = {}
  for hop in xff:gmatch("[^,]+") do
    hop = hop:match("^%s*(.-)%s*$"):gsub("%%.*$", "")
    if hop ~= "" then
      hops[#hops + 1] = hop
    end
  end
  for i = #hops, 1, -1 do
    local hop = normalize(hops[i])
    if not _M.parse(hop) then
      -- Malformed chain: fall back to the socket peer rather than guess.
      return remote
    end
    if not _M.cidr_match_any(hop, trusted_cidrs) then
      return hop
    end
  end
  return remote
end

return _M
