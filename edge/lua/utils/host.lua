-- Host-header normalization and allowlist matching for the edge host guard.
--
-- The guard is concealment, not authentication: an attacker who knows a
-- configured hostname can still send it. It exists so IP-only scans and random
-- vhost enumeration see a bare "ok" instead of the decoy surface.
--
-- Keep this module pure (no ngx.*) so it is unit-testable under resty. The
-- Python renderer and the Go config loader implement the same validation;
-- tests/test_render_edge_config.py and ioc-engine/internal/config pin parity.
local _M = {}

local MAX_LEN = 253
local MAX_LABEL = 63

-- Normalize a raw Host header value into a canonical hostname, or nil.
-- Accepts a trailing dot and an optional :port; rejects credentials, commas,
-- whitespace, control bytes, IPv6 literals and anything that is not a clean
-- DNS label sequence or IPv4 literal.
function _M.normalize(raw)
  if type(raw) ~= "string" then
    return nil
  end
  local value = raw:match("^%s*(.-)%s*$")
  if not value or value == "" then
    return nil
  end
  if value:find("[,%s%c]") then
    return nil
  end
  value = value:lower()

  -- Strip a numeric port ("example.com:8443"). IPv6 literals contain
  -- brackets/colons and are intentionally not accepted as allowed names.
  local name, port = value:match("^([^:]+):(%d+)$")
  if name and port then
    value = name
  end

  -- A single trailing dot is a legal FQDN spelling.
  if value:sub(-1) == "." then
    value = value:sub(1, -2)
  end
  if value == "" or #value > MAX_LEN then
    return nil
  end
  if value:sub(1, 1) == "." or value:find("..", 1, true) then
    return nil
  end
  if not value:match("^[a-z0-9%.%-]+$") then
    return nil
  end

  for label in value:gmatch("[^%.]+") do
    local len = #label
    if len < 1 or len > MAX_LABEL then
      return nil
    end
    if label:sub(1, 1) == "-" or label:sub(-1) == "-" then
      return nil
    end
    if not label:match("^[a-z0-9%-]+$") then
      return nil
    end
  end
  return value
end

-- Build a lookup table from a configured list. Returns set, count, rejected.
-- Invalid entries are skipped (fail-closed at the caller: an empty set denies
-- every request while the guard is enforced).
function _M.set(list)
  local set, count, rejected = {}, 0, 0
  for _, raw in ipairs(list or {}) do
    local name = _M.normalize(raw)
    if name then
      if not set[name] then
        set[name] = true
        count = count + 1
      end
    elseif raw ~= nil and tostring(raw) ~= "" then
      rejected = rejected + 1
    end
  end
  return set, count, rejected
end

function _M.allows(set, host)
  if type(set) ~= "table" or type(host) ~= "string" then
    return false
  end
  return set[host] == true
end

return _M
