-- Base-path (production path-prefix) support: validation and URI stripping.
-- The edge can own a subpath of a production hostname (e.g. /staging) with
-- the FULL world: scoring, cookie isolation and content routing all operate
-- on the prefix-stripped route, while telemetry keeps the original URI.
local _M = {}

-- Normalize/validate a configured base path. Returns "/" for root mode,
-- a clean prefix (no trailing slash) for path mode, or nil when invalid.
function _M.normalize(base)
  if base == nil or base == "" or base == "/" then
    return "/"
  end
  if type(base) ~= "string" then
    return nil
  end
  if base:sub(-1) == "/" then
    base = base:sub(1, -2)
  end
  if #base > 64 then
    return nil
  end
  -- Lua patterns have no group repetition: use a flat class (slashes
  -- included) and reject empty segments explicitly.
  if not base:match("^/[A-Za-z0-9%-%._~/]+$") then
    return nil
  end
  if base:find("//", 1, true) then
    return nil
  end
  if base:find("..", 1, true) then
    return nil
  end
  return base
end

-- Strip the base path from a request URI. Returns the world-relative route
-- ("/" for the prefix root), or nil when the URI is outside the prefix and
-- must not be handled by the decoy at all.
function _M.strip(uri, base)
  uri = tostring(uri or "")
  if base == nil or base == "/" then
    return uri
  end
  if uri == base then
    return "/"
  end
  if uri:sub(1, #base + 1) == base .. "/" then
    return uri:sub(#base + 1)
  end
  return nil
end

return _M