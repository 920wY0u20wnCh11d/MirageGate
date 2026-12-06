-- Read-only access to preloaded shadow worlds.
local cjson = require("cjson.safe")
local _M = {}

local function dict()
  return ngx.shared.mirage_worlds
end

function _M.get(seed, rel)
  if not seed or not rel then
    return nil
  end
  return dict():get("w:" .. seed .. ":" .. rel)
end

function _M.ledger(seed)
  local raw = _M.get(seed, "ledger.json")
  if not raw then
    return nil
  end
  local ok, obj = pcall(cjson.decode, raw)
  if ok and type(obj) == "table" then
    return obj
  end
  return nil
end

function _M.select_seed(actor_key, seeds)
  if type(seeds) ~= "table" or #seeds == 0 then
    return "seed_00"
  end
  local digest = ngx.md5(actor_key)
  local value = tonumber(digest:sub(1, 8), 16) or 0
  return seeds[(value % #seeds) + 1]
end

return _M
