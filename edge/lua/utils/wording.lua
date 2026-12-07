-- Deterministic wording variants to keep decoy responses from being a global
-- fingerprint. Variants are stable for a given key (locked world seed, or the
-- deployment hostname at T0), so repeated probes stay consistent, while
-- different deployments/worlds render different phrasing.
local _M = {}

local function bucket(key, count)
  if count <= 1 then
    return 0
  end
  local digest = ngx.md5(tostring(key or ""))
  local value = tonumber(digest:sub(1, 8), 16) or 0
  return value % count
end

-- Index for a locked world seed (per-world consistency).
function _M.seed_index(seed, count)
  return bucket(seed, count)
end

-- Index for the deployment (T0 has no locked seed): derived from the request
-- host, so every response from one deployment agrees with itself.
function _M.deployment_index(host, count)
  return bucket("deployment|" .. tostring(host or ""), count)
end

-- Pick from a list using an index.
function _M.pick(list, index)
  if type(list) ~= "table" or #list == 0 then
    return nil
  end
  return list[(index % #list) + 1]
end

return _M