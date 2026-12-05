local cjson = require("cjson.safe")

local function split_csv(v)
  local out = {}
  for item in string.gmatch(v or "", "([^,]+)") do
    table.insert(out, item)
  end
  return out
end

local allowlist = split_csv(os.getenv("MIRAGE_ALLOWLIST_CIDRS") or "")
package.loaded["mirage_allowlist"] = allowlist

local manifests = {}
local seeds = {}
local p = io.popen("ls -1 /var/www/worlds 2>/dev/null")
if p then
  for seed in p:lines() do
    local mf = io.open("/var/www/worlds/" .. seed .. "/manifest.json", "r")
    if mf then
      local data = mf:read("*a")
      mf:close()
      manifests[seed] = cjson.decode(data) or {}
      table.insert(seeds, seed)
    end
  end
  p:close()
end

table.sort(seeds)
package.loaded["mirage_manifests"] = manifests
package.loaded["mirage_seeds"] = seeds
