local _M = {}

local function has(prefix, value)
  return value:find(prefix, 1, true) == 1
end

function _M.detect(path, ua, session_hits)
  local signals = {}

  if path == "/robots.txt" or has("/internal-staging", path) or has("/api/v2/debug", path) or has("/legacy-admin", path) then
    signals["canary"] = true
  end
  if #path > 25 and select(2, path:gsub("/", "")) >= 3 then
    signals["path_depth"] = true
  end
  if session_hits >= 5 then
    signals["cadence"] = true
  end
  if ua:lower():find("python") or ua:lower():find("curl") or ua:lower():find("llm") then
    signals["tooling"] = true
  end
  if path:find("consistency") or path:find("verify") then
    signals["trap_probe"] = true
  end

  local score = 0
  local independent = 0
  for _, _ in pairs(signals) do
    independent = independent + 1
  end
  if signals.canary then score = score + 1 end
  if signals.path_depth then score = score + 1 end
  if signals.cadence then score = score + 1 end
  if signals.tooling then score = score + 1 end
  if signals.trap_probe then score = score + 3 end

  return signals, score, independent
end

return _M
