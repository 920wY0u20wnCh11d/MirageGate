-- Independent signal extraction for the T0-T4 state machine.
--
-- Two independent signals are required before any escalation (design invariant
-- 2). Signals from different classes are combined with fixed weights; the
-- "strong" flag prevents escalating on UA + path-depth alone.
local _M = {}

local DECOY_PATHS = {
  "/robots.txt",
  "/internal-staging/",
  "/api/v2/debug/",
  "/legacy-admin/",
  "/legacy-admin",
  "/config/",
}

local TOOLING_UA = {
  "python", "curl", "wget", "go-http-client", "aiohttp", "httpx", "http.rb",
  "node-fetch", "okhttp", "java/", "scrapy", "headlesschrome", "phantomjs",
  "selenium", "playwright", "puppeteer", "nmap", "nikto", "gobuster", "ffuf",
  "nuclei", "sqlmap", "masscan", "zgrab", "censys", "shodan", "burp", "zap",
  "postman", "insomnia", "mirage-e2e",
}

local function starts_with(value, prefix)
  return value:sub(1, #prefix) == prefix
end

local function is_decoy(uri)
  for _, path in ipairs(DECOY_PATHS) do
    if uri == path or starts_with(uri, path) then
      return true
    end
  end
  return false
end

local ASSET_EXTENSIONS = {
  js = true, mjs = true, css = true, png = true, jpg = true, jpeg = true,
  gif = true, webp = true, avif = true, svg = true, ico = true,
  woff = true, woff2 = true, ttf = true, otf = true,
}

local function is_asset_read(uri, method)
  if method ~= "GET" and method ~= "HEAD" then return false end
  local ext = uri:match("%.([%w]+)$")
  return ext ~= nil and ASSET_EXTENSIONS[ext:lower()] == true
end

local function has_arg(args, names)
  if type(args) ~= "table" then
    return false
  end
  for _, name in ipairs(names) do
    if args[name] ~= nil then
      return true
    end
  end
  return false
end

local EXPLOIT_PATTERNS = {
  "..",
  "etc/passwd",
  "proc/self",
  "cmd=",
  "exec=",
  "union select",
  "or 1=1",
  "<script",
  "${jndi",
  "%00",
  "\0", -- decoded null byte (get_uri_args/read_body decode %00)
  "bash -c",
  "powershell",
}

-- Generic cachebuster args ("_", "check") are ubiquitous in benign browser
-- traffic (jQuery & friends). They only count as trap probes on lure paths;
-- explicit probe vocabulary (verify/consistency/cachebuster) counts anywhere.
local GENERIC_PROBE_ARGS = { "_", "check" }
local EXPLICIT_PROBE_ARGS = { "verify", "consistency", "cachebuster" }

local function is_pivot(uri, cfg)
  for _, prefix in ipairs(cfg.pivot_prefixes or {}) do
    if prefix ~= "" and starts_with(uri, prefix) then
      return true
    end
  end
  return false
end

local function flatten_args(args)
  if type(args) == "string" then
    return args
  end
  if type(args) ~= "table" then
    return ""
  end
  local parts = {}
  for key, value in pairs(args) do
    if type(value) == "table" then
      value = value[1]
    end
    parts[#parts + 1] = tostring(key) .. "=" .. tostring(value or "")
    if #parts >= 16 then
      break
    end
  end
  table.sort(parts)
  return table.concat(parts, "&")
end

local function is_exploit(uri, args, method, body)
  local haystack = uri:lower() .. "?" .. flatten_args(args):lower()
  if type(body) == "string" and body ~= "" then
    haystack = haystack .. "&" .. body:sub(1, 8192):lower()
  end
  local write = method == "POST" or method == "PUT" or method == "PATCH" or method == "DELETE"
  if write and (is_decoy(uri) or uri == "/login") then
    return true
  end
  for _, pattern in ipairs(EXPLOIT_PATTERNS) do
    if haystack:find(pattern, 1, true) then
      return true
    end
  end
  return false
end

local function probe_path(uri)
  return uri:find("validate", 1, true)
      or uri:find("verify", 1, true)
      or uri:find("consistency", 1, true)
      or (is_decoy(uri) and uri:find("check", 1, true))
      or uri:find("manifest.json", 1, true)
      or uri:find("ledger.json", 1, true)
end

local function probe_args(uri, args)
  if has_arg(args, EXPLICIT_PROBE_ARGS) then
    return true
  end
  if is_decoy(uri) and has_arg(args, GENERIC_PROBE_ARGS) then
    return true
  end
  return false
end

function _M.is_probe(uri, args)
  uri = tostring(uri or "")
  return probe_path(uri) or probe_args(uri, args)
end

_M.is_decoy = is_decoy

function _M.detect(opts)
  local uri = opts.uri or "/"
  local ua = (opts.ua or ""):lower()
  local method = (opts.method or "GET"):upper()
  local tier = tonumber(opts.tier) or 0
  local rate = tonumber(opts.rate) or 0
  local cfg = opts.config or {}
  local th = cfg.thresholds or {}

  local signals = {}
  local list = {}
  local score = 0

  local function mark(name, weight)
    if not signals[name] then
      signals[name] = true
      list[#list + 1] = name
      score = score + weight
    end
  end

  -- 1. Weak canary: a high-salience decoy branch.
  if is_decoy(uri) then
    mark("canary", 1)
  end

  -- 2. Path depth / length anomaly.
  local depth = select(2, uri:gsub("/", ""))
  if depth >= 3 or #uri > 40 then
    mark("path_depth", 1)
  end

  -- 3. Cadence: too many requests in the sliding window.
  local cadence_threshold = tonumber(th.cadence_threshold) or 8
  if rate >= cadence_threshold then
    mark("cadence", 1)
  end

  -- 4. Tooling fingerprint in User-Agent.
  for _, needle in ipairs(TOOLING_UA) do
    if ua:find(needle, 1, true) then
      mark("tooling", 1)
      break
    end
  end

  -- 5. Method anomaly on lures (write verbs against static decoy paths).
  if method ~= "GET" and method ~= "HEAD" and method ~= "OPTIONS" then
    if is_decoy(uri) then
      mark("method_anomaly", 1)
    end
  end

  -- 6. Active exploitation / credential attempt / pivot. These are the only
  -- signals that may jump directly to T4 under the exploit-only policy.
  if is_exploit(uri, opts.args, method, opts.body) then
    mark("exploit_attempt", 4)
  end
  if is_pivot(uri, cfg) then
    mark("pivot_attempt", 4)
  end

  -- 7. Trap-awareness / consistency probe.
  local probe = probe_path(uri) or probe_args(uri, opts.args)
  if tier >= 1 and (method == "HEAD" or method == "OPTIONS") and is_decoy(uri) then
    probe = true
  end
  if probe then
    mark("trap_probe", 3)
  end

  signals.score = score
  signals.independent = #list
  signals.list = table.concat(list, ",")
  signals.trap_probe = signals.trap_probe == true
  signals.exploit_attempt = signals.exploit_attempt == true
  signals.pivot_attempt = signals.pivot_attempt == true
  -- Browsers fetch nested assets in bursts during a single page load.
  -- Keep the observed score and count, but require corroboration for T1.
  local asset_burst = #list == 2 and signals.cadence and signals.path_depth
      and is_asset_read(uri, method)
  signals.strong = (signals.canary == true)
      or (signals.cadence == true and not asset_burst)
      or (signals.trap_probe == true)
      or (signals.exploit_attempt == true)
      or (signals.pivot_attempt == true)
  return signals
end

return _M
