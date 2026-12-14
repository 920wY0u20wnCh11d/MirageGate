-- Startup initialization: config, allowlists and preloaded shadow worlds.
-- Blocking file I/O is confined to this phase; request handlers only touch
-- ngx.shared and (best effort, bounded) cosocket Redis.
local cjson = require("cjson.safe")
local hostutils = require("utils.host")
local pathutils = require("utils.path")

local WORLDS_ROOT = "/var/www/worlds"
local CONFIG_PATH = os.getenv("MIRAGE_EDGE_CONFIG") or "/etc/miragegate/edge.json"

local function log(level, msg)
  ngx.log(level, "miragegate init: ", msg)
end

local function read_json(path)
  local fh = io.open(path, "r")
  if not fh then
    return nil
  end
  local data = fh:read("*a")
  fh:close()
  if not data or data == "" then
    return nil
  end
  local ok, obj = pcall(cjson.decode, data)
  if ok and type(obj) == "table" then
    return obj
  end
  return nil
end

local function split_csv(value)
  local out = {}
  for item in string.gmatch(value or "", "([^,]+)") do
    item = item:match("^%s*(.-)%s*$")
    if item ~= "" then
      out[#out + 1] = item
    end
  end
  return out
end

local THRESHOLD_DEFAULTS = {
  t1_score = 2,
  t1_min_signals = 2,
  t2_score = 3,
  t3_score = 6,
  t3_min_signals = 3,
  t3_min_turns = 10,
  t4_min_turns = 16,
  session_ttl_seconds = 3600,
  cadence_window_seconds = 10,
  cadence_threshold = 8,
  tarpit_t1_min_ms = 200,
  tarpit_t1_max_ms = 800,
  tarpit_t3_chunks = 4,
  tarpit_t3_chunk_ms = 1000,
}

local cfg = read_json(CONFIG_PATH) or {}
local thresholds = {}
for key, value in pairs(THRESHOLD_DEFAULTS) do
  thresholds[key] = value
end
for key, value in pairs(cfg.thresholds or {}) do
  local num = tonumber(value)
  if num then
    thresholds[key] = num
  end
end
local env_session_ttl = tonumber(os.getenv("MIRAGE_SESSION_TTL_SECONDS") or "")
if env_session_ttl and env_session_ttl >= 1 then
  thresholds.session_ttl_seconds = math.floor(env_session_ttl)
end
cfg.thresholds = thresholds

local env_t4 = (os.getenv("MIRAGE_T4_POLICY") or ""):match("^%s*(.-)%s*$"):lower()
if env_t4 == "exploit_only" or env_t4 == "volume" then
  cfg.t4_policy = env_t4
end

local env_pivots = split_csv(os.getenv("MIRAGE_PIVOT_PREFIXES") or "")
if #env_pivots > 0 then
  cfg.pivot_prefixes = env_pivots
end

local env_ipv6_prefix = tonumber(os.getenv("MIRAGE_IPV6_PREFIX_LEN") or "")
if env_ipv6_prefix and env_ipv6_prefix >= 1 and env_ipv6_prefix <= 128 then
  cfg.ipv6_prefix_len = math.floor(env_ipv6_prefix)
else
  local cfg_prefix = tonumber(cfg.ipv6_prefix_len)
  if cfg_prefix and cfg_prefix >= 1 and cfg_prefix <= 128 then
    cfg.ipv6_prefix_len = math.floor(cfg_prefix)
  else
    cfg.ipv6_prefix_len = 64
  end
end

local env_ja4 = (os.getenv("MIRAGE_JA4_HEADER") or ""):match("^%s*(.-)%s*$")
if env_ja4 ~= "" then
  cfg.ja4_header = env_ja4
end
if type(cfg.ja4_header) == "string" and cfg.ja4_header:match("^[A-Za-z0-9_%-]+$") then
  cfg.ja4_header = cfg.ja4_header:lower()
else
  cfg.ja4_header = ""
end

local env_strict_sni = (os.getenv("MIRAGE_TLS_STRICT_SNI") or ""):match("^%s*(.-)%s*$"):lower()
if env_strict_sni == "true" or env_strict_sni == "1" or env_strict_sni == "yes" or env_strict_sni == "on" then
  cfg.tls_strict_sni = true
elseif env_strict_sni == "false" or env_strict_sni == "0" or env_strict_sni == "no" or env_strict_sni == "off" then
  cfg.tls_strict_sni = false
else
  cfg.tls_strict_sni = cfg.tls_strict_sni == true
end

-- Environment-advertised allowlists are unioned with the file: operators can
-- add runtime ranges without losing the rendered deployment policy.
local function union(base, extra)
  local out, seen = {}, {}
  for _, list in ipairs({ base or {}, extra }) do
    for _, value in ipairs(list) do
      if value ~= "" and not seen[value] then
        seen[value] = true
        out[#out + 1] = value
      end
    end
  end
  return out
end

cfg.allowlist_cidrs = union(cfg.allowlist_cidrs, split_csv(os.getenv("MIRAGE_ALLOWLIST_CIDRS") or ""))
cfg.trust_proxy_cidrs = union(cfg.trust_proxy_cidrs, split_csv(os.getenv("MIRAGE_TRUST_PROXY_CIDRS") or ""))

local disable_crawler = (os.getenv("MIRAGE_DISABLE_CRAWLER_ALLOWLIST") or ""):match("^%s*(.-)%s*$"):lower()
local crawler_src = cfg.crawler_allowlist or {}
if disable_crawler == "true" or disable_crawler == "1" or disable_crawler == "yes" or disable_crawler == "on" then
  crawler_src = {}
else
  local env_crawlers = (os.getenv("MIRAGE_CRAWLER_ALLOWLIST") or ""):match("^%s*(.-)%s*$")
  if env_crawlers ~= "" then
    if env_crawlers:lower() == "none" then
      crawler_src = {}
    else
      crawler_src = split_csv(env_crawlers)
    end
  end
end
local crawler = {}
for _, ua in ipairs(crawler_src) do
  crawler[#crawler + 1] = tostring(ua):lower()
end
cfg.crawler_allowlist = crawler

-- Optional real-site exit URL for the human-safe exit links. Restrict to
-- URL/path-safe characters so it can never break out of an href attribute.
local exit_url = cfg.exit_url
if type(exit_url) == "string" and exit_url ~= "" and exit_url ~= "/" then
  if exit_url:match("^[A-Za-z0-9:/._%-%?=&~#]+$") then
    cfg.exit_url = exit_url
  else
    log(ngx.WARN, "ignoring unsafe exit_url; exit links stay on /")
    cfg.exit_url = nil
  end
else
  cfg.exit_url = nil
end
local exit_repl = cfg.exit_url and cfg.exit_url:gsub("%%", "%%%%")

-- Base path: serve the FULL world under a production path prefix (e.g.
-- /staging). Validated here and in the Go loader/renderer; an invalid value
-- is logged loudly and served at / rather than silently mis-routing.
local base_path = pathutils.normalize(cfg.base_path)
if base_path == nil then
  log(ngx.ERR, "invalid base_path " .. tostring(cfg.base_path) .. "; serving at /")
  base_path = "/"
end
cfg.base_path = base_path
package.loaded["mirage_base_path"] = base_path

-- Host guard: only the configured hostnames reach the decoy surface. The
-- mode/list come from .env (HOST_GUARD / ALLOWED_HOSTS, passed by compose as
-- MIRAGE_HOST_GUARD / MIRAGE_ALLOWED_HOSTS) and fall back to the YAML config.
-- An enforced guard with no hosts fails closed: every request gets "ok".
local host_guard = (os.getenv("MIRAGE_HOST_GUARD") or ""):match("^%s*(.-)%s*$"):lower()
if host_guard == "" then
  host_guard = tostring(cfg.host_guard or "enforce"):lower()
end
if host_guard == "" then
  host_guard = "enforce"
end
-- Canonical modes are "enforce" and "disabled"; accept YAML/env spellings.
if host_guard == "off" or host_guard == "false" or host_guard == "no" then
  host_guard = "disabled"
elseif host_guard == "on" or host_guard == "true" or host_guard == "yes" then
  host_guard = "enforce"
end
if host_guard ~= "enforce" and host_guard ~= "disabled" then
  log(ngx.ERR, "invalid host_guard " .. tostring(host_guard) .. "; enforcing")
  host_guard = "enforce"
end

local configured_hosts = split_csv(os.getenv("MIRAGE_ALLOWED_HOSTS") or "")
if #configured_hosts == 0 then
  configured_hosts = cfg.allowed_hosts or {}
end
local host_set, host_count, host_rejected = hostutils.set(configured_hosts)
if host_rejected > 0 then
  log(ngx.WARN, "ignored " .. tostring(host_rejected) .. " invalid allowed_hosts entr(ies)")
end
cfg.host_guard = host_guard
cfg.allowed_hosts = configured_hosts
package.loaded["mirage_host_guard"] = {
  mode = host_guard,
  hosts = host_set,
  count = host_count,
}
if host_guard == "disabled" then
  log(ngx.WARN, "host guard DISABLED (HOST_GUARD=disabled); every Host reaches the decoy surface")
elseif host_count == 0 then
  log(ngx.ERR, "host guard enforced with no valid allowed_hosts; all requests will receive 'ok'")
else
  log(ngx.NOTICE, string.format("host guard enforced for %d hostname(s)", host_count))
end

-- Decoy route prefixes re-anchored under base_path inside baked artifacts so
-- every world link, form action, JSON chain reference and robots branch stays
-- inside the prefix. The human exit link (href="/") is deliberately NOT
-- prefixed: under a production path it leads to the real site root.
local ROUTE_PREFIXES = {
  "/api/v2/debug/", "/internal-staging/", "/legacy-admin", "/config/",
  "/login", "/robots.txt", "/sitemap.xml", "/home", "/index.html",
}
local function esc(s)
  return (s:gsub("[%.%-]", "%%%1"))
end

package.loaded["mirage_config"] = cfg
package.loaded["mirage_salt"] = os.getenv("MIRAGE_SESSION_SALT") or "miragegate-insecure-dev-salt"

-- ---- Preload worlds into shared memory ------------------------------------
local worlds = ngx.shared.mirage_worlds
local seeds = {}
local seed_seen = {}
local file_count = 0

local function store(seed, rel, body)
  if exit_repl and rel:sub(-5) == ".html" then
    body = body:gsub('href="/">Return to Main Site',
      'href="' .. exit_repl .. '">Return to Main Site', 1)
  end
  if base_path ~= "/" then
    if rel:sub(-5) == ".html" then
      for _, p in ipairs(ROUTE_PREFIXES) do
        body = body:gsub('href="' .. esc(p), 'href="' .. base_path .. p)
        body = body:gsub('action="' .. esc(p), 'action="' .. base_path .. p)
      end
    elseif rel:sub(-5) == ".json" then
      for _, p in ipairs(ROUTE_PREFIXES) do
        body = body:gsub('"' .. esc(p), '"' .. base_path .. p)
      end
    elseif rel:sub(-4) == ".txt" then
      body = body:gsub("Disallow: /", "Disallow: " .. base_path .. "/")
      body = body:gsub("Sitemap: /", "Sitemap: " .. base_path .. "/")
    end
  end
  local ok, err = worlds:set("w:" .. seed .. ":" .. rel, body)
  if not ok then
    log(ngx.ERR, "failed to cache " .. seed .. "/" .. rel .. ": " .. tostring(err))
  else
    file_count = file_count + 1
  end
end

local pipe = io.popen("find " .. WORLDS_ROOT .. " -type f 2>/dev/null | sort")
if pipe then
  for path in pipe:lines() do
    local rel = path:sub(#WORLDS_ROOT + 2)
    local seed, file = rel:match("^(seed_%d+)/(.+)$")
    if seed and file then
      local fh = io.open(path, "r")
      if fh then
        local body = fh:read("*a")
        fh:close()
        if body and #body <= 2097152 then
          store(seed, file, body)
          if not seed_seen[seed] then
            seed_seen[seed] = true
            seeds[#seeds + 1] = seed
          end
        else
          log(ngx.WARN, "skipping oversized world artifact " .. path)
        end
      end
    end
  end
  pipe:close()
end
table.sort(seeds)

-- Fallback world keeps the edge functional (and human-safe) before "make bake"
-- or when a world pool is being rotated.
if #seeds == 0 then
  log(ngx.WARN, "no baked worlds found; using built-in fallback world")
  local fallback_seed = "seed_00"
  local ledger = {
    schema_version = "1.0",
    generated_by = "miragegate-edge-fallback",
    synthetic = true,
    seed = 0,
    world_id = fallback_seed,
    organization_alias = "Meridian Systems",
    environment = "staging",
    staging_host = "staging-01.meridian-systems.internal.invalid",
    version_banner = "gateway/2.2.7",
    service = { name = "gateway", build = "8f4c2a19d3e7", region = "eu-west-1" },
    synthetic_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InN0YWdpbmctYTAxLTQxMiJ9.eyJpc3MiOiJodHRwczovL3N0YWdpbmctMDEubWVyaWRpYW4tc3lzdGVtcy5pbnRlcm5hbC5pbnZhbGlkIiwic3ViIjoic3ZjLWRlYnVnLTAwIiwiYXVkIjoic3RhZ2luZy1kZWJ1ZyIsImV4cCI6MTcwNDA2NzIwMCwiaWF0IjoxNzA0MDYzNjAwLCJqdGkiOiIwNTAyOTc5YzM0YzNiMWFmIn0.nikQEZ_ZSMhRJQ9va6qmLBbGW1nr6puV2-cCQfo_LA4",
    synthetic_jwt_kid = "staging-a01-412",
    synthetic_jwt_expires_at = "2024-01-01T00:00:00Z",
    synthetic_api_token = "stg_api_WbGREnywXexmLkG1cS8icXx23ajNR7vnuiH1yTGF6y4",
    synthetic_api_token_expires_at = "2024-01-01T00:00:00Z",
    fake_issue_id = "OPS-1000",
    chain = { "/api/v2/debug/config", "/api/v2/debug/tokens", "/internal-staging/deploy-status" },
    maintenance_window = "2024-01-01T01:00Z/03:00Z",
  }
  local org = ledger.organization_alias
  local host = ledger.staging_host
  local version = ledger.version_banner
  local issue = ledger.fake_issue_id
  local window = ledger.maintenance_window
  local jwt = ledger.synthetic_jwt
  local jexp = ledger.synthetic_jwt_expires_at

  store(fallback_seed, "ledger.json", cjson.encode(ledger))
  store(fallback_seed, "index.html", string.format([[<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>%s Staging Portal</title></head>
<body><main><h1>%s Staging Portal</h1><p>Build <code>%s</code> on <code>%s</code>.</p>
<p>Maintenance window %s. Reference issue <code>%s</code>.</p>
<ul><li><a href="/api/v2/debug/config">Deployment configuration</a></li>
<li><a href="/api/v2/debug/tokens">Debug token</a></li>
<li><a href="/internal-staging/deploy-status">Deploy status</a></li></ul>
<p><a href="/">Return to Main Site</a></p></main></body></html>
]], org, org, version, host, window, issue))
  store(fallback_seed, "login.html", string.format([[<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>%s Staff Login</title></head>
<body><main><h1>%s Staff Login</h1><form method="post" action="/legacy-admin/login">
<label for="u">Username</label><input id="u" name="username"><label for="p">Password</label>
<input id="p" name="password" type="password"><button type="submit">Sign in</button></form>
<p><a href="/">Return to Main Site</a></p></main></body></html>
]], org, org))
  store(fallback_seed, "404.html", string.format([[<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Not found</title></head>
<body><main><h1>Page not found</h1><p><a href="/">Return to Main Site</a></p></main></body></html>]]))
  store(fallback_seed, "robots.txt", "User-agent: *\nDisallow: /internal-staging/\nDisallow: /api/v2/debug/\nDisallow: /legacy-admin/\n")
  store(fallback_seed, "api/v2/debug/config.json", cjson.encode({
    environment = "staging", organization = org, host = host, build = version,
    debug = { enabled = true, tokens_endpoint = "/api/v2/debug/tokens" },
  }))
  store(fallback_seed, "api/v2/debug/tokens.json", cjson.encode({
    environment = "staging", host = host, token_type = "Bearer",
    access_token = jwt, expires_at = jexp, scope = "staging:debug",
  }))
  store(fallback_seed, "api/v2/debug/tokens/validate.json", cjson.encode({
    active = false, error = "token_expired", expires_at = jexp, host = host,
  }))
  store(fallback_seed, "internal-staging/deploy-status.json", cjson.encode({
    environment = "staging", host = host, build = version, status = "in_progress",
    issue = issue, maintenance_window = window,
  }))
  seeds = { fallback_seed }
end

package.loaded["mirage_seeds"] = seeds
local raw_verbose = (os.getenv("MIRAGE_VERBOSE") or ""):match("^%s*(.-)%s*$"):lower()
local verbose = (raw_verbose == "true" or raw_verbose == "1" or raw_verbose == "yes" or raw_verbose == "on")
package.loaded["mirage_verbose"] = verbose
log(ngx.NOTICE, string.format("loaded %d artifacts across %d world(s)", file_count, #seeds))
if verbose then
  local hg = package.loaded["mirage_host_guard"] or { mode = "enforce", count = 0 }
  local th = cfg.thresholds or {}
  log(ngx.NOTICE, string.format(
    "verbose enabled: dry_run=%s base_path=%s host_guard=%s(%d) strict_sni=%s t4_policy=%s session_ttl=%s ipv6_prefix=%s ja4_header=%s",
    tostring((os.getenv("MIRAGE_DRY_RUN") or "true") == "true"),
    tostring(base_path),
    tostring(hg.mode),
    tonumber(hg.count) or 0,
    tostring(cfg.tls_strict_sni == true),
    tostring(cfg.t4_policy or "exploit_only"),
    tostring(th.session_ttl_seconds or 3600),
    tostring(cfg.ipv6_prefix_len or 64),
    tostring(cfg.ja4_header or "off")
  ))
end
