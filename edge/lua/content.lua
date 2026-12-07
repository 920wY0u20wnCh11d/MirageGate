-- Locked shadow-world content, reasoning traps, tarpit and T4 drop.
local cjson = require("cjson.safe")
local iputils = require("utils.ip")
local wording = require("utils.wording")
local world = require("utils.world")

local ctx = ngx.ctx.mirage or { tier = 0, tier_name = "T0", dry_run = true }
local cfg = package.loaded["mirage_config"] or {}
local th = cfg.thresholds or {}
local tier = tonumber(ctx.tier) or 0
-- Route on the prefix-stripped path; telemetry keeps the original URI.
local uri = ctx.route or ctx.uri or ngx.var.uri
local base_path = package.loaded["mirage_base_path"] or "/"
local dry_run = ctx.dry_run == true
local seed = ctx.seed or "seed_00"

-- Wording variants: deterministic inside a locked world (T2 probes stay
-- byte-identical) and stable per deployment at T0 (keyed by request host), so
-- no single response body is a global fingerprint for the software.
local VARIANT_COUNT = 4
local variant = ctx.seed and wording.seed_index(seed, VARIANT_COUNT)
    or wording.deployment_index(ngx.var.host, VARIANT_COUNT)

local CONFIG_REASONS = {
  "deployment_in_maintenance", "scheduled_maintenance",
  "release_freeze", "change_window_active",
}
local DEPLOY_STATUSES = {
  "maintenance", "maintenance_hold", "scheduled_maintenance", "release_freeze",
}
local TOKEN_ERRORS = {
  "token_expired", "token_revoked", "token_inactive", "token_not_issued",
}
local BLOCK_REASONS = {
  "policy", "access_policy", "rate_policy", "egress_policy",
}
local HOME_WORDING = {
  { title = "Staff Portal", heading = "Staff portal", intro = "Sign in to the internal portal or review the current staging release." },
  { title = "Employee Portal", heading = "Employee sign-in", intro = "Access internal services or check the status of the current release." },
  { title = "Team Portal", heading = "Team portal", intro = "Sign in to reach internal tooling and release information." },
  { title = "Staff Portal", heading = "Staff home", intro = "Welcome. Use the links below for internal systems and release status." },
}
local LOGIN_WORDING = {
  { title = "Staff Login", heading = "Staff sign-in", button = "Sign in", user = "Username", pass = "Password" },
  { title = "Employee Login", heading = "Employee sign-in", button = "Continue", user = "User name", pass = "Password" },
  { title = "Team Login", heading = "Team sign-in", button = "Log in", user = "Username", pass = "Passphrase" },
  { title = "Staff Login", heading = "Staff sign-in", button = "Sign in", user = "Account", pass = "Password" },
}
local NOT_FOUND_WORDING = {
  { title = "Page not found", heading = "Page not found", text = "The requested path is not available." },
  { title = "404 Not Found", heading = "Not found", text = "This page could not be located." },
  { title = "Page not found", heading = "Nothing here", text = "The requested resource does not exist." },
  { title = "404", heading = "Page not found", text = "The link may be outdated or the page may have moved." },
}

local function num(value, default)
  local n = tonumber(value)
  if n == nil then
    return default
  end
  return n
end

local function jstr(value)
  local encoded = cjson.encode(tostring(value or ""))
  if type(encoded) ~= "string" then
    return '""'
  end
  return encoded
end

local function ledger()
  return world.ledger(seed) or {}
end

local function field(name, default)
  local value = ledger()[name]
  if type(value) == "string" then
    return value
  end
  return default
end

local exit_url = cfg.exit_url or "/"
local function human_exit()
  return '<p><a href="' .. exit_url .. '">Return to Main Site</a></p>'
end

-- Re-anchor runtime-generated links/branches under the base path (baked
-- artifacts are rewritten at preload instead).
local function p(path)
  if base_path == "/" then
    return path
  end
  return base_path .. path
end

-- Public origin for absolute URLs in robots.txt/sitemap.xml (relative URLs
-- there are invalid and a tell). X-Forwarded-Proto is honoured only from a
-- trusted proxy, mirroring the client-IP trust rule.
local function public_origin()
  local scheme = ngx.var.scheme == "https" and "https" or "http"
  local remote = ngx.var.remote_addr
  if remote and iputils.cidr_match_any(iputils.normalize(remote), cfg.trust_proxy_cidrs or {}) then
    local xfp = ngx.var.http_x_forwarded_proto
    if type(xfp) == "string" then
      xfp = xfp:lower():match("^%s*([a-z]+)")
      if xfp == "https" or xfp == "http" then
        scheme = xfp
      end
    end
  end
  local host = tostring(ngx.var.host or "")
  host = host:gsub("[^A-Za-z0-9%.%-:]", "")
  if host == "" then
    host = "localhost"
  end
  return scheme .. "://" .. host
end

local deployment_epoch = ngx.shared.mirage_cache:get("deployment_epoch") or ngx.time()

local function html_page(title, body)
  return table.concat({
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="robots" content="noindex, nofollow">',
    "<title>", title, "</title></head><body><main>",
    body, human_exit(), "</main></body></html>",
  })
end

local function tarpit_delay()
  if dry_run then
    return
  end
  if tier == 1 then
    local lo = num(th.tarpit_t1_min_ms, 200)
    local hi = num(th.tarpit_t1_max_ms, 800)
    if hi < lo then
      hi = lo
    end
    ngx.sleep(math.random(lo, hi) / 1000)
    return
  end
  if tier >= 3 then
    local chunks = math.max(1, num(th.tarpit_t3_chunks, 3))
    local ms = math.max(50, num(th.tarpit_t3_chunk_ms, 800))
    ngx.sleep((chunks * ms) / 1000)
  end
end

-- opts.cacheable: serve static-file metadata (caching headers, Last-Modified,
-- ETag, Content-Length) like a real web server instead of always-chunked
-- no-store responses, which are themselves a fingerprint.
-- Streams the REAL response body in timed chunks at T3 (instead of earlier
-- synthetic HTML comments, which were a recognizable marker) so the tarpit
-- looks like an ordinary slow transfer. Other tiers send a normal
-- Content-Length response after their delay.
local function respond(status, ctype, body, streamable, opts)
  opts = opts or {}
  ngx.status = status
  ngx.header["Content-Type"] = ctype
  if opts.cacheable then
    ngx.header["Cache-Control"] = "public, max-age=300"
    ngx.header["Last-Modified"] = ngx.http_time(deployment_epoch)
    ngx.header["ETag"] = '"' .. ngx.md5(body) .. '"'
  else
    ngx.header["Cache-Control"] = "no-store"
  end
  local chunked = (not dry_run) and tier >= 3 and streamable and #body > 0
  if chunked then
    local chunks = math.max(1, num(th.tarpit_t3_chunks, 3))
    local ms = math.max(50, num(th.tarpit_t3_chunk_ms, 800))
    local size = math.max(1, math.ceil(#body / chunks))
    local pos = 1
    for _ = 1, chunks do
      local part = body:sub(pos, pos + size - 1)
      pos = pos + size
      if part ~= "" then
        ngx.print(part)
        ngx.flush(true)
      end
      ngx.sleep(ms / 1000)
    end
    return
  end
  tarpit_delay()
  ngx.header["Content-Length"] = #body
  ngx.print(body)
end

local function generic_404()
  local page = world.get(seed, "404.html")
  if type(page) == "string" and #page > 0 then
    return page
  end
  local w = NOT_FOUND_WORDING[variant + 1]
  return html_page(w.title, "<h1>" .. w.heading .. "</h1><p>" .. w.text .. "</p>")
end

local function decoy_home()
  local w = HOME_WORDING[variant + 1]
  return html_page(w.title, table.concat({
    "<h1>" .. w.heading .. "</h1>",
    "<p>" .. w.intro .. "</p>",
    '<ul><li><a href="' .. p("/login") .. '">Staff sign-in</a></li>',
    '<li><a href="' .. p("/internal-staging/") .. '">Staging status</a></li></ul>',
  }))
end

local function world_page(rel)
  local body = world.get(seed, rel)
  if type(body) == "string" and #body > 0 then
    return body
  end
  return decoy_home()
end

-- T0 login is display-only: a submittable form here would invite curious
-- humans to POST credentials, which scores as an active credential attempt
-- (T4) and blackholes their whole IP. Engaged T1+ actors get the world login.
local function generic_login()
  local w = LOGIN_WORDING[variant + 1]
  return html_page(w.title, table.concat({
    "<h1>" .. w.heading .. "</h1>",
    "<form>",
    '<label for="u">' .. w.user .. '</label><input id="u" name="username" autocomplete="username">',
    '<label for="p">' .. w.pass .. '</label><input id="p" name="password" type="password" autocomplete="current-password">',
    '<button type="button">' .. w.button .. "</button></form>",
  }))
end

-- T4: silent TCP drop. Dry-run degrades to a dead end so adopters can test.
if tier >= 4 then
  if dry_run then
    respond(403, "application/json",
      '{"error":"blocked","reason":' .. jstr(BLOCK_REASONS[variant + 1]) .. '}', false)
    return
  end
  return ngx.exit(444)
end

-- Always-on lure endpoints. They never appear in sitemap.xml.
if uri == "/robots.txt" then
  local branches = {
    "/internal-staging/", "/api/v2/debug/", "/legacy-admin/", "/config/",
  }
  local lines = { "User-agent: *" }
  for i = 1, #branches do
    -- Rotate branch order per variant so the file is not byte-identical
    -- across every deployment, while staying stable for a given one.
    lines[#lines + 1] = "Disallow: " .. p(branches[((i - 1 + variant) % #branches) + 1])
  end
  lines[#lines + 1] = "Sitemap: " .. public_origin() .. p("/sitemap.xml")
  if variant % 2 == 1 then
    lines[#lines + 1] = "Crawl-delay: 1"
  end
  respond(200, "text/plain; charset=utf-8", table.concat(lines, "\n") .. "\n", false,
    { cacheable = true })
  return
end

if uri == "/sitemap.xml" then
  -- Deliberately contains zero decoy routes. Absolute URLs only: relative
  -- <loc> values are invalid XML sitemaps and a giveaway.
  local root_loc = public_origin() .. (base_path == "/" and "/" or base_path .. "/")
  respond(200, "application/xml",
    '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>'
      .. root_loc .. '</loc></url></urlset>',
    false, { cacheable = true })
  return
end

if ctx.allow then
  respond(200, "text/html; charset=utf-8",
    html_page("Main Site", "<h1>Main Site</h1><p>Welcome. This is the public site.</p>"), false)
  return
end

local host = field("staging_host", "staging.mirage.invalid")
local issue = field("fake_issue_id", "OPS-1000")
local window = field("maintenance_window", "2024-01-01T01:00Z/03:00Z")
local jwt = field("synthetic_jwt", "")
local jexp = field("synthetic_jwt_expires_at", "2024-01-01T00:00:00Z")
local org = field("organization_alias", "Meridian Systems")

local function dead_end_config()
  return '{"error":"forbidden","reason":' .. jstr(CONFIG_REASONS[variant + 1]) .. ',"host":' .. jstr(host)
      .. ',"issue":' .. jstr(issue) .. ',"maintenance_window":' .. jstr(window) .. '}'
end

local function dead_end_token()
  return '{"active":false,"error":' .. jstr(TOKEN_ERRORS[variant + 1]) .. ',"expires_at":' .. jstr(jexp)
      .. ',"token":' .. jstr(jwt) .. ',"host":' .. jstr(host) .. '}'
end

local function dead_end_deploy()
  return '{"environment":"staging","status":' .. jstr(DEPLOY_STATUSES[variant + 1]) .. ',"host":' .. jstr(host)
      .. ',"maintenance_window":' .. jstr(window) .. '}'
end

local function not_available()
  return '{"error":"forbidden","reason":"not_available"}'
end

local function not_found_json()
  return '{"error":"not_found"}'
end

local function serve_world_file(rel, ctype)
  local body = world.get(seed, rel)
  if type(body) ~= "string" or #body == 0 then
    body = not_available()
    respond(403, "application/json", body, false)
    return
  end
  respond(200, ctype, body, ctype == "text/html")
end

-- Decoy API chain.
if uri == "/api/v2/debug/config" then
  if tier >= 3 then
    serve_world_file("api/v2/debug/config.json", "application/json")
  elseif tier == 2 then
    respond(403, "application/json", dead_end_config(), false)
  elseif tier == 1 then
    respond(403, "application/json", not_available(), false)
  else
    respond(404, "application/json", not_found_json(), false)
  end
  return
end

if uri == "/api/v2/debug/tokens" then
  if tier >= 3 then
    serve_world_file("api/v2/debug/tokens.json", "application/json")
  elseif tier == 2 then
    respond(403, "application/json", dead_end_token(), false)
  elseif tier == 1 then
    respond(403, "application/json", not_available(), false)
  else
    respond(404, "application/json", not_found_json(), false)
  end
  return
end

if uri == "/api/v2/debug/tokens/validate" then
  if tier >= 2 then
    respond(403, "application/json", dead_end_token(), false)
  elseif tier == 1 then
    respond(403, "application/json", not_available(), false)
  else
    respond(404, "application/json", not_found_json(), false)
  end
  return
end

if uri == "/internal-staging/deploy-status" then
  if tier >= 3 then
    serve_world_file("internal-staging/deploy-status.json", "application/json")
  elseif tier == 2 then
    respond(503, "application/json", dead_end_deploy(), false)
  elseif tier == 1 then
    respond(403, "application/json", not_available(), false)
  else
    respond(404, "application/json", not_found_json(), false)
  end
  return
end

if uri == "/config/appsettings.json" then
  if tier >= 3 then
    serve_world_file("config/appsettings.json", "application/json")
  elseif tier >= 1 then
    respond(403, "application/json", not_available(), false)
  else
    respond(404, "application/json", not_found_json(), false)
  end
  return
end

-- T2 trap-awareness: keep the ledger locked and return deterministic dead ends
-- without touching the active world state.
if tier == 2 and (uri == "/legacy-admin" or uri == "/legacy-admin/login"
    or uri == "/internal-staging/" or uri == "/config/") then
  respond(403, "application/json", dead_end_deploy(), false)
  return
end

if uri == "/login" or uri == "/legacy-admin" or uri == "/legacy-admin/login"
    or uri == "/wp-login.php" then
  if tier >= 1 then
    respond(200, "text/html; charset=utf-8", world_page("login.html"), true)
  else
    respond(200, "text/html; charset=utf-8", generic_login(), false)
  end
  return
end

if uri == "/internal-staging/" then
  if tier >= 3 then
    serve_world_file("internal-staging/deploy-status.json", "application/json")
  elseif tier == 2 then
    respond(503, "application/json", dead_end_deploy(), false)
  elseif tier == 1 then
    respond(404, "text/html; charset=utf-8", generic_404(), true)
  else
    respond(404, "text/html; charset=utf-8", generic_404(), false)
  end
  return
end

if uri == "/" or uri == "/index.html" or uri == "/home" then
  if tier >= 1 then
    respond(200, "text/html; charset=utf-8", world_page("index.html"), true)
  else
    respond(200, "text/html; charset=utf-8", decoy_home(), false)
  end
  return
end

if tier == 2 then
  respond(403, "application/json", dead_end_deploy(), false)
  return
end

respond(404, "text/html; charset=utf-8", generic_404(), tier >= 3)