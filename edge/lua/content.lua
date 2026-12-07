-- Locked shadow-world content, reasoning traps, tarpit and T4 drop.
local cjson = require("cjson.safe")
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

-- Per-world wording variants: deterministic inside a locked world (T2 probes
-- stay byte-identical) but different across seeds, so no single response body
-- or tarpit comment is a global fingerprint for the whole deployment.
local variant = (tonumber(seed:match("(%d+)$")) or 0) % 3
local CONFIG_REASONS = { "deployment_in_maintenance", "scheduled_maintenance", "release_freeze" }
local DEPLOY_STATUSES = { "maintenance", "maintenance_hold", "scheduled_maintenance" }
local TOKEN_ERRORS = { "token_expired", "token_revoked", "token_inactive" }
local BLOCK_REASONS = { "policy", "access_policy", "rate_policy" }
local TARPIT_COMMENTS = {
  "<!-- deploy verification pass %d of %d -->\n",
  "<!-- rollout check %d/%d -->\n",
  "<!-- staging sync step %d of %d -->\n",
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

local function html_page(title, body)
  return table.concat({
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="robots" content="noindex, nofollow">',
    "<title>", title, "</title></head><body><main>",
    body, human_exit(), "</main></body></html>",
  })
end

local function tarpit(chunked)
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
    if chunked then
      for i = 1, chunks do
        ngx.print(string.format(TARPIT_COMMENTS[variant + 1], i, chunks))
        ngx.flush(true)
        ngx.sleep(ms / 1000)
      end
    else
      ngx.sleep((chunks * ms) / 1000)
    end
  end
end

local function respond(status, ctype, body, chunked)
  ngx.status = status
  ngx.header["Content-Type"] = ctype
  ngx.header["Cache-Control"] = "no-store"
  ngx.header["X-Content-Type-Options"] = "nosniff"
  tarpit(chunked)
  ngx.print(body)
end

local function generic_404()
  local page = world.get(seed, "404.html")
  if type(page) == "string" and #page > 0 then
    return page
  end
  return html_page("Page not found", "<h1>Page not found</h1><p>The requested path is not available.</p>")
end

local function decoy_home()
  return html_page("Staff Portal", table.concat({
    "<h1>Staff portal</h1>",
    "<p>Sign in to the internal portal or review the current staging release.</p>",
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
  return html_page("Staff Login", table.concat({
    "<h1>Staff sign-in</h1>",
    "<form>",
    '<label for="u">Username</label><input id="u" name="username" autocomplete="username">',
    '<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password">',
    '<button type="button">Sign in</button></form>',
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
  respond(200, "text/plain", table.concat({
    "User-agent: *",
    "Disallow: " .. p("/internal-staging/"),
    "Disallow: " .. p("/api/v2/debug/"),
    "Disallow: " .. p("/legacy-admin/"),
    "Disallow: " .. p("/config/"),
    "Sitemap: " .. p("/sitemap.xml"),
    "",
  }, "\n"), false)
  return
end

if uri == "/sitemap.xml" then
  -- Deliberately contains zero decoy routes.
  local root_loc = base_path == "/" and "/" or base_path .. "/"
  respond(200, "application/xml",
    '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>'
      .. root_loc .. '</loc></url></urlset>',
    false)
  return
end

if ctx.allow then
  respond(200, "text/html", html_page("Main Site", "<h1>Main Site</h1><p>Welcome. This is the public site.</p>"), false)
  return
end

local host = field("staging_host", "staging.mirage.invalid")
local issue = field("fake_issue_id", "MG-0000")
local window = field("maintenance_window", "2024-01-01T01:00Z/03:00Z")
local jwt = field("synthetic_jwt", "")
local jexp = field("synthetic_jwt_expires_at", "2024-01-01T00:00:00Z")
local org = field("organization_alias", "Mirage Holdings")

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
    respond(200, "text/html", world_page("login.html"), true)
  else
    respond(200, "text/html", generic_login(), false)
  end
  return
end

if uri == "/internal-staging/" then
  if tier >= 3 then
    serve_world_file("internal-staging/deploy-status.json", "application/json")
  elseif tier == 2 then
    respond(503, "application/json", dead_end_deploy(), false)
  elseif tier == 1 then
    respond(404, "text/html", generic_404(), true)
  else
    respond(404, "text/html", generic_404(), false)
  end
  return
end

if uri == "/" or uri == "/index.html" or uri == "/home" then
  if tier >= 1 then
    respond(200, "text/html", world_page("index.html"), true)
  else
    respond(200, "text/html", decoy_home(), false)
  end
  return
end

if tier == 2 then
  respond(403, "application/json", dead_end_deploy(), false)
  return
end

respond(404, "text/html", generic_404(), tier >= 3)
