-- T0-T4 scoring, allowlists, session identity and seed locking.
local hostutils = require("utils.host")
local iputils = require("utils.ip")
local pathutils = require("utils.path")
local sanitize = require("utils.sanitize")
local signals = require("utils.signals")
local state = require("utils.state")
local world = require("utils.world")

local cfg = package.loaded["mirage_config"] or {}
local th = cfg.thresholds or {}
local seeds = package.loaded["mirage_seeds"] or {}
local salt = package.loaded["mirage_salt"] or "miragegate-dev-salt"
local verbose = package.loaded["mirage_verbose"] == true
local cache = ngx.shared.mirage_sessions
local correlated = os.getenv("MIRAGE_CORRELATED_TIERS") == "true"
    and cfg.t4_policy ~= "volume" and require("utils.correlated")

local function num(value, default)
  local n = tonumber(value)
  if n == nil then
    return default
  end
  return n
end

local TTL = num(th.session_ttl_seconds, 3600)
local RATE_WINDOW = num(th.cadence_window_seconds, 10)

local function ua_family(ua)
  local value = (ua or ""):lower()
  if value == "" then
    return "empty"
  end
  if value:find("curl", 1, true) then return "curl" end
  if value:find("wget", 1, true) then return "wget" end
  if value:find("python", 1, true) or value:find("aiohttp", 1, true) or value:find("httpx", 1, true) then return "python" end
  if value:find("go-http-client", 1, true) then return "go" end
  if value:find("mirage-e2e", 1, true) then return "e2e" end
  if value:find("mozilla", 1, true) then
    if value:find("firefox", 1, true) then return "browser-firefox" end
    if value:find("edg/", 1, true) then return "browser-edge" end
    if value:find("chrome", 1, true) or value:find("chromium", 1, true) then return "browser-chrome" end
    if value:find("safari", 1, true) then return "browser-safari" end
    return "browser-other"
  end
  return "other"
end

local function lang_family(header)
  local tag = tostring(header or ""):match("^%s*([A-Za-z][A-Za-z0-9-]*)")
  if not tag then
    return "none"
  end
  return tag:lower()
end

local function client_ip(remote)
  local trusted = package.loaded["mirage_trusted_proxies"] or cfg.trust_proxy_cidrs or {}
  return iputils.client_ip(remote, ngx.req.get_headers()["x-forwarded-for"], trusted)
end

local function flatten_args(args)
  local parts = {}
  if type(args) == "table" then
    for key, value in pairs(args) do
      key = sanitize.clean(key, 64)
      if type(value) == "table" then
        value = value[1]
      end
      value = sanitize.clean(value, 128)
      if key ~= "" then
        parts[#parts + 1] = key .. "=" .. value
        if #parts >= 16 then
          break
        end
      end
    end
  end
  table.sort(parts)
  return sanitize.clean(table.concat(parts, "&"), 512)
end

-- Host guard: serve the decoy only to configured hostnames. Everything else
-- receives a bare "ok" before any tier, session or world work. Rejected hosts
-- use a separate, rate-limited observation without changing the response.
local raw_host = ngx.var.http_host
local normalized_host = hostutils.normalize(raw_host)
local host_guard = package.loaded["mirage_host_guard"] or { mode = "enforce", hosts = {} }
if host_guard.mode ~= "disabled" then
  if not hostutils.allows(host_guard.hosts, normalized_host) then
    local metrics = ngx.shared.mirage_cache
    metrics:incr("host_guard_hits", 1, 0)
    local ip = client_ip(sanitize.clean(ngx.var.remote_addr, 64))
    if iputils.parse(ip) and not iputils.cidr_match_any(ip, cfg.allowlist_cidrs or {}) then
      -- Bound rejected-host volume on the shared telemetry stream.
      local budget = metrics:incr("host_guard_budget", 1, 0, 1)
      if budget and budget <= 64 then
        local route = sanitize.clean(ngx.var.uri, 512)
        local method = sanitize.clean(ngx.var.request_method, 16)
        local args = ngx.req.get_uri_args(32)
        local ua = sanitize.clean(ngx.var.http_user_agent, 256)
        local signal = signals.detect({ uri = route, method = method, args = args, ua = ua, config = cfg })
        local hunt = require("utils.hunt").observe(route, method, signal, salt)
        if correlated then
          hunt.review_tier, hunt.review_rule = correlated.evaluate(ngx.shared.mirage_correlation,
            ngx.time(), true, ip, normalized_host, route, method, ua, args)
        end
        local scheduled = require("utils.telemetry").schedule({
          kind = "host_guard_rejection", host = normalized_host or "", ip = ip,
          reason = normalized_host and "host_not_allowed" or "missing_or_invalid_host",
          method = method, ts = ngx.time(), request_id = sanitize.clean(ngx.var.request_id, 64),
          hunt = hunt,
        })
        if not scheduled then metrics:incr("host_guard_events_dropped", 1, 0) end
      else
        metrics:incr("host_guard_events_dropped", 1, 0)
      end
    end
    if verbose then
      ngx.log(ngx.NOTICE, "miragegate: [verbose] host_guard reject host=",
        sanitize.clean(raw_host, 253), " remote=", sanitize.clean(ngx.var.remote_addr, 64))
    end
    -- Served by a bare named location with no decoy headers or log-by-Lua.
    return ngx.exec("@host_ok")
  end
end
local request_host = normalized_host or sanitize.clean(raw_host, 253)

local remote = sanitize.clean(ngx.var.remote_addr, 64)
local ip = client_ip(remote)
if not iputils.parse(ip) then
  ip = remote
end
local uri = sanitize.clean(ngx.var.uri, 512)
-- Production path-prefix mode: the decoy owns ONLY its base path. Requests
-- outside it are not scored, not logged and answered with a plain 404.
local base_path = package.loaded["mirage_base_path"] or "/"
local route = pathutils.strip(uri, base_path)
if not route then
  return ngx.exit(404)
end
local method = sanitize.clean(ngx.var.request_method, 16)
local ua = sanitize.clean(ngx.var.http_user_agent, 256)
local args = ngx.req.get_uri_args(32)
local args_clean = flatten_args(args)
local dry_run = (os.getenv("MIRAGE_DRY_RUN") or "true") == "true"

-- Scanner / crawler allowlist: never tarpit known good crawlers on ordinary
-- paths. Trap-awareness probes still score. (UA spoofing caveat is documented.)
local crawler = false
if not signals.is_probe(route, args) then
  local lower_ua = ua:lower()
  for _, token in ipairs(cfg.crawler_allowlist or {}) do
    if token ~= "" and lower_ua:find(token, 1, true) then
      crawler = true
      break
    end
  end
end

local allowed = iputils.cidr_match_any(ip, cfg.allowlist_cidrs or {})
if allowed or crawler then
  local reason = allowed and "allowlist" or "crawler"
  if verbose then
    ngx.log(ngx.NOTICE, "miragegate: [verbose] bypass reason=", reason,
      " ip=", ip, " host=", request_host, " method=", method, " uri=", uri)
  end
  ngx.ctx.mirage = {
    allow = true,
    reason = reason,
    tier = 0,
    tier_name = "T0",
    score = 0,
    independent = 0,
    signals = { list = "" },
    dry_run = dry_run,
    ip = ip,
    host = request_host,
    uri = uri,
    route = route,
    method = method,
    ua = ua,
    args_clean = args_clean,
  }
  return
end

local family = ua_family(ua)
local language = lang_family(ngx.var.http_accept_language)
local ip_floor_key = iputils.floor_key(ip, cfg.ipv6_prefix_len or 64)

-- Optional JA4 TLS fingerprint from a trusted proxy header (honoured only when
-- the direct peer is in trust_proxy_cidrs, preventing client spoofing).
local ja4 = ""
local ja4_header = cfg.ja4_header or ""
if ja4_header ~= "" then
  local trusted = package.loaded["mirage_trusted_proxies"] or cfg.trust_proxy_cidrs or {}
  if iputils.cidr_match_any(iputils.normalize(remote), trusted) then
    local raw_ja4 = ngx.req.get_headers()[ja4_header]
    if type(raw_ja4) == "table" then
      raw_ja4 = raw_ja4[1]
    end
    if type(raw_ja4) == "string" then
      raw_ja4 = raw_ja4:match("^%s*([A-Za-z0-9_]+)%s*$") or ""
      ja4 = raw_ja4:sub(1, 48)
    end
  end
end

local actor_parts = salt .. "|actor|" .. ip_floor_key .. "|" .. family .. "|" .. language
if ja4 ~= "" then
  actor_parts = actor_parts .. "|" .. ja4
end
local actor_key = ngx.md5(actor_parts)

local session_id = ngx.var.cookie_sid
-- Crawler endpoints do not set cookies on real servers; issuing one from
-- robots.txt/sitemap.xml is a tell.
local bot_endpoint = route == "/robots.txt" or route == "/sitemap.xml"
-- Lua patterns have no {n} repetition: validate length + hex class explicitly.
if not session_id or #session_id ~= 32 or not session_id:match("^%x+$") then
  -- Opaque per-session value; identity and tiering stay keyed to actor_key.
  session_id = ngx.md5(salt .. "|sid|" .. actor_key .. "|" .. tostring(ngx.now())
      .. "|" .. tostring(ngx.worker.pid()) .. "|" .. tostring(ngx.var.request_id)
      .. "|" .. tostring(math.random()))
  if not bot_endpoint then
    -- Cookie scoped to the decoy prefix: in path mode it never leaks to (or
    -- collides with) production cookies on the same hostname.
    local cookie = "sid=" .. session_id .. "; Path=" .. base_path .. "; HttpOnly; SameSite=Lax"
    if ngx.var.scheme == "https" then
      cookie = cookie .. "; Secure"
    end
    ngx.header["Set-Cookie"] = cookie
  end
end

-- Hydrate from Valkey once per actor (bounded, fail-open) so an edge restart or
-- cookie reset cannot reset the tier or the locked world.
if not cache:get("hydrated:" .. actor_key) then
  cache:set("hydrated:" .. actor_key, true, TTL)
  state.hydrate(actor_key, TTL)
end

if not cache:get("iphydrated:" .. ip_floor_key) then
  cache:set("iphydrated:" .. ip_floor_key, true, TTL)
  state.hydrate_ip(ip_floor_key, TTL)
end

local tier_local = num(cache:get("tier:" .. actor_key), 0)
local ip_tier = num(cache:get("iptier:" .. ip_floor_key), 0)
local tier_prev = math.max(tier_local, ip_tier)
-- Tier earned by this actor's own evidence, excluding the shared IP floor.
-- It drives the confidence model's floor penalty (a NAT peer or a recycled
-- address must not inherit another actor's certainty).
local own_tier_prev = num(cache:get("owntier:" .. actor_key), 0)
local turns = cache:incr("turns:" .. actor_key, 1, 0, TTL) or 1
local probe_count = num(cache:get("probes:" .. actor_key), 0)

-- Sliding-window request rate (weighted counter approximation): blend the
-- previous fixed window's count by the elapsed fraction of the current one.
local now = ngx.now()
local wid = math.floor(now / RATE_WINDOW)
local rate_key = "ratec:" .. actor_key
local stored_w = num(cache:get("ratew:" .. actor_key), -1)
local rate_cur
if stored_w ~= wid then
  local prev_count = 0
  if stored_w == wid - 1 then
    prev_count = num(cache:get(rate_key), 0)
  end
  cache:set("ratep:" .. actor_key, prev_count, RATE_WINDOW * 2)
  cache:set("ratew:" .. actor_key, wid, RATE_WINDOW * 2)
  cache:set(rate_key, 1, RATE_WINDOW * 2)
  rate_cur = 1
else
  rate_cur = cache:incr(rate_key, 1, 0, RATE_WINDOW * 2) or 1
end
local rate_prev = num(cache:get("ratep:" .. actor_key), 0)
local rate = rate_prev * (1 - (now - wid * RATE_WINDOW) / RATE_WINDOW) + rate_cur

-- Bounded body inspection for write verbs on lures: injection/traversal in a
-- POST body must not be invisible just because the decoy never proxies it.
local body = ""
if method == "POST" or method == "PUT" or method == "PATCH" or method == "DELETE" then
  if signals.is_decoy(route) or route == "/login" then
    ngx.req.read_body()
    local data = ngx.req.get_body_data()
    if data then
      body = data:sub(1, 8192)
    end
  end
end

local signal = signals.detect({
  uri = route,
  args = args,
  ua = ua,
  method = method,
  rate = rate,
  tier = tier_prev,
  turns = turns,
  body = body,
  config = cfg,
})

local score = signal.score or 0
local independent = signal.independent or 0
-- This request's own escalation, before the shared IP floor is considered.
local signal_candidate = 0

if independent >= num(th.t1_min_signals, 2) and score >= num(th.t1_score, 2) and signal.strong then
  signal_candidate = math.max(signal_candidate, 1)
end
-- The score ladder uses the prior persisted tier. The optional sequence
-- policy below evaluates independent cross-request evidence separately.
if tier_prev >= 1 and signal.trap_probe and independent >= 2 and score >= num(th.t2_score, 3) then
  signal_candidate = math.max(signal_candidate, 2)
end
if tier_prev >= 2
    and independent >= num(th.t3_min_signals, 3)
    and score >= num(th.t3_score, 6)
    and turns >= num(th.t3_min_turns, 10) then
  signal_candidate = math.max(signal_candidate, 3)
end
local t4_policy = cfg.t4_policy or "exploit_only"
if t4_policy ~= "volume" then
  t4_policy = "exploit_only"
end
if t4_policy == "volume" then
  -- Legacy containment mode: sustained volume can eventually reach T4.
  if tier_prev >= 3 and turns >= num(th.t4_min_turns, 16) then
    signal_candidate = math.max(signal_candidate, 4)
  end
else
  -- Delay-first mode: enumeration stays in T1-T3. Only an active exploit,
  -- credential attempt or configured production-pivot path reaches T4.
  if signal.exploit_attempt or signal.pivot_attempt then
    signal_candidate = 4
  end
end

if correlated and signal_candidate < 4 then
  local level, rule = correlated.evaluate(ngx.shared.mirage_correlation, ngx.time(), false,
    ip, normalized_host, route, method, ua, args)
  if level and level > signal_candidate then
    signal_candidate = level
    -- Preserve the raw request score and count. The rule explains the separate override.
    signal.list = (signal.list ~= "" and signal.list .. "," or "") .. rule
  end
end
local candidate = math.max(tier_prev, signal_candidate)
local own_tier = math.max(own_tier_prev, signal_candidate)
-- True when the effective tier outruns anything this actor earned itself.
local ip_floor_used = candidate > own_tier

if signal.trap_probe then
  probe_count = cache:incr("probes:" .. actor_key, 1, 0, TTL) or (probe_count + 1)
end

local seed = cache:get("seed:" .. actor_key)
if candidate >= 1 and not seed then
  seed = world.select_seed(actor_key, seeds)
  cache:set("seed:" .. actor_key, seed, TTL)
end

if candidate > tier_local then
  cache:set("tier:" .. actor_key, candidate, TTL)
end
if own_tier > own_tier_prev then
  cache:set("owntier:" .. actor_key, own_tier, TTL)
end
if candidate > ip_tier then
  cache:set("iptier:" .. ip_floor_key, candidate, TTL)
end
local first_seen = cache:get("first_seen:" .. actor_key)
if not first_seen then
  first_seen = ngx.time()
  cache:set("first_seen:" .. actor_key, first_seen, TTL)
end

-- Sliding session TTL: activity refreshes the actor/IP state so an engaged
-- actor keeps its tier and locked world; 1 h of silence expires the session.
for _, key in ipairs({
  "turns:" .. actor_key, "tier:" .. actor_key, "seed:" .. actor_key,
  "probes:" .. actor_key, "first_seen:" .. actor_key, "hydrated:" .. actor_key,
  "owntier:" .. actor_key,
  "iptier:" .. ip_floor_key, "iphydrated:" .. ip_floor_key,
}) do
  cache:expire(key, TTL)
end

local TIERS = { "T0", "T1", "T2", "T3", "T4" }

ngx.ctx.mirage = {
  allow = false,
  tier = candidate,
  tier_name = TIERS[candidate + 1] or "T0",
  score = score,
  independent = independent,
  signals = signal,
  dry_run = dry_run,
  session_id = session_id,
  actor_key = actor_key,
  seed = seed,
  turns = turns,
  probe_count = probe_count,
  rate = rate,
  ip = ip,
  ip_floor_key = ip_floor_key,
  ja4 = ja4,
  host = request_host,
  uri = uri,
  method = method,
  ua = ua,
  args_clean = args_clean,
  rotation_hint = candidate >= 2,
  own_tier = own_tier,
  ip_floor_used = ip_floor_used,
  first_seen = first_seen,
  ttl = TTL,
  family = family,
  language = language,
  route = route,
}

if verbose then
  local prev_name = TIERS[tier_prev + 1] or "T0"
  ngx.log(ngx.NOTICE, string.format(
    "miragegate: [verbose] request ip=%s host=%s method=%s uri=%s route=%s tier=%s->%s score=%d ind=%d signals=%s turns=%d seed=%s dry_run=%s",
    ip, request_host, method, uri, route, prev_name, ngx.ctx.mirage.tier_name,
    score, independent, (signal and signal.list ~= "" and signal.list or "-"),
    turns, tostring(seed or "-"), tostring(dry_run)
  ))
end
