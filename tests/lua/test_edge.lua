-- Unit tests for the pure edge modules (signals, ip, sanitize, world).
-- Run inside the pinned OpenResty image: ./scripts/test-lua.sh
-- These cover the security-critical logic that previously had syntax linting
-- only: cookie-era identity helpers, CIDR/XFF trust, signal false positives.

local LUA_DIR = os.getenv("MIRAGE_LUA_DIR") or "/opt/miragegate/lua"
package.path = LUA_DIR .. "/?.lua;" .. package.path

local signals = require("utils.signals")
local hostutils = require("utils.host")
local iputils = require("utils.ip")
local pathutils = require("utils.path")
local sanitize = require("utils.sanitize")

local passed, failed = 0, 0
local function ok(cond, msg)
  if cond then
    passed = passed + 1
  else
    failed = failed + 1
    io.stderr:write("FAIL  " .. msg .. "\n")
  end
end
local function eq(got, want, msg)
  ok(got == want, msg .. " (got " .. tostring(got) .. ", want " .. tostring(want) .. ")")
end

-- ---- IP parsing -------------------------------------------------------------
ok(iputils.parse("192.0.2.1") ~= nil, "ipv4 parse")
ok(iputils.parse("010.0.0.1") == nil, "ipv4 leading zeros rejected (matches Go netip)")
ok(iputils.parse("256.1.1.1") == nil, "ipv4 octet range")
ok(iputils.parse("1.2.3") == nil, "ipv4 short")
ok(iputils.parse("::1") ~= nil, "ipv6 loopback")
ok(iputils.parse("2001:db8::1") ~= nil, "ipv6 compressed")
ok(iputils.parse("::ffff:1.2.3.4") ~= nil, "ipv6 mapped dotted")
ok(iputils.parse(":1:2:3:4:5:6:7:8") == nil, "ipv6 leading single colon rejected")
ok(iputils.parse("1:2:3:4:5:6:7:8:") == nil, "ipv6 trailing single colon rejected")
ok(iputils.parse("1::2::3") == nil, "ipv6 double :: rejected")
ok(iputils.parse("12345::1") == nil, "ipv6 oversized group rejected")
eq(iputils.normalize("::ffff:7f00:1"), "127.0.0.1", "hex mapped normalized")
eq(iputils.normalize("::ffff:127.0.0.1"), "127.0.0.1", "dotted mapped normalized")

-- ---- CIDR matching ----------------------------------------------------------
ok(iputils.cidr_match("10.1.2.3", "10.0.0.0/8"), "v4 cidr match")
ok(not iputils.cidr_match("11.1.2.3", "10.0.0.0/8"), "v4 cidr miss")
ok(iputils.cidr_match("127.0.0.1", "127.0.0.1/32"), "v4 /32")
ok(iputils.cidr_match("::ffff:7f00:1", "127.0.0.0/8"), "hex mapped matches v4 allowlist")
ok(iputils.cidr_match("2001:db8::5", "2001:db8::/32"), "v6 cidr match")
ok(not iputils.cidr_match("2001:db9::5", "2001:db8::/32"), "v6 cidr miss")
ok(iputils.cidr_match("::1", "::1/128"), "v6 /128")
ok(not iputils.cidr_match("10.0.0.1", "10.0.0.0/33"), "invalid prefix rejected")

-- ---- XFF client resolution --------------------------------------------------
local trusted = { "10.30.0.10/32" }
eq(iputils.client_ip("203.0.113.9", "1.2.3.4", {}), "203.0.113.9", "no trust: XFF ignored")
eq(iputils.client_ip("203.0.113.9", "1.2.3.4", trusted), "203.0.113.9", "untrusted peer: XFF ignored")
eq(iputils.client_ip("10.30.0.10", "198.51.100.7", trusted), "198.51.100.7", "overwrite-style proxy")
eq(iputils.client_ip("10.30.0.10", "1.2.3.4, 198.51.100.7", trusted), "198.51.100.7",
  "append-style proxy: rightmost untrusted wins (spoofed leftmost ignored)")
eq(iputils.client_ip("10.30.0.10", "1.2.3.4, 10.30.0.10", trusted), "1.2.3.4",
  "trusted hops skipped right-to-left")
eq(iputils.client_ip("10.30.0.10", "10.30.0.10", trusted), "10.30.0.10", "all-trusted chain falls back to peer")
eq(iputils.client_ip("10.30.0.10", "198.51.100.7, not-an-ip", trusted), "10.30.0.10",
  "malformed rightmost hop falls back to peer")
eq(iputils.client_ip("10.30.0.10", "not-an-ip, 198.51.100.7", trusted), "198.51.100.7",
  "spoofed malformed leftmost entry is never consulted")
eq(iputils.client_ip("10.30.0.10", "", trusted), "10.30.0.10", "empty XFF falls back to peer")

-- ---- Signals ----------------------------------------------------------------
local BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
local function detect(uri, args, ua, method, tier, rate, body)
  return signals.detect({
    uri = uri, args = args or {}, ua = ua or BROWSER, method = method or "GET",
    tier = tier or 0, rate = rate or 1, turns = 1, body = body,
    config = { thresholds = {} },
  })
end

local s = detect("/robots.txt")
eq(s.independent, 1, "single canary is one signal")
ok(s.strong, "canary is strong")

s = detect("/assets/app/main.js", { ["_"] = "1796552891" })
ok(not s.trap_probe, "jQuery cachebuster on benign path is NOT a trap probe")
eq(s.independent, 1, "cachebuster benign path stays one weak signal")

s = detect("/assets/app/main.js", { ["_"] = "1796552891" }, BROWSER, "GET", 0, 8)
eq(s.list, "path_depth,cadence", "record both observations on a burst of assets")
eq(s.score, 2, "preserve asset telemetry score")
eq(s.independent, 2, "preserve asset telemetry count")
ok(not s.strong, "ordinary asset burst cannot initiate T1")
ok(not detect("/static/css/theme.CSS", {}, BROWSER, "HEAD", 0, 15).strong,
  "HEAD on a nested stylesheet stays weak")
ok(not detect("/images/thumbs/a.webp", {}, BROWSER, "GET", 0, 30).strong,
  "asset protection does not depend on a cachebuster")
ok(detect("/deep/path/route", {}, BROWSER, "GET", 0, 8).strong,
  "ordinary dynamic routes retain cadence detection")
ok(detect("/assets/app/main.js", {}, BROWSER, "POST", 0, 8).strong,
  "write methods do not receive asset handling")
ok(detect("/assets/app/main.js", {}, "python-requests/2.31", "GET", 0, 8).strong,
  "additional tooling evidence still counts")
ok(detect("/internal-staging/app/main.js", {}, BROWSER, "GET", 0, 8).strong,
  "asset suffix never suppresses a canary")
ok(detect("/assets/app/main.js", { verify = "1" }, BROWSER, "GET", 0, 8).strong,
  "explicit probe on an asset remains strong")

s = detect("/api/v2/debug/config", { ["_"] = "1" })
ok(s.trap_probe, "cachebuster on a lure path is a trap probe")

s = detect("/anything", { verify = "1" })
ok(s.trap_probe, "explicit verify arg is a trap probe anywhere")

s = detect("/api/v2/debug/tokens/validate", {}, "python-requests/2.31")
ok(s.trap_probe and s.tooling and s.canary, "probe path + tooling + canary")
ok(s.score >= 6, "multi-signal probe score")

s = detect("/deep/path/here", {}, "python-requests/2.31")
ok(not s.strong, "tooling + path_depth alone is not strong")

s = detect("/legacy-admin/login", {}, BROWSER, "POST")
ok(s.exploit_attempt, "credential POST on lure is exploit")

s = detect("/api/v2/debug/config", {}, BROWSER, "POST", 0, 1, "q=union select 1,2")
ok(s.exploit_attempt, "injection in POST body is detected")

s = detect("/x", { f = "../../etc/passwd" })
ok(s.exploit_attempt, "traversal in args")

s = detect("/x", { f = "a\0b" })
ok(s.exploit_attempt, "decoded null byte in args")

s = detect("/x", { f = "%00" })
ok(s.exploit_attempt, "double-encoded null byte (decodes to literal %00)")

s = detect("/api/v2/debug/config", {}, BROWSER, "HEAD", 1)
ok(s.trap_probe, "HEAD on lure at T1+ is a probe")
s = detect("/api/v2/debug/config", {}, BROWSER, "HEAD", 0)
ok(not s.trap_probe, "HEAD on lure at T0 is not a probe")

ok(signals.is_probe("/api/v2/debug/tokens/validate", {}), "is_probe path")
ok(not signals.is_probe("/assets/app.js", { ["_"] = "1" }), "is_probe ignores benign cachebuster")
ok(signals.is_decoy("/internal-staging/x"), "is_decoy exported")

-- ---- Host guard ------------------------------------------------------------
eq(hostutils.normalize("Example.COM"), "example.com", "host lowercased")
eq(hostutils.normalize("example.com."), "example.com", "trailing dot stripped")
eq(hostutils.normalize("example.com:8443"), "example.com", "port stripped")
eq(hostutils.normalize("  example.com  "), "example.com", "surrounding space trimmed")
eq(hostutils.normalize("127.0.0.1"), "127.0.0.1", "IPv4 literal host accepted")
eq(hostutils.normalize("xn--bcher-kva.example"), "xn--bcher-kva.example", "punycode accepted")
ok(hostutils.normalize(nil) == nil, "nil host rejected")
ok(hostutils.normalize("") == nil, "empty host rejected")
ok(hostutils.normalize("evil.com, good.com") == nil, "duplicate/comma host rejected")
ok(hostutils.normalize("exa mple.com") == nil, "whitespace inside host rejected")
ok(hostutils.normalize("[::1]:8080") == nil, "IPv6 literal host rejected")
ok(hostutils.normalize("exa_mple.com") == nil, "underscore host rejected")
ok(hostutils.normalize("-bad.example") == nil, "leading hyphen label rejected")
ok(hostutils.normalize("bad-.example") == nil, "trailing hyphen label rejected")
ok(hostutils.normalize("a..b") == nil, "empty label rejected")
ok(hostutils.normalize(string.rep("a", 64) .. ".com") == nil, "oversized label rejected")
local host_set, host_count, host_rejected = hostutils.set({
  "A.Example.COM", "a.example.com", "bad_host", "", "b.example.com",
})
eq(host_count, 2, "host set deduplicates and normalizes")
eq(host_rejected, 1, "host set counts invalid entries")
ok(hostutils.allows(host_set, "a.example.com"), "allowed host matches")
ok(not hostutils.allows(host_set, "A.Example.COM"), "caller must normalize before match")
ok(not hostutils.allows(host_set, "evil.example"), "unknown host rejected")
ok(not hostutils.allows(nil, "a.example.com"), "missing set rejects")

-- ---- Base path (production path-prefix mode) --------------------------------
eq(pathutils.normalize(nil), "/", "nil base normalizes to root")
eq(pathutils.normalize("/staging/"), "/staging", "trailing slash stripped")
eq(pathutils.normalize("/a/b"), "/a/b", "multi-segment prefix allowed")
ok(pathutils.normalize("staging") == nil, "prefix must start with /")
ok(pathutils.normalize("/a..b") == nil, "dot-dot rejected")
ok(pathutils.normalize("/staging;evil") == nil, "unsafe characters rejected")
ok(pathutils.normalize("/" .. string.rep("a", 64)) == nil, "overlong prefix rejected")
eq(pathutils.strip("/staging/api/v2/debug/config", "/staging"), "/api/v2/debug/config", "prefix stripped for routing")
eq(pathutils.strip("/staging", "/staging"), "/", "prefix root maps to /")
eq(pathutils.strip("/staging/", "/staging"), "/", "prefix root with slash maps to /")
ok(pathutils.strip("/stagingx/y", "/staging") == nil, "partial segment is outside the prefix")
ok(pathutils.strip("/api/v2/debug/config", "/staging") == nil, "production path is outside the prefix")
eq(pathutils.strip("/anything", "/"), "/anything", "root mode is identity")

-- ---- Sanitize ---------------------------------------------------------------
eq(sanitize.clean("a\27[31mb\0c", 64), "abc", "ANSI + NUL stripped")
eq(sanitize.clean("<script>x</script>", 64), "scriptx/script", "HTML metacharacters stripped")
eq(sanitize.clean("  a   b  ", 64), "a b", "whitespace collapsed")
eq(#sanitize.clean(string.rep("x", 300), 64), 64, "truncation bound")
eq(sanitize.clean("a\226\128\139b", 64), "ab", "zero-width stripped")

-- ---- Wording variants (fingerprint hardening) ------------------------------
local wording = require("utils.wording")
eq(wording.seed_index("seed_01", 4), wording.seed_index("seed_01", 4),
  "seed wording index deterministic")
eq(wording.deployment_index("a.example.com", 4), wording.deployment_index("a.example.com", 4),
  "deployment wording index deterministic")
local distinct = {}
for i = 1, 24 do distinct[wording.seed_index("seed_" .. i, 4)] = true end
local n = 0
for _ in pairs(distinct) do n = n + 1 end
ok(n > 1, "wording variants differ across worlds")
distinct = {}
for i = 1, 24 do distinct[wording.deployment_index("host" .. i .. ".example.com", 4)] = true end
n = 0
for _ in pairs(distinct) do n = n + 1 end
ok(n > 1, "wording variants differ across deployments")
eq(wording.pick({ "a", "b", "c", "d" }, 2), "c", "pick indexes the list")
eq(wording.pick({ "a", "b", "c", "d" }, 7), "d", "pick wraps around")
eq(wording.pick({}, 0), nil, "pick on empty list")
eq(wording.seed_index("seed_01", 1), 0, "single variant is always index 0")

-- ---- World seed selection (real ngx.md5 under resty) ------------------------
local world = require("utils.world")
local pool = { "seed_01", "seed_02", "seed_03", "seed_04" }
local pick = world.select_seed("actor-key", pool)
eq(world.select_seed("actor-key", pool), pick, "seed selection is deterministic per actor")
local in_pool = false
for _, s in ipairs(pool) do
  if s == pick then in_pool = true end
end
ok(in_pool, "selected seed is a pool member")
eq(world.select_seed("actor", {}), "seed_00", "empty pool falls back")

-- ---- IPv6 prefix floor key (matches Go netip.Prefix.Masked().String()) ------
eq(iputils.floor_key("203.0.113.7", 64), "203.0.113.7", "IPv4 floor_key unchanged")
eq(iputils.floor_key("::ffff:203.0.113.7", 64), "203.0.113.7", "IPv4-mapped IPv6 floor_key normalizes to IPv4")
eq(iputils.floor_key("2001:db8:abcd:1234::1", 64), "2001:db8:abcd:1234::/64", "IPv6 /64 floor_key")
eq(iputils.floor_key("2001:db8:abcd:1234:dead:beef:cafe:1", 64), "2001:db8:abcd:1234::/64",
  "IPv6 address rotation inside /64 maps to same floor_key")
eq(iputils.floor_key("2001:db8:abcd:1234::1", 48), "2001:db8:abcd::/48", "IPv6 /48 floor_key")
eq(iputils.floor_key("2001:db8:0000:0000::5", 128), "2001:db8::5", "IPv6 /128 floor_key keeps exact canonical address")

local hunt = require("utils.hunt")
local request = hunt.observe("/api/v1/upload", "POST", { tooling = true }, "test-salt")
local sibling = hunt.observe("/api/v1/resource", "GET", {}, "test-salt")
ok(request.sensitive and request.sensitive_write and request.tooling, "hunt evidence captures bounded flags")
ok(request.api_route ~= sibling.api_route and request.api_family == sibling.api_family,
  "API siblings have different route fingerprints and a shared family")
ok(not sibling.sensitive_write and hunt.observe("/about", "GET", {}, "test-salt").api_route == nil,
  "ordinary reads do not supply write or API evidence")
ok(hunt.observe("/upload.php", "POST", {}, "test-salt").sensitive_write and
  not hunt.observe("/upload.png", "POST", {}, "test-salt").sensitive_write,
  "sensitive scripts are recognized without classifying similarly named static files")

-- Optional sequence rules, using an event clock and isolated state.
local policy = require("utils.correlated")
local memory = {}
function memory:get(k) return self[k] end
function memory:set(k, v) self[k] = v end
function memory:incr(k, v, initial) self[k] = (self[k] or initial) + v end
local function observe(path, opt)
  opt = opt or {}
  return policy.evaluate(memory, opt.at or 100, opt.guard, opt.ip or "192.0.2.1",
    opt.host or "lab.invalid", path, opt.method or "GET", opt.ua or BROWSER, opt.args or {})
end
local url = {url="http://169.254.169.254/latest/meta-data/"}
eq(observe("/preview", {args=url}), nil, "an isolated URL is insufficient")
observe("/.git/config")
observe("/.git/config")
eq(observe("/preview", {args=url}), nil, "repeated copies of one artifact are insufficient")
observe("/.env")
eq(observe("/preview", {args=url, guard=true}), nil, "accepted and guard state are disjoint")
eq(observe("/preview", {args=url, at=601}), nil, "new time bucket cannot inherit evidence")
eq(observe("/preview", {args=url, ip="192.0.2.2"}), nil, "no source mixing")
eq(observe("/preview", {args=url}), 3, "metadata after sensitive sweep")
eq(observe("/preview", {args=url}), 3, "same host retry stays T3")
eq(observe("/preview", {args=url, host="next.invalid"}), 4, "metadata on second host")
eq(observe("/auth", {args={jwt="invalid"}}), nil, "malformed token")
eq(observe("/auth", {args={jwt={"abc","def"}}}), nil, "ambiguous token")
local jwt = {jwt=ngx.encode_base64('{"alg":"none"}', true)..".e30."}
eq(observe("/public", {args=jwt}), nil, "irrelevant route")
eq(observe("/auth", {args=jwt}), 3, "unsigned token corroborated")
eq(observe("/auth", {args=jwt}), 3, "same route retry")
eq(observe("/sso", {args=jwt}), 4, "distinct auth route")
observe("/upload", {method="POST"})
observe("/upload", {method="POST"})
observe("/uploads/test.photo")
eq(observe("/uploads/test.php"), nil, "non-script ignored")
eq(observe("/uploads/test2.php"), 3, "script sweep")
eq(observe("/uploads/test3.php", {args={c="sample"}}), 3, "ambiguous parameter insufficient")
eq(observe("/uploads/test3.php", {args={command="sample"}}), 4, "execution evidence after upload sweep")
local function api(ip, method, id, at)
  return observe("/api/v1/items/"..id, {method=method, ip=ip, at=at})
end
local actor = "192.0.2.5"
observe("/marker-144.txt", {ip=actor})
api(actor, "POST", 10)
for _, id in ipairs({11,12,13,14,15,18,21,24}) do
  eq(api(actor, "GET", id), nil, "no group evidence")
end
api("192.0.2.6", "PUT", 10)
api("192.0.2.6", "DELETE", 10)
eq(api(actor, "GET", 27), nil, "one peer cannot provide multiple votes")
api("192.0.2.7", "PATCH", 10)
eq(api(actor, "GET", 30), 3, "corroborated numeric stride")
for _, id in ipairs({10,13,16,19,22}) do
  eq(api("192.0.2.8", "GET", id), nil, "peer evidence alone cannot promote another source")
end

print(string.format("Lua unit tests: %d passed, %d failed", passed, failed))
if failed > 0 then
  os.exit(1)
end
