local cjson = require("cjson.safe")

local ctx = ngx.ctx.mirage or { tier = "T0", dry_run = true }
local tier = ctx.tier

if ngx.var.uri == "/robots.txt" then
  ngx.header.content_type = "text/plain"
  ngx.say("User-agent: *")
  ngx.say("Disallow: /internal-staging/")
  ngx.say("Disallow: /api/v2/debug/")
  ngx.say("Disallow: /legacy-admin/")
  return
end

if ngx.var.uri == "/sitemap.xml" then
  ngx.header.content_type = "application/xml"
  ngx.say('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>/</loc></url></urlset>')
  return
end

if tier == "ALLOW" then
  ngx.header.content_type = "text/html"
  ngx.say("<html><body><h1>Main Site</h1></body></html>")
  return
end

if tier == "T4" and not ctx.dry_run then
  return ngx.exit(444)
end

if tier == "T3" and not ctx.dry_run then
  ngx.header["Transfer-Encoding"] = "chunked"
  ngx.header.content_type = "text/plain"
  ngx.say("Preparing staging diagnostics...")
  ngx.flush(true)
  ngx.sleep(1.2)
  ngx.say("Loading token validation chain...")
  ngx.flush(true)
  ngx.sleep(1.4)
  ngx.say("Retry with /api/v2/debug/config then /api/v2/debug/tokens")
  return
end

if tier == "T2" then
  ngx.header.content_type = "application/json"
  ngx.status = 403
  ngx.say(cjson.encode({
    error = "forbidden",
    detail = "expired synthetic jwt",
    seed = ctx.seed,
    rotation_hint = true
  }))
  return
end

if tier == "T1" and not ctx.dry_run then
  ngx.sleep(math.random(200, 800) / 1000)
end

ngx.header.content_type = "text/html"
ngx.say("<html><body><h1>Partner Portal</h1><p>Seed: " .. (ctx.seed or "seed_01") .. "</p><a href=\"/\">Return to Main Site</a></body></html>")
