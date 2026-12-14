-- Produce coarse hunt evidence without forwarding the target, query or headers.
local _M = {}

local sensitive_segments = {
  admin = true, auth = true, backup = true, config = true, debug = true,
  internal = true, jwt = true, login = true, oauth = true, password = true,
  private = true, secrets = true, session = true, sessions = true,
  settings = true, token = true, tokens = true, upload = true, uploads = true,
}
local script_extensions = { asp = true, aspx = true, cgi = true, jsp = true, php = true }

function _M.observe(route, method, signal, salt)
  local path = (route or "/"):lower()
  local sensitive = false
  for segment in path:gmatch("[^/]+") do
    local stem, extension = segment:match("^([^.]+)%.([^.]+)$")
    if sensitive_segments[segment] or (script_extensions[extension] and sensitive_segments[stem]) then
      sensitive = true
      break
    end
  end
  local write = method == "POST" or method == "PUT" or method == "PATCH" or method == "DELETE"
  local api = path:find("/api/", 1, true) ~= nil
  local parent = api and path:gsub("/+$", ""):match("^(.+)/[^/]+$")
  return {
    api_route = api and ngx.md5(salt .. "|hunt|" .. path) or nil,
    api_family = parent and ngx.md5(salt .. "|hunt-family|" .. parent) or nil,
    sensitive = sensitive,
    sensitive_write = sensitive and write,
    probe = signal.trap_probe == true,
    canary = signal.canary == true,
    tooling = signal.tooling == true,
  }
end

return _M
