local _M = {}

function _M.clean(input, max_len)
  local s = tostring(input or "")
  s = s:gsub("[%z\1-\31\127]", "")
  if #s > (max_len or 256) then
    s = s:sub(1, max_len or 256)
  end
  return s
end

return _M
