-- Defence-in-depth sanitization for telemetry fields.
-- Removes ANSI/OSC escapes, control characters, zero-width/bidi characters and
-- HTML metacharacters, collapses whitespace, and truncates on UTF-8 boundaries.
local _M = {}

local function truncate_utf8(s, max_len)
  if #s <= max_len then
    return s
  end
  s = s:sub(1, max_len)
  -- Drop a trailing incomplete UTF-8 sequence.
  while #s > 0 do
    local b = s:byte(#s)
    if not b or b < 0x80 then
      break
    elseif b >= 0xC0 then
      -- Lead byte at the very end: drop it.
      s = s:sub(1, #s - 1)
      break
    else
      s = s:sub(1, #s - 1)
    end
  end
  return s
end

function _M.clean(input, max_len)
  local s = tostring(input or "")
  s = s:gsub("\27%[[0-9;?]*[ -/]*[@-~]", "")   -- CSI
  s = s:gsub("\27%][^\7]*\7", "")             -- OSC
  s = s:gsub("\27[()][A-Za-z0-9]", "")          -- charset selection
  s = s:gsub("[%z\1-\31\127]", "")             -- C0 controls + DEL
  s = s:gsub("\226\128[\139-\143]", "")       -- U+200B..U+200F
  s = s:gsub("\226\128[\170-\174]", "")       -- U+202A..U+202E
  s = s:gsub("\226\129[\160-\175]", "")       -- U+2060..U+206F
  s = s:gsub("[<>]", "")                          -- HTML metacharacters
  s = s:gsub("%s+", " ")
  s = s:gsub("^%s+", ""):gsub("%s+$", "")
  return truncate_utf8(s, tonumber(max_len) or 256)
end

return _M
