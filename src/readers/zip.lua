-- wcc/readers/zip.lua
local ffi = require("ffi")

local function u16(b, o) return b[o] + b[o+1] * 256 end
local function u32(b, o)
    return b[o] + b[o+1]*256 + b[o+2]*65536 + b[o+3]*16777216
end

local R = { name = "zip" }

local EOCD_SIZE   = 22      -- fixed part of the end-of-central-directory record
local MAX_COMMENT = 65535   -- comment_length is a u16

-- ZIP is anchored at the END of the file, and only there. Nothing at offset 0
-- is required (self-extracting archives and polyglots put arbitrary data in
-- front), so there is deliberately no PK\3\4 gate.
--
-- Claims:
--   eocd               the 22-byte end-of-central-directory record
--   central_directory  [cd_offset, cd_offset + cd_size) exactly as the EOCD
--                      states it, if that range lies inside the file
--
-- `len` is the real file length. Do not substitute ffi.sizeof(bytes): the
-- buffer may be padded, and "end of file" is the whole point of this reader.
--
-- Not handled: ZIP64. Its 0xFFFFFFFF sentinels fail the in-file check, so only
-- `eocd` is claimed.
function R.claims(bytes, len)
    len = len or ffi.sizeof(bytes)
    local out = {}
    if len < EOCD_SIZE then return out end

    -- Scan backward from the last position an EOCD can start, as far back as
    -- the longest possible comment allows.
    for i = len - EOCD_SIZE, math.max(0, len - EOCD_SIZE - MAX_COMMENT), -1 do
        if bytes[i]   == 0x50 and bytes[i+1] == 0x4B          -- "PK"
       and bytes[i+2] == 0x05 and bytes[i+3] == 0x06
        -- The comment must run exactly to EOF. This is what keeps a stray
        -- signature inside compressed data from being taken for an EOCD.
       and i + EOCD_SIZE + u16(bytes, i + 20) == len then
            out[#out+1] = { kind = "eocd", start = i, stop = i + EOCD_SIZE - 1 }

            local cd_size   = u32(bytes, i + 12)
            local cd_offset = u32(bytes, i + 16)
            if cd_size > 0 and cd_offset + cd_size <= len then
                out[#out+1] = {
                    kind  = "central_directory",
                    start = cd_offset,
                    stop  = cd_offset + cd_size - 1,
                    note  = string.format("%d entries", u16(bytes, i + 10)),
                }
            end
            break
        end
    end
    return out
end

return R
