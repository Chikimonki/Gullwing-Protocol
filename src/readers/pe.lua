-- wcc/readers/pe.lua
local ffi = require("ffi")

local function u16(b, o) return b[o] + b[o+1] * 256 end
local function u32(b, o)
    return b[o] + b[o+1]*256 + b[o+2]*65536 + b[o+3]*16777216
end

local R = { name = "pe" }

local DOS_HDR = 0x40   -- sizeof(IMAGE_DOS_HEADER); e_lfanew is its last field, at 0x3C
local SEC_HDR = 40     -- sizeof(IMAGE_SECTION_HEADER)

-- Claims, in file order (they tile the headers with no gaps):
--   dos_stub       [0, e_lfanew)                     DOS header + stub (+ Rich header)
--   nt_headers     [e_lfanew, e_lfanew+24+opt_size)  "PE\0\0" + COFF header + optional header
--   section_table  [end of nt_headers, +40*nsections)
--
-- Every read is bounds-checked against ffi.sizeof(bytes): e_lfanew is a raw
-- 32-bit field, and LuaJIT does not bounds-check cdata. So `bytes` must be a
-- sized array (ffi.new("uint8_t[?]", n)), not a bare pointer.
function R.claims(bytes)
    local out = {}
    local len = ffi.sizeof(bytes)

    -- DOS magic "MZ" at offset 0.
    if len < DOS_HDR or bytes[0] ~= 0x4D or bytes[1] ~= 0x5A then
        return out
    end

    -- NT signature "PE\0\0" at e_lfanew, with the 24-byte signature + COFF
    -- header inside the buffer.
    local nt = u32(bytes, 0x3C)
    if nt + 24 > len
       or bytes[nt]   ~= 0x50 or bytes[nt+1] ~= 0x45
       or bytes[nt+2] ~= 0x00 or bytes[nt+3] ~= 0x00 then
        return out
    end

    local nsec    = u16(bytes, nt + 6)    -- COFF NumberOfSections
    local opt_len = u16(bytes, nt + 20)   -- COFF SizeOfOptionalHeader
    local nt_end  = nt + 24 + opt_len     -- first byte past the NT headers

    -- max() keeps e_lfanew (0x3C-0x3F) inside the claim even when the NT
    -- headers are tucked inside the DOS header (e_lfanew < 0x40).
    out[#out+1] = { kind = "dos_stub", start = 0,
                    stop = math.max(nt, DOS_HDR) - 1 }

    out[#out+1] = { kind = "nt_headers", start = nt, stop = nt_end - 1,
                    note = string.format("optional header %d bytes", opt_len) }

    if nsec > 0 then
        out[#out+1] = { kind = "section_table", start = nt_end,
                        stop = nt_end + nsec * SEC_HDR - 1,
                        note = string.format("%d sections", nsec) }
    end
    
    -- Section content claims (payload overlap detection)
    for i = 0, nsec - 1 do
        local sh = nt_end + i * SEC_HDR
        if sh + SEC_HDR > len then break end
        local raw_size = u32(bytes, sh + 16)
        local raw_ptr  = u32(bytes, sh + 20)
        if raw_size > 0 and raw_ptr + raw_size <= len then
            out[#out+1] = {
                kind  = "section_content",
                start = raw_ptr,
                stop  = raw_ptr + raw_size - 1,
                note  = string.format("section %d", i),
            }
        end
    end
    return out
end

return R
