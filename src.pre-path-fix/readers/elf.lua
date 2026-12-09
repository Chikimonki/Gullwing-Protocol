-- wcc/readers/elf.lua
local ffi = require("ffi")

local function u16(b, o) return b[o] + b[o+1] * 256 end
local function u32(b, o)
    return b[o] + b[o+1]*256 + b[o+2]*65536 + b[o+3]*16777216
end
local function u64(b, o)
    local lo = u32(b, o)
    local hi = u32(b, o+4)
    return lo + hi * 4294967296
end

local R = { name = "elf" }

function R.claims(bytes)
    local out = {}
    local len = ffi.sizeof(bytes)
    -- ELF magic
    if not (bytes[0]==0x7F and bytes[1]==0x45
        and bytes[2]==0x4C and bytes[3]==0x46) then
        return out
    end
    out[#out+1] = { kind = "e_ident", start = 0, stop = 15 }

    local e_phoff     = u64(bytes, 0x20)
    local e_phentsize = u16(bytes, 0x36)
    local e_phnum     = u16(bytes, 0x38)
    if e_phnum > 0 and e_phentsize > 0 then
        out[#out+1] = {
            kind = "phdr_table",
            start = e_phoff,
            stop  = e_phoff + e_phnum * e_phentsize - 1,
            note  = string.format("%d phdrs", e_phnum),
        }
    end

    local e_shoff     = u64(bytes, 0x28)
    local e_shentsize = u16(bytes, 0x3A)
    local e_shnum     = u16(bytes, 0x3C)
    if e_shnum > 0 and e_shentsize > 0 then
        out[#out+1] = {
            kind = "shdr_table",
            start = e_shoff,
            stop  = e_shoff + e_shnum * e_shentsize - 1,
            note  = string.format("%d shdrs", e_shnum),
        }
    end

    -- Section content claims (payload overlap detection)
    for i = 1, e_shnum - 1 do    -- skip index 0 (SHT_NULL)
        local sh_off = e_shoff + i * e_shentsize
        if sh_off + 64 > len then break end
        local sh_offset = u64(bytes, sh_off + 0x18)
        local sh_size   = u64(bytes, sh_off + 0x20)
        if sh_size > 0 and sh_offset + sh_size <= len then
            out[#out+1] = {
                kind  = "section_content",
                start = sh_offset,
                stop  = sh_offset + sh_size - 1,
                note  = string.format("section %d", i),
            }
        end
    end
    return out
end

return R
