-- moabi-sha256.lua
-- Pure LuaJIT SHA-256. No external dependencies.

local ffi = require("ffi")
local bit = require("bit")

local band, bor, bxor, bnot = bit.band, bit.bor, bit.bxor, bit.bnot
local rshift, lshift, rol = bit.rshift, bit.lshift, bit.rol
local tobit = bit.tobit

local K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

local function process_block(state, w, block)
    for i = 0, 15 do
        local o = i * 4
        w[i] = bor(lshift(block[o], 24), lshift(block[o+1], 16),
                   lshift(block[o+2], 8), block[o+3])
    end
    for i = 16, 63 do
        local x = w[i-15]
        local s0 = bxor(rol(x, 25), rol(x, 14), rshift(x, 3))
        local y = w[i-2]
        local s1 = bxor(rol(y, 15), rol(y, 13), rshift(y, 10))
        w[i] = tobit(w[i-16] + s0 + w[i-7] + s1)
    end

    local a, b, c, d = state[0], state[1], state[2], state[3]
    local e, f, g, h = state[4], state[5], state[6], state[7]

    for i = 0, 63 do
        local S1 = bxor(rol(e, 26), rol(e, 21), rol(e, 7))
        local ch = bxor(band(e, f), band(bnot(e), g))
        local t1 = tobit(h + S1 + ch + K[i+1] + w[i])
        local S0 = bxor(rol(a, 30), rol(a, 19), rol(a, 10))
        local maj = bxor(band(a, b), band(a, c), band(b, c))
        local t2 = tobit(S0 + maj)
        h = g; g = f; f = e
        e = tobit(d + t1)
        d = c; c = b; b = a
        a = tobit(t1 + t2)
    end

    state[0] = tobit(state[0] + a)
    state[1] = tobit(state[1] + b)
    state[2] = tobit(state[2] + c)
    state[3] = tobit(state[3] + d)
    state[4] = tobit(state[4] + e)
    state[5] = tobit(state[5] + f)
    state[6] = tobit(state[6] + g)
    state[7] = tobit(state[7] + h)
end

local function sha256_buf(buf, len)
    local state = ffi.new("uint32_t[8]", {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    })
    local w = ffi.new("uint32_t[64]")
    local block = ffi.new("uint8_t[64]")

    local nblocks = math.floor(len / 64)
    for i = 0, nblocks - 1 do
        ffi.copy(block, buf + i * 64, 64)
        process_block(state, w, block)
    end

    local rem = len - nblocks * 64
    ffi.fill(block, 64, 0)
    ffi.copy(block, buf + nblocks * 64, rem)
    block[rem] = 0x80
    if rem >= 56 then
        process_block(state, w, block)
        ffi.fill(block, 64, 0)
    end
    local bitlen = len * 8
    local hi = math.floor(bitlen / 4294967296)
    local lo = bitlen % 4294967296
    block[56] = band(rshift(hi, 24), 0xff)
    block[57] = band(rshift(hi, 16), 0xff)
    block[58] = band(rshift(hi,  8), 0xff)
    block[59] = band(hi, 0xff)
    block[60] = band(rshift(lo, 24), 0xff)
    block[61] = band(rshift(lo, 16), 0xff)
    block[62] = band(rshift(lo,  8), 0xff)
    block[63] = band(lo, 0xff)
    process_block(state, w, block)

    local digest = ffi.new("uint8_t[32]")
    for i = 0, 7 do
        local v = state[i]
        digest[i*4]   = band(rshift(v, 24), 0xff)
        digest[i*4+1] = band(rshift(v, 16), 0xff)
        digest[i*4+2] = band(rshift(v,  8), 0xff)
        digest[i*4+3] = band(v, 0xff)
    end
    return digest
end

local function to_hex(digest)
    local t = {}
    for i = 0, 31 do t[#t+1] = string.format("%02x", digest[i]) end
    return table.concat(t)
end

local function sha256_file(path)
    local f = io.open(path, "rb")
    if not f then return nil end
    local data = f:read("*a")
    f:close()
    if not data then return nil end
    local n = #data
    local buf = ffi.new("uint8_t[?]", n)
    ffi.copy(buf, data, n)
    return to_hex(sha256_buf(buf, n))
end

local function sha256_string(s)
    local n = #s
    local buf = ffi.new("uint8_t[?]", n)
    ffi.copy(buf, s, n)
    return to_hex(sha256_buf(buf, n))
end

return {
    sha256_buf    = sha256_buf,
    sha256_file   = sha256_file,
    sha256_string = sha256_string,
}
