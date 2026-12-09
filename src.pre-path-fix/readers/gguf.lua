-- readers/gguf.lua
local ffi = require("ffi")

local function u32(b, o)
    return b[o] + b[o+1]*256 + b[o+2]*65536 + b[o+3]*16777216
end
local function u64(b, o)
    return u32(b, o) + u32(b, o+4) * 4294967296
end

local R = { name = "gguf" }

function R.claims(bytes, len)
    len = len or ffi.sizeof(bytes)
    local out = {}
    if len < 24 then return out end

    -- Magic "GGUF" at offset 0
    if not (bytes[0]==0x47 and bytes[1]==0x47
        and bytes[2]==0x55 and bytes[3]==0x46) then
        return out
    end

    local version     = u32(bytes, 4)
    local tensor_cnt  = u64(bytes, 8)
    local metadata_cnt= u64(bytes, 16)

    out[#out+1] = {
        kind  = "gguf_header",
        start = 0,
        stop  = 23,
        note  = string.format("v%d, %d tensors, %d metadata",
                              version, tensor_cnt, metadata_cnt),
    }

    -- Walk the metadata KV block. Each entry: u64 key_len, key bytes,
    -- u32 type, then type-dependent value. We only need to advance
    -- past them to find where tensor info starts.
    local pos = 24
    for _ = 1, metadata_cnt do
        if pos + 8 > len then return out end
        local klen = u64(bytes, pos)
        pos = pos + 8
        if klen > len or pos + klen + 4 > len then return out end
        pos = pos + klen

        local vtype = u32(bytes, pos)
        pos = pos + 4

        -- Advance by value size. This is a simplified type table;
        -- strings and arrays are variable-length.
        local ok = false
        if vtype == 0 then pos = pos + 1; ok = true        -- UINT8
        elseif vtype == 1 then pos = pos + 1; ok = true    -- INT8
        elseif vtype == 2 then pos = pos + 2; ok = true    -- UINT16
        elseif vtype == 3 then pos = pos + 2; ok = true    -- INT16
        elseif vtype == 4 then pos = pos + 4; ok = true    -- UINT32
        elseif vtype == 5 then pos = pos + 4; ok = true    -- INT32
        elseif vtype == 6 then pos = pos + 4; ok = true    -- FLOAT32
        elseif vtype == 7 then pos = pos + 1; ok = true    -- BOOL
        elseif vtype == 8 then                              -- STRING
            if pos + 8 > len then return out end
            local slen = u64(bytes, pos)
            pos = pos + 8
            if pos + slen > len then return out end
            pos = pos + slen
            ok = true
        elseif vtype == 9 then pos = pos + 8; ok = true    -- UINT64
        elseif vtype == 10 then pos = pos + 8; ok = true   -- INT64
        elseif vtype == 11 then pos = pos + 8; ok = true   -- FLOAT64
        elseif vtype == 12 then                             -- ARRAY
            if pos + 12 > len then return out end
            local etype = u32(bytes, pos)
            local ecount = u64(bytes, pos + 4)
            pos = pos + 12
            -- Only handle fixed-size element types in arrays;
            -- abort on nested strings/arrays to keep it simple.
            local esize
            if etype == 0 or etype == 1 or etype == 7 then esize = 1
            elseif etype == 2 or etype == 3 then esize = 2
            elseif etype == 4 or etype == 5 or etype == 6 then esize = 4
            elseif etype == 9 or etype == 10 or etype == 11 then esize = 8
            else return out end
            if ecount > len or pos + ecount * esize > len then return out end
            pos = pos + ecount * esize
            ok = true
        end
        if not ok then return out end
    end

    local metadata_end = pos - 1

    out[#out+1] = {
        kind  = "gguf_metadata",
        start = 24,
        stop  = metadata_end,
    }

    -- Tensor info entries: u64 name_len, name, u32 n_dims,
    -- u64 dims[n_dims], u32 type, u64 offset.
    local tensor_info_start = pos
    local tensor_offsets = {}
    for i = 1, tensor_cnt do
        if pos + 8 > len then return out end
        local nlen = u64(bytes, pos)
        pos = pos + 8
        if pos + nlen + 4 > len then return out end
        pos = pos + nlen

        local ndims = u32(bytes, pos)
        pos = pos + 4
        if ndims > 8 or pos + ndims * 8 + 12 > len then return out end
        pos = pos + ndims * 8 + 4 + 8   -- dims + type + offset

        -- Record the tensor's data offset for later (absolute offset
        -- relative to the end of the tensor-info block, computed after).
        local toff = u64(bytes, pos - 8)
        tensor_offsets[i] = toff
    end

    if tensor_cnt > 0 then
        out[#out+1] = {
            kind  = "gguf_tensor_info",
            start = tensor_info_start,
            stop  = pos - 1,
        }
    end

    -- Tensor data starts immediately after the tensor-info block,
    -- aligned to at least 32 bytes per the GGUF spec.
    local data_start = pos
    if data_start % 32 ~= 0 then
        data_start = data_start + (32 - data_start % 32)
    end

    -- Emit one claim per tensor. We don't know each tensor's size
    -- without decoding type + dims fully, so we emit a single claim
    -- for the whole tensor-data region. Refinement: decode each
    -- tensor's size from its type and dimension count.
    if data_start < len then
        out[#out+1] = {
            kind  = "gguf_tensor_data",
            start = data_start,
            stop  = len - 1,
            note  = string.format("%d tensors", tensor_cnt),
        }
    end

    return out
end

return R
