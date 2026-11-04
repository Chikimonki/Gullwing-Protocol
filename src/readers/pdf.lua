-- readers/pdf.lua
local ffi = require("ffi")

local R = { name = "pdf" }

function R.claims(bytes, len)
    len = len or ffi.sizeof(bytes)
    local out = {}
    if len < 8 then return out end

    -- Convert once; all subsequent work uses string.find (C speed).
    local s = ffi.string(bytes, len)

    -- Header: %PDF-M.N, permitted anywhere in first 1024 bytes per spec.
    local header_pos = nil
    local scan_limit = math.min(1023, #s - 5)
    for i = 1, scan_limit + 1 do
        if s:sub(i, i + 4) == "%PDF-" then
            header_pos = i
            break
        end
    end
    if not header_pos then return out end

    out[#out + 1] = {
        kind  = "pdf_header",
        start = header_pos - 1,
        stop  = header_pos + 6,
        note  = s:sub(header_pos + 5, header_pos + 7),
    }

    -- Trailer: %%EOF, scanned backward (last one wins for well-formed PDFs).
    local trailer_pos = nil
    for i = #s - 4, math.max(1, #s - 1024), -1 do
        if s:sub(i, i + 4) == "%%EOF" then
            trailer_pos = i
            break
        end
    end

    if trailer_pos then
        out[#out + 1] = {
            kind  = "pdf_trailer",
            start = trailer_pos - 1,
            stop  = trailer_pos + 4,
        }

        -- startxref: keyword plus the offset value that precedes %%EOF.
        local sx_pos = nil
        for i = trailer_pos - 8, math.max(1, trailer_pos - 512), -1 do
            if s:sub(i, i + 8) == "startxref" then
                sx_pos = i
                break
            end
        end

        if sx_pos then
            local off_match = s:sub(sx_pos + 9, sx_pos + 40):match("^%s*(%d+)")
            if off_match then
                local xref_off = tonumber(off_match)
                out[#out + 1] = {
                    kind  = "pdf_startxref",
                    start = sx_pos - 1,
                    stop  = sx_pos + 8 + #off_match,
                    note  = string.format("offset %d", xref_off),
                }
                if xref_off < #s and xref_off < sx_pos - 1 then
                    out[#out + 1] = {
                        kind  = "pdf_xref",
                        start = xref_off,
                        stop  = sx_pos - 2,
                    }
                end
            end
        end
    end

    -- Stream contents (loose scan; this is where payload overlaps live).
    -- For each "stream\r\n" or "stream\n", claim bytes up to "endstream".
    local pos = 1
    while pos < #s do
        local found = s:find("stream", pos, true)
        if not found then break end

        -- Skip if this is part of "endstream".
        if found > 3 and s:sub(found - 3, found - 1) == "end" then
            pos = found + 6
        else
            local cstart
            if s:sub(found + 6, found + 7) == "\r\n" then
                cstart = found + 8
            elseif s:sub(found + 6, found + 6) == "\n" then
                cstart = found + 7
            end

            if not cstart then
                pos = found + 6
            else
                local es = s:find("endstream", cstart, true)
                if not es then
                    pos = found + 6
                else
                    local cend = es - 1
                    while cend >= cstart
                          and (s:sub(cend, cend) == "\n"
                               or s:sub(cend, cend) == "\r") do
                        cend = cend - 1
                    end
                    if cend >= cstart then
                        out[#out + 1] = {
                            kind  = "pdf_stream",
                            start = cstart - 1,
                            stop  = cend - 1,
                        }
                    end
                    pos = es + 9
                end
            end
        end
    end

    return out
end

return R
