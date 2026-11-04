-- Reader = {
--   name  : string,                          -- "elf", "pe", "zip", "arm64", ...
--   claims: function(bytes) -> Claim[]       -- call once over the whole buffer
-- }
-- Claim = {
--   kind : string,     -- "ehdr", "phdr", "dos_stub", "local_file_header", ...
--   start: int,        -- byte offset, inclusive
--   stop : int,        -- byte offset, inclusive
--   note : string|nil  -- free-form, shown in reports
-- }


-- wcc/compare.lua
local M = {}

-- Given a byte buffer and a list of readers, return a report:
-- {
--   regions = { {start, stop, readers={name,...}, kinds={name->kind}, class=...}, ... },
--   overlap_bytes = int,
--   conflict_count = int,
-- }
function M.compare(bytes, readers)
    -- 1. Gather all claims.
    local all = {}
    for _, r in ipairs(readers) do
        for _, c in ipairs(r.claims(bytes)) do
            c.reader = r.name
            all[#all+1] = c
        end
    end

    -- 2. Collect every boundary into a sorted set of cut points.
    local cuts = { [0] = true }
    for _, c in ipairs(all) do
        cuts[c.start] = true
        cuts[c.stop + 1] = true
    end
    local pts = {}
    for p in pairs(cuts) do pts[#pts+1] = p end
    table.sort(pts)

    -- 3. For each elementary interval [pts[i], pts[i+1]-1], find which claims
    --    cover it.
    local regions = {}
    for i = 1, #pts - 1 do
        local lo, hi = pts[i], pts[i+1] - 1
        local covering = {}
        for _, c in ipairs(all) do
            if c.start <= lo and c.stop >= hi then
                covering[#covering+1] = c
            end
        end
        if #covering > 0 then
            -- Deduplicate by reader: one reader may emit multiple claims over
            -- the same bytes; that's not a conflict, it's an over-specification.
            local by_reader, names, kinds = {}, {}, {}
            for _, c in ipairs(covering) do
                if not by_reader[c.reader] then
                    names[#names+1] = c.reader
                    kinds[c.reader] = c.kind
                    by_reader[c.reader] = true
                end
            end

            local class
            if #names == 1 then class = "single"
            else
                -- Same kind from N readers = agreement; different = overlap.
                local distinct_kinds = {}
                for _, n in ipairs(names) do distinct_kinds[kinds[n]] = true end
                local kcount = 0
                for _ in pairs(distinct_kinds) do kcount = kcount + 1 end
                class = (kcount == 1) and "agree" or "overlap"
            end

            regions[#regions+1] = {
                start = lo, stop = hi,
                readers = names, kinds = kinds, class = class,
            }
        end
    end

    -- 4. Tally.
    local overlap_bytes, conflicts = 0, 0
    for _, r in ipairs(regions) do
        if r.class == "overlap" then
            overlap_bytes = overlap_bytes + (r.stop - r.start + 1)
            conflicts = conflicts + 1
        end
    end

    return { regions = regions, overlap_bytes = overlap_bytes,
             conflict_count = conflicts }
end

function M.report(rep, total)
    local out = {}
    for _, r in ipairs(rep.regions) do
        local names = table.concat(r.readers, ",")
        local kinds = {}
        for _, n in ipairs(r.readers) do kinds[#kinds+1] = r.kinds[n] end
        out[#out+1] = string.format(
            "0x%08X-0x%08X  %-8s  [%-16s]  %s",
            r.start, r.stop, r.class, names,
            table.concat(kinds, " | "))
    end
    out[#out+1] = string.format(
        "\noverlap_bytes=%d  conflict_count=%d  total=%d",
        rep.overlap_bytes, rep.conflict_count, total)
    return table.concat(out, "\n")
end

return M
