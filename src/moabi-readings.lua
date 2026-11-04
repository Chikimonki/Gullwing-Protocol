-- MOABI-READINGS v1.0
-- Two-reading structural analysis. Layer-compatible module.

local SRC = "/mnt/d/moabi/src"
package.path = SRC .. "/?.lua;" .. package.path

local ffi = require("ffi")
local M = {}

local READER_NAMES = { "elf", "pe", "zip", "pdf", "gguf"}

local function load_readers()
    local list = {}
    for _, name in ipairs(READER_NAMES) do
        local ok, r = pcall(require, "readers." .. name)
        if ok and r then list[#list+1] = r end
    end
    return list
end

-- Layer entry point. Returns the readings table, or nil+err.
function M.analyze(path)
    local f = io.open(path, "rb")
    if not f then return nil, "cannot open " .. path end
    local data = f:read("*a")
    f:close()
    local n = #data
    if n == 0 then return nil, "empty file" end

    local bytes = ffi.new("uint8_t[?]", n)
    ffi.copy(bytes, data, n)

    local cmp = require("compare")
    local readers = load_readers()
    if #readers == 0 then return nil, "no readers available" end

    local rep = cmp.compare(bytes, readers)

    -- Deduplicate reader names across all regions.
    local seen, names = {}, {}
    for _, r in ipairs(rep.regions) do
        for _, name in ipairs(r.readers) do
            if not seen[name] then
                seen[name] = true
                names[#names+1] = name
            end
        end
    end
    table.sort(names)

    return {
        polyglot       = #names > 1,
        reader_count   = #names,
        readers        = names,
        overlap_bytes  = rep.overlap_bytes,
        conflict_count = rep.conflict_count,
        regions        = rep.regions,
        total_bytes    = n,
    }
end

-- CLI entry point — called via `gullwing readings TARGET`.
function M.main()
    local path = arg[1]
    if not path or path == "-h" or path == "--help" then
        print("Usage: gullwing readings TARGET")
        print("  Two-reading structural analysis of a binary.")
        print("  Reports whether the file parses coherently as more than one format.")
        return 0
    end

    local r, err = M.analyze(path)
    if not r then
        io.stderr:write("readings: " .. tostring(err) .. "\n")
        return 1
    end

    print(string.format("polyglot=%s  readers=[%s]  overlap_bytes=%d  conflicts=%d  total=%d",
        tostring(r.polyglot), table.concat(r.readers, ","),
        r.overlap_bytes, r.conflict_count, r.total_bytes))
    for _, reg in ipairs(r.regions) do
        print(string.format("  0x%08X-0x%08X  %-8s  [%s]",
            reg.start, reg.stop, reg.class,
            table.concat(reg.readers, ",")))
    end
    return 0
end

-- was: return M
if arg and arg[0] and arg[0]:match("moabi%-readings%.lua$") then
    os.exit(M.main())
end
return M
