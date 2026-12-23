#!/usr/bin/env luajit
--============================================================================
--  MOABI-DELTA v1.1 — Binary Supply Chain Differential Comparator
--============================================================================

local function abs_dir()
    local p = (debug.getinfo(1, "S").source:match("@(.*[/\\])") or "./"):gsub("[/\\]$", "")
    if p:sub(1, 1) ~= "/" then
        local cwd = os.getenv("PWD") or (io.popen("pwd"):read("*l"))
        p = cwd .. "/" .. p
    end
    return p
end
local SRC = abs_dir()
package.path = SRC .. "/?.lua;" .. package.path

local json = require("json")

local function load_evidence(path)
    local f = io.open(path, "r")
    if not f then return nil, "Cannot open: " .. path end
    local content = f:read("*a")
    f:close()
    local ok, data = pcall(json.decode, content)
    if not ok then return nil, "Invalid JSON: " .. tostring(data) end
    return data
end

--============================================================================
--  CHANGE DETECTION RULES
--
--  kind = "build"       structural variance expected between any two builds
--                       (counts, entropy, memory-region counts, PIE flag, ...)
--  kind = "capability"  a change in what the binary can DO or reach
--                       (new libraries/symbols, new syscalls, RWX, ELF toggle)
--                       — only these can escalate the verdict
--  kind = "info"        informational, weight 0 (ML layer — consistent with
--                       converge(), which weights uncorroborated ML at 0)
--============================================================================
local RULES = {
    -- build-shape ----------------------------------------------------------
    { path = "structure.section_count", label = "Section count changed", weight = 1.0, kind = "build" },
    { path = "structure.import_count", label = "Import count changed", weight = 1.5, kind = "build" },
    { path = "structure.export_count", label = "Export count changed", weight = 1.0, kind = "build" },
    { path = "structure.elf_type", label = "ELF type changed", weight = 2.0, kind = "build" },
    { path = "structure.has_debug", label = "Debug info toggled", weight = 0.5, kind = "build" },
    { path = "entropy_profile.global", label = "Global entropy shift", weight = 1.5, threshold = 0.5, kind = "build" },
    { path = "entropy_profile.byte_mean", label = "Byte mean shift", weight = 0.5, threshold = 10, kind = "build" },
    { path = "entropy_profile.byte_stddev", label = "Byte stddev shift", weight = 0.5, threshold = 10, kind = "build" },
    { path = "runtime.total", label = "Syscall count changed", weight = 1.5, kind = "build" },
    { path = "runtime.unique", label = "Syscall diversity changed", weight = 1.0, kind = "build" },
    { path = "runtime.file_count", label = "File I/O changed", weight = 1.0, kind = "build" },
    { path = "runtime.entropy", label = "Syscall entropy shift", weight = 1.0, threshold = 0.5, kind = "build" },
    { path = "memory.regions_total", label = "Memory regions changed", weight = 1.0, kind = "build" },
    { path = "memory.exec_regions", label = "Executable regions changed", weight = 2.0, kind = "build" },
    { path = "memory.max_exec_entropy", label = "Max exec entropy shift", weight = 1.5, threshold = 1.0, kind = "build" },
    { path = "memory.entropy_delta", label = "Memory entropy delta shift", weight = 2.0, threshold = 0.5, kind = "build" },
    -- capability -----------------------------------------------------------
    { path = "structure.is_elf", label = "ELF status changed", weight = 3.0, kind = "capability" },
    { path = "semantics.libraries.libssl", label = "libssl dependency toggled", weight = 3.0, kind = "capability" },
    { path = "semantics.libraries.libcrypto", label = "libcrypto dependency toggled", weight = 3.0, kind = "capability" },
    { path = "semantics.libraries.libcurl", label = "libcurl dependency toggled", weight = 2.5, kind = "capability" },
    { path = "semantics.libraries.libz", label = "libz dependency toggled", weight = 1.5, kind = "capability" },
    { path = "semantics.libraries.lzma", label = "lzma dependency toggled", weight = 1.5, kind = "capability" },
    { path = "semantics.libraries.ncurses", label = "ncurses dependency toggled", weight = 1.0, kind = "capability" },
    { path = "semantics.libraries.readline", label = "readline dependency toggled", weight = 1.0, kind = "capability" },
    { path = "semantics.libraries.python", label = "Python dependency toggled", weight = 2.5, kind = "capability" },
    { path = "semantics.libraries.perl", label = "Perl dependency toggled", weight = 2.0, kind = "capability" },
    { path = "semantics.libraries.ruby", label = "Ruby dependency toggled", weight = 2.0, kind = "capability" },
    { path = "semantics.symbols.has_py_eval", label = "CPython symbols toggled", weight = 2.0, kind = "capability" },
    { path = "semantics.symbols.has_curl_easy", label = "libcurl symbols toggled", weight = 2.0, kind = "capability" },
    { path = "semantics.symbols.has_ssl_ctx", label = "OpenSSL symbols toggled", weight = 2.5, kind = "capability" },
    { path = "runtime.net_count", label = "Network activity changed", weight = 2.5, kind = "capability" },
    { path = "runtime.exec_count", label = "Process creation changed", weight = 3.0, kind = "capability" },
    { path = "memory.rwx_regions", label = "RWX regions appeared", weight = 4.0, kind = "capability" },
    { path = "memory.anon_exec_regions", label = "Anonymous exec regions appeared", weight = 4.0, kind = "capability" },
    -- informational — weight 0 (uncorroborated ML is not risk; see converge()) --
    { path = "ml.class", label = "ML classification changed (informational)", weight = 0, kind = "info" },
    { path = "ml.anomaly", label = "ML anomaly status changed (informational)", weight = 0, kind = "info" },
    { path = "ml.confidence", label = "ML confidence shift (informational)", weight = 0, threshold = 10, kind = "info" },
    { path = "ml.avg_dist", label = "ML distance shift (informational)", weight = 0, threshold = 2.0, kind = "info" },
    { path = "ml.threshold", label = "ML anomaly threshold changed (informational)", weight = 0, kind = "info" },
}

--============================================================================
--  UTILITIES
--============================================================================

local function deep_get(t, path)
    local cur = t
    for k in path:gmatch("[^%.]+") do
        if type(cur) ~= "table" then return nil end
        cur = cur[k]
    end
    return cur
end

local function fmt_val(v)
    if type(v) == "number" then
        if v == math.floor(v) then return tostring(math.floor(v)) else return string.format("%.4f", v) end
    elseif type(v) == "boolean" then return v and "true" or "false"
    elseif type(v) == "string" then return v
    elseif v == nil then return "nil" end
    return tostring(v)
end

local function fmt_diff(old, new)
    return string.format("%s → %s", fmt_val(old), fmt_val(new))
end

--============================================================================
--  DELTA ENGINE
--============================================================================

local function delta(old_path, new_path)
    local old_data = load_evidence(old_path)
    if type(old_data) ~= "table" then return nil, "Cannot load: " .. old_path end
    local new_data = load_evidence(new_path)
    if type(new_data) ~= "table" then return nil, "Cannot load: " .. new_path end

    local old_id = old_data.identity or {}
    local new_id = new_data.identity or {}
    local same_binary = (old_id.sha256 == new_id.sha256)

    local changes = {}
    local total_weight = 0
    local capability_signals = {}
    local critical_signals = {}

    for _, rule in ipairs(RULES) do
        local old_val = deep_get(old_data, rule.path)
        local new_val = deep_get(new_data, rule.path)
        if old_val == nil and new_val == nil then goto continue end

        local changed = false
        local detail = ""
        if rule.threshold then
            local a = tonumber(old_val) or 0
            local b = tonumber(new_val) or 0
            if math.abs(b - a) >= rule.threshold then
                changed = true
                detail = fmt_diff(a, b) .. string.format(" (Δ=%.4f)", b - a)
            end
        else
            if old_val ~= new_val then
                changed = true
                detail = fmt_diff(old_val, new_val)
            end
        end

        if changed then
            local weight = (rule.kind == "info") and 0 or rule.weight
            local signal = {
                path = rule.path, label = rule.label, detail = detail,
                weight = weight, kind = rule.kind or "build",
            }
            changes[#changes + 1] = signal
            total_weight = total_weight + weight
            if signal.kind == "capability" then
                capability_signals[#capability_signals + 1] = signal
                if weight >= 3.0 then critical_signals[#critical_signals + 1] = signal end
            end
        end
        ::continue::
    end

    -- Verdict tiers (L-013):
    --   IDENTICAL                  same SHA-256
    --   NO STRUCTURAL CHANGE       hash differs, no rule fired
    --   INFORMATIONAL DIFFERENCE   only informational (ML) fields differ
    --   DIFFERENT VERSION          build-shape variance only — a version bump,
    --                              rebuild or libify; no capability change
    --   SUPPLY CHAIN CHANGE — SUSPICIOUS   capability change, weight < 3.0
    --   SUPPLY CHAIN CHANGE — CRITICAL     capability change, weight >= 3.0
    local verdict
    if same_binary then
        verdict = "IDENTICAL"
    elseif #changes == 0 then
        verdict = "NO STRUCTURAL CHANGE"
    elseif #capability_signals > 0 then
        if #critical_signals > 0 then
            verdict = "SUPPLY CHAIN CHANGE — CRITICAL"
        else
            verdict = "SUPPLY CHAIN CHANGE — SUSPICIOUS"
        end
    elseif total_weight == 0 then
        verdict = "INFORMATIONAL DIFFERENCE — no structural weight"
    else
        verdict = "DIFFERENT VERSION — expected build variance"
    end

    return {
        old_path = old_path, new_path = new_path,
        old_sha256 = old_id.sha256, new_sha256 = new_id.sha256,
        old_name = old_id.path, new_name = new_id.path,
        same_binary = same_binary,
        changes = changes, change_count = #changes,
        total_weight = total_weight,
        capability_count = #capability_signals, capability_signals = capability_signals,
        critical_count = #critical_signals, critical_signals = critical_signals,
        verdict = verdict,
    }
end

--============================================================================
--  REPORT
--============================================================================

local function print_report(d)
    local line = string.rep("=", 64)
    local thin = string.rep("-", 64)

    print(line)
    print("  MOABI-DELTA — Supply Chain Differential Report")
    print(line)
    print()
    print("  Old: " .. (d.old_name or "?") .. "  (" .. (d.old_sha256 or "?") .. ")")
    print("  New: " .. (d.new_name or "?") .. "  (" .. (d.new_sha256 or "?") .. ")")
    print()

    if d.same_binary then
        print("  Status: IDENTICAL — no changes detected")
    elseif d.change_count == 0 then
        print("  Status: Hash changed but no structural/behavioral differences")
    else
        print("  Status: " .. d.change_count .. " change(s) detected")
        print()

        local groups = {}
        for _, ch in ipairs(d.changes) do
            local cat = ch.path:match("^([^%.]+)") or "other"
            if not groups[cat] then groups[cat] = {} end
            groups[cat][#groups[cat] + 1] = ch
        end

        for cat, items in pairs(groups) do
            print("  [" .. cat:upper() .. "]")
            for _, ch in ipairs(items) do
                local marker = ""
                if ch.kind == "capability" then marker = " ⚠ capability"
                elseif ch.weight == 0 then marker = " (info)" end
                print(string.format("    %s: %s (weight %.1f)%s", ch.label, ch.detail, ch.weight, marker))
            end
            print()
        end

        print(thin)
        print("  [VERDICT]  " .. d.verdict)
        print(string.format("  Weight: %.1f  |  Changes: %d  |  Capability signals: %d  |  Critical: %d",
            d.total_weight, d.change_count, d.capability_count, d.critical_count))
        print()
    end

    print(line)
end

--============================================================================
--  MAIN
--============================================================================

local function main()
    if not arg[1] or not arg[2] or arg[1] == "-h" or arg[1] == "--help" then
        print("MOABI-DELTA v1.1 — Binary Supply Chain Differential Comparator")
        print("Usage: luajit moabi-delta.lua OLD.json NEW.json")
        return 0
    end
    local d, err = delta(arg[1], arg[2])
    if not d then io.stderr:write("ERROR: " .. tostring(err) .. "\n"); return 1 end
    print_report(d)
    return d.change_count > 0 and 1 or 0
end

-- Auto-run only when invoked directly as moabi-delta
local invoked_directly = arg and arg[0] and arg[0]:match("moabi%-delta")
if invoked_directly then
    local ok, ret = pcall(main)
    if not ok then io.stderr:write("\nERROR: " .. tostring(ret) .. "\n"); os.exit(1) end
    os.exit(ret or 0)
end

return { main = main }
