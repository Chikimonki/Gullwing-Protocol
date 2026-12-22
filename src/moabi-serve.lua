#!/usr/bin/env luajit
--============================================================================
--  MOABI-SERVE v2.2 — Gullwing HTTP API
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
local REFLECT = SRC .. "/moabi-reflect.lua"
local MODEL_PATH = SRC:gsub("[/\\]src$", "") .. "/reports/system.model"
local PORT = 9393

package.path = SRC .. "/?.lua;" .. package.path
package.cpath = "/usr/lib/x86_64-linux-gnu/lua/5.1/?.so;" .. package.cpath
package.path = "/usr/share/lua/5.1/?.lua;" .. package.path
local socket = require("socket")
local json = require("json")

local function shq(s) return "'" .. tostring(s):gsub("'", "'\\''") .. "'" end
local function file_exists(p) local f=io.open(p,"rb"); if f then f:close() return true end; return false end
local function url_decode(s) return s:gsub("+", " "):gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end) end

-- ============================================================================
--  HANDLERS
-- ============================================================================

local function nl_summary(evidence)
    local c = evidence.convergence or {}; local ml = evidence.ml or {}; local id = evidence.identity or {}
    local sem = evidence.semantics or {}; local st = evidence.structure or {}
    local libs = {}; if sem.libraries then for lib, v in pairs(sem.libraries) do if v then libs[#libs+1] = lib end end end
    local risk_msg = { CLEAR="No suspicious indicators.", NOTABLE="Minor anomalies.", SUSPICIOUS="Concerning signals.", HOSTILE="CRITICAL: Tampered or malicious." }
    return string.format("BINARY: %s (%d bytes)\nCLASS: %s (%.1f%%)\nRISK: %s | NOVELTY: %s\nLIBRARIES: %s\nVERDICT: %s\n%s\nSignals: %s",
        (id.path or "?"):match("([^/]+)$") or "?", id.size or 0, ml.class or "?", ml.confidence or 0,
        c.risk_tier or "?", c.novelty_tier or "?", #libs > 0 and table.concat(libs, ", ") or "none",
        (c.risk_tier or "?") .. " — " .. (c.novelty_tier or "?"), risk_msg[c.risk_tier] or "",
        #(c.signals or {}) > 0 and table.concat(c.signals, "; ") or "none")
end

local function handle_reflect(params)
    local t = params.path or params.target
    if not t or t == "" then return 400, json.encode({error="missing path"}) end

    local cmd = "luajit " .. shq(REFLECT) .. " " .. shq(t)
             .. " --static-only --json --model " .. shq(MODEL_PATH)
             .. " 2>/dev/null"
    local rh = io.popen(cmd, "r")
    if not rh then return 500, json.encode({error="reflect launch failed"}) end
    local evidence_json = rh:read("*a"); rh:close()
    if not evidence_json or #evidence_json < 10 then
        return 500, json.encode({error="reflect produced no output"})
    end

    local ok, ev = pcall(json.decode, evidence_json)
    if not ok or type(ev) ~= "table" then
        return 500, json.encode({error="invalid reflect json"})
    end

    return 200, json.encode({evidence = ev, natural_language = nl_summary(ev)})
end

local function handle_status()
    local sha = "?"; if file_exists(MODEL_PATH) then local h = io.popen("sha256sum "..shq(MODEL_PATH).." 2>/dev/null"); sha = h:read("*a"):match("^(%x+)") or "?"; h:close() end
    return 200, json.encode({status="ok", version="4.2", model=MODEL_PATH, model_sha256=sha, uptime=os.time()})
end

local function handle_mcp()
    return 200, json.encode({
        schemaVersion = "1.0",
        tools = {
            {name = "gullwing_reflect", description = "9-layer convergent binary analysis", inputSchema = {type = "object", properties = {path = {type = "string"}}, required = {"path"}}},
            {name = "gullwing_status", description = "Platform health check", inputSchema = {type = "object", properties = {}}},
        }
    })
end

local function handle_health()
    local ok = file_exists(MODEL_PATH); local sha = "?"
    if ok then local h = io.popen("sha256sum "..shq(MODEL_PATH).." 2>/dev/null"); sha = h:read("*a"):match("^(%x+)") or "?"; h:close() end
    return 200, json.encode({healthy=ok, model_sha256=sha, model_integrity=ok and "verified" or "MISSING"})
end

local function handle_nl(params)
    local t = params.path or params.target
    if not t or t == "" then return 400, json.encode({error="missing path"}) end

    local cmd = "luajit " .. shq(REFLECT) .. " " .. shq(t)
             .. " --static-only --json --model " .. shq(MODEL_PATH)
             .. " 2>/dev/null"
    local rh = io.popen(cmd, "r")
    if not rh then return 500, json.encode({error="reflect launch failed"}) end
    local evidence_json = rh:read("*a")
    rh:close()
    if not evidence_json or #evidence_json < 10 then
        return 500, json.encode({error="reflect produced no output"})
    end

    local ok, ev = pcall(json.decode, evidence_json)
    if not ok or type(ev) ~= "table" then
        return 500, json.encode({error="invalid reflect json", raw=tostring(evidence_json):sub(1,200)})
    end

    return 200, json.encode({summary=nl_summary(ev)})
end

local function handle_wcc(params)
    local t = params.path or params.target; if not t or t == "" then return 400, json.encode({error="missing path"}) end
    local n = t:match("([^/]+)$") or "?"; local lib = "/tmp/" .. n .. ".so"; local hdr = "/tmp/" .. n .. ".h"
    os.execute("cp " .. shq(t) .. " " .. shq(lib) .. " 2>/dev/null"); os.execute("wld -l " .. shq(lib) .. " 2>&1")
    os.execute("wcch " .. shq(lib) .. " > " .. shq(hdr) .. " 2>/dev/null")
    local fc, fs = 0, {}; local nm = io.popen("nm " .. shq(lib) .. " 2>/dev/null | awk '$2==\"T\" && $3 !~ /^_/' | head -20")
    if nm then for line in nm:lines() do local fn = line:match(" T (.+)$"); if fn then fs[#fs+1]=fn; fc=fc+1 end end; nm:close() end
    local wh = io.popen("wldd " .. shq(t) .. " 2>&1"); local bf = "" if wh then bf = (wh:read("*a")or ""):gsub("%s+$",""); wh:close() end
    local hc = ""; local hf = io.open(hdr,"r"); if hf then hc = hf:read("*a"):sub(1,2000); hf:close() end
    return 200, json.encode({original=t, libified=lib, header_file=hdr, exported_functions=fc, function_list=fs, build_flags=bf, header_preview=hc, note="wsh "..lib})
end

local function handle_wcc_deep(params)
    local t = params.path or params.target; if not t or t == "" then return 400, json.encode({error="missing path"}) end
    local n = t:match("([^/]+)$") or "?"; local lib = "/tmp/" .. n .. ".so"
    os.execute("cp " .. shq(t) .. " " .. shq(lib) .. " 2>/dev/null"); os.execute("wld -l " .. shq(lib) .. " 2>&1")
    local wh = io.popen("echo 'functions()' | wsh " .. shq(lib) .. " 2>/dev/null"); local out = "" if wh then out = wh:read("*a") or ""; wh:close() end
    local total = tonumber(out:match("(%d+) functions matched") or "0")
    local fs = {}
    for line in out:gmatch("[^\n]+") do
        local libn, fn = line:match("^(%S+%.[%w%.]+)%s+(%S+)%s+Function")
        if libn and fn and #fs < 200 then fs[#fs+1] = {library=libn:match("([^/]+)$") or libn, name=fn} end
    end
    if #fs == 0 then
        local nm = io.popen("nm " .. shq(lib) .. " 2>/dev/null | awk '$2==\"T\" && $3 !~ /^_/ {print $3}' | head -20")
        if nm then for line in nm:lines() do local fn = line:match(" T (.+)$"); if fn and not fn:match("^_") then fs[#fs+1]={library="direct", name=fn} end end; nm:close() end
        if total == 0 then local ch = io.popen("nm -D "..shq(lib).." 2>/dev/null | grep ' T ' | wc -l"); total = tonumber(ch:read("*a") or "0"); ch:close() end
    end
    return 200, json.encode({libified=lib, total_functions=total, functions=fs, note="wsh "..lib})
end

local function handle_metamorph(params)
    local p1, p2 = params.path1, params.path2
    if not p1 or not p2 then return 400, json.encode({error="need path1 and path2"}) end
    local h = io.popen("luajit " .. shq(SRC.."/gullwing-metamorph.lua") .. " " .. shq(p1) .. " " .. shq(p2) .. " 2>&1")
    local out = h:read("*a"); h:close()
    local sim = tonumber(out:match("BIGRAM SIMILARITY: ([%d%.]+)%%") or "0")
    local ver = out:match("VERDICT: ([^\n]+)") or "?"
    return 200, json.encode({path1=p1, path2=p2, similarity=sim, verdict=ver})
end

local function handle_llm(params)
    local t = params.path or params.target
    local q = params.question or "Analyze this binary."
    if not t or t == "" then
        return 400, json.encode({error="missing path"})
    end

    local cmd = "luajit " .. shq(REFLECT) .. " " .. shq(t)
             .. " --static-only --json --model " .. shq(MODEL_PATH)
             .. " 2>/dev/null"
    local rh = io.popen(cmd, "r")
    if not rh then
        return 500, json.encode({error="reflect launch failed"})
    end
    local evidence_json = rh:read("*a")
    rh:close()
    if not evidence_json or #evidence_json < 10 then
        return 500, json.encode({error="reflect produced no output"})
    end

    local prompt = [[You are explaining a Gullwing binary-analysis result.

Rules:
- convergence.risk_tier is the authoritative verdict: CLEAR = no structural risk; NOTABLE = weak; SUSPICIOUS = notable conflict; HOSTILE = strong.
- Signals labelled "informational only" must not be used to override risk_tier.
- "ML novelty uncorroborated" is informational; it is not evidence of malice.
- Do not call a CLEAR binary malicious.
- Keep the answer to 1-2 sentences.

Question: ]] .. q .. "\n\nJSON:\n" .. evidence_json

    local payload = json.encode({
        model = "qwen3.5:9b",
        messages = { { role = "user", content = prompt } },
        think = false,
        stream = false,
        keep_alive = "30m",
        options = { temperature = 0, num_predict = 500 },
    })

    local tmp = os.tmpname() .. ".llm.json"
    local pf = io.open(tmp, "w")
    if not pf then
        return 500, json.encode({error="cannot write payload tmpfile"})
    end
    pf:write(payload)
    pf:close()

    local ch = io.popen(
        "curl -s -X POST http://127.0.0.1:11434/api/chat"
        .. " -H 'Content-Type: application/json'"
        .. " -d @" .. shq(tmp) .. " 2>&1"
    )
    if not ch then
        os.remove(tmp)
        return 500, json.encode({error="curl to Ollama failed"})
    end
    local raw = ch:read("*a")
    ch:close()
    os.remove(tmp)

    local ok, resp = pcall(json.decode, raw)
    if not ok or type(resp) ~= "table" then
        return 500, json.encode({error="invalid Ollama response", raw=tostring(raw):sub(1,200)})
    end
    if resp.error then
        return 500, json.encode({error="Ollama error", detail=tostring(resp.error)})
    end
    if not resp.message or not resp.message.content then
        return 500, json.encode({error="Ollama returned no message", raw=tostring(raw):sub(1,200)})
    end

    local content = resp.message.content or ""
    return 200, json.encode({
        analysis = content,
        model = "qwen3.5:9b",
    })
end

-- ============================================================================
--  SERVER
-- ============================================================================

local function respond(client, code, body)
    client:send(string.format("HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", code, code==200 and "OK" or "Error", #body, body))
    client:close()
end

local function handle_run_game(params)
    local game = params.game or "golf"
    local level = params.level or ""
    local root = SRC:gsub("/src$", "")  -- resolves to /mnt/d/moabi or /mnt/d/dsh-work/moabi
    local games = {
        golf = SRC .. "/gullwing-arcade.lua",
        cobol = root .. "/arcade/cobol-quest/game.lua",
        detective = root .. "/arcade/binary-detective/game.lua",
        entropy = root .. "/arcade/entropy-hunter/game.lua",
        procurement = root .. "/arcade/procurement-pursuit/game.lua",
        fleet = root .. "/arcade/fleet-commander/game.lua",
    }
    local path = games[game]
    if not path then
        return 404, json.encode({error="game not found"})
    end
    local cmd = "luajit " .. shq(path)
    if level and level ~= "" then
        cmd = cmd .. " " .. shq(level)
    end
    cmd = cmd .. " 2>&1"
        local f = io.open(path, "r")
    if not f then
        return 404, json.encode({error="game file not found", game=game, path=path})
    end
    f:close()
    return 200, json.encode({
        game = game,
        level = level,
        path = path,
        available = true,
        message = "Game found and ready.",
    })
end

local function start()
    local server = socket.tcp(); server:setoption("reuseaddr", true); assert(server:bind("127.0.0.1", PORT)); server:listen(10)
    print(string.format("GULLWING-SERVE v2.2 — http://127.0.0.1:%d", PORT))
    print("  /status /mcp /health /reflect /nl /wcc /wcc/deep /metamorph/compare /llm")
    while true do
        local client = server:accept()
        if client then
            client:settimeout(5)
            local line = client:receive("*l")
            if line then
                local method, path = line:match("^(%S+)%s+(%S+)")
                local clen = 0
                while true do local hdr = client:receive("*l"); if not hdr or hdr == "" then break end; local cl = hdr:match("^Content%-Length:%s+(%d+)"); if cl then clen = tonumber(cl) end end
                local body = clen > 0 and (client:receive(clen) or "") or ""
        local params = {}
        if body and #body > 0 then
            -- JSON body (Content-Type: application/json) — one-line decode
            if body:sub(1, 1) == "{" then
                local ok, decoded = pcall(json.decode, body)
                if ok and type(decoded) == "table" then
                    params = decoded
                end
            end
            -- Form-encoded fallback (a=b&c=d) — existing behaviour preserved
            if next(params) == nil then
                for k, v in body:gmatch("([^&=]+)=([^&]*)") do
                    params[url_decode(k)] = url_decode(v)
                end
            end
        end
                local code, resp = 404, json.encode({error="not found"})
                if path == "/status" then code, resp = handle_status()
                elseif path == "/mcp" then code, resp = handle_mcp()
                elseif path == "/health" then code, resp = handle_health()
                elseif path == "/reflect" and method == "POST" then code, resp = handle_reflect(params)
                elseif path:match("^/run%-game") then
                    local qs = path:match("%?(.*)$") or ""
                    local qparams = {}
                    for k, v in qs:gmatch("([^&=]+)=([^&=]*)") do qparams[k] = v end
                    code, resp = handle_run_game(qparams)

                elseif path == "/nl" and method == "POST" then code, resp = handle_nl(params)
                elseif path == "/wcc" and method == "POST" then code, resp = handle_wcc(params)
                elseif path == "/wcc/deep" and method == "POST" then code, resp = handle_wcc_deep(params)
                elseif path == "/metamorph/compare" and method == "POST" then code, resp = handle_metamorph(params)
                elseif path == "/llm" and method == "POST" then code, resp = handle_llm(params)
                end
                respond(client, code, resp)
            else client:close() end
        end
    end
end

start()
