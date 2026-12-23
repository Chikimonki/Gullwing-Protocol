#!/usr/bin/env luajit
--============================================================================
--  GULLWING-SERVE v1.0 — Launches API (9393) and UI (8080) and opens browser
--============================================================================

local SCRIPT_DIR = (debug.getinfo(1, "S").source:match("@(.*[/\\])") or "./"):gsub("[/\\]$", "")
local SRC = SCRIPT_DIR
local ROOT = SRC:gsub("[/\\]src$", "")

local M = {}

function M.main()
    local api_port = "9393"
    local ui_port = "8080"
    local no_browser = false
    for i = 1, #arg do
        if arg[i] == "-h" or arg[i] == "--help" then
            print("GULLWING-SERVE — start API (9393) + UI (8080) and open the browser")
            print("Usage: gullwing serve [--port N] [--ui-port N] [--no-browser]")
            print("  --port N        API port (default 9393)")
            print("  --ui-port N     UI port (default 8080)")
            print("  --no-browser    do not open the browser")
            return 0
        elseif arg[i] == "--port" and arg[i+1] then api_port = arg[i+1]
        elseif arg[i] == "--ui-port" and arg[i+1] then ui_port = arg[i+1]
        elseif arg[i] == "--no-browser" then no_browser = true
        end
    end

    -- 1. Start API server (moabi-serve.lua) in background
    os.execute(string.format(
        "luajit %s/moabi-serve.lua > /tmp/gullwing-api.log 2>&1 &", SRC))

    -- 2. Start UI server (python http.server) from src/extension in background
    os.execute(string.format(
        "cd %s/extension && python3 -m http.server %s > /tmp/gullwing-ui.log 2>&1 &",
        SRC, ui_port))

    -- 3. Give both a moment to bind
    os.execute("sleep 1")

    local api_url = string.format("http://127.0.0.1:%s", api_port)
    local ui_url  = string.format("http://127.0.0.1:%s/unified.html", ui_port)

    print(string.format("Gullwing API:     %s", api_url))
    print(string.format("Gullwing UI:      %s", ui_url))
    print("Logs: /tmp/gullwing-api.log, /tmp/gullwing-ui.log")

    if not no_browser then
        -- WSL → Windows browser: explorer.exe opens the URL and returns
        local ok = os.execute("explorer.exe '" .. ui_url .. "' 2>/dev/null")
        if ok ~= 0 then
            os.execute("powershell.exe -NoProfile Start-Process '" .. ui_url .. "' 2>/dev/null")
        end
    end

    return 0
end

return M
