-- Gullwing Protocol Configuration
-- Auto-detects installation directory

local function get_base_dir()
    -- Use environment variable if set
    local env = os.getenv("GULLWING_HOME")
    if env then return env end
    
    -- Otherwise derive from script location
    local source = debug.getinfo(1, "S").source
    local path = source:match("@(.*/)") or "./"
    return path:gsub("/src/$", "")
end

return {
    BASE_DIR = get_base_dir(),
    SRC_DIR = get_base_dir() .. "/src",
    REPORTS_DIR = get_base_dir() .. "/reports",
    MODEL_PATH = get_base_dir() .. "/reports/system.model",
}
