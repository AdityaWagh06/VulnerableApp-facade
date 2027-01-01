-- Run from lua-modules: lua5.4 test_vulnerableapp_utility.lua
local cjson = require("cjson.safe")

ngx = { ERR = "error", log = function() end }

local utility = require("vulnerableapp_utility")

local function ok(body)
    return { status = 200, body = body }
end

local disabled = { status = 204, body = "" }

-- Order of arguments: base, jsp, php, llmforge
local function merge(base, jsp, php, llmforge)
    return assert(cjson.decode(utility.merge_vulnerability_information(base, jsp, php, llmforge)))
end

local new_row = '[{"url":"/a","cweIds":[22,79],"wascIds":[8,33]}]'
local both_row = '[{"url":"/b","vulnerabilityTypes":["XXE"],"cweIds":[611],"wascIds":[]}]'
local old_row = '[{"url":"/c","vulnerabilityTypes":["XXE"]}]'

-- Every app is merged under its own name and keeps its fields
local merged = merge(ok(both_row), ok(old_row), ok(new_row), ok(new_row))

local base = merged["VulnerableApp"][1]
assert(base.vulnerabilityTypes[1] == "XXE")
assert(base.cweIds[1] == 611)
assert(#base.wascIds == 0)

-- An app on the old schema gets no new fields
local jsp = merged["VulnerableApp-jsp"][1]
assert(jsp.vulnerabilityTypes[1] == "XXE")
assert(jsp.cweIds == nil and jsp.wascIds == nil)

for _, app in ipairs({ "VulnerableApp-php", "llmforge" }) do
    local row = merged[app][1]
    assert(row.cweIds[1] == 22 and row.cweIds[2] == 79)
    assert(row.wascIds[1] == 8 and row.wascIds[2] == 33)
end

-- An empty list stays [] and does not become {}
local raw = utility.merge_vulnerability_information(ok(both_row), disabled, disabled, disabled)
assert(raw == '{"VulnerableApp":' .. both_row .. "}")

-- Apps that are off, down or not sending JSON are left out
merged = merge({ status = 502, body = "" }, disabled, ok("not available"), ok(new_row))
assert(merged["llmforge"][1].cweIds[1] == 22)
assert(merged["VulnerableApp"] == nil)
assert(merged["VulnerableApp-jsp"] == nil)
assert(merged["VulnerableApp-php"] == nil)

-- No app available
assert(next(merge(disabled, disabled, disabled, disabled)) == nil)

print("All merge tests passed")
