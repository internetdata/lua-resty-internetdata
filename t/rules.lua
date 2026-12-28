-- The library's own rules, with nginx stood in for: luajit t/rules.lua. What nginx makes of it is scripts/e2e.sh's.
package.path = "lib/?.lua;/usr/local/openresty/lualib/?.lua;" .. package.path
package.cpath = "/usr/local/openresty/lualib/?.so;" .. package.cpath
package.loaded["resty.http"] = {}
package.loaded["resty.lock"] = {}
ngx = { shared = { internetdata = {} }, md5 = function(text) return "md5 of " .. text end }

local cjson = require "cjson.safe"
local internetdata = require "resty.internetdata"
local private = internetdata._private

local checks = 0
local function same(got, want, what)
    checks = checks + 1
    if got ~= want then
        error(("%s: got %s, want %s"):format(what or "", tostring(got), tostring(want)), 2)
    end
end

local function fixture(name)
    local file = assert(io.open("t/fixtures/" .. name .. ".json"))
    local answer = cjson.decode(file:read("*a"))
    file:close()
    return answer
end

local function with(answer, changes)
    local changed = {}
    for key, value in pairs(answer) do changed[key] = value end
    for key, value in pairs(changes) do changed[key] = value end
    return changed
end

local paid, free = fixture("paid"), fixture("free")

local function judged(options, answer, policy)
    options.api_key = "k"
    internetdata.setup(options)
    return table.concat(private.judge(private.policy(policy), private.record_of(answer or paid)), " ")
end

-- Each rule matches what it names, and nothing else, as a list or as text.
local country = paid.location.country
same(judged({}), "")
same(judged({ block = { "VPN", "hosting", "tor", "vpn" } }), "vpn hosting")
same(judged({ block = "vpn, hosting tor" }), "vpn hosting")
same(judged({ block_countries = { "kp", country:lower() } }), "country")
same(judged({ block_countries = "KP" }), "")
same(judged({ allow_countries = "US,CA" }), "country")
same(judged({ allow_countries = { country } }), "")
same(judged({ block_asns = { "as1", paid.asn.asn } }), "asn")
same(judged({ block_asns = "AS" .. paid.asn.asn }), "asn")
same(judged({ block_companies = " Example, Inc.;" .. paid.company.domain:upper() }), "company")
same(judged({ block_companies = { paid.company.name } }), "company")
same(judged({ block_companies = { "Example, Inc." } }), "")

-- A blank entry, such as an unset variable's, names no one.
local nameless = with(paid, { company = { name = "", domain = "", type = "" } })
same(judged({ block_companies = { "", " " }, block = { "" }, block_countries = " " }, nameless), "")

-- A relay counts as no proxy and no hosting network, a vouched-for bot is never refused, and no country matches no list.
local relay = with(paid, { is_vpn = false, is_relay = true, is_hosting = true })
same(judged({ block = "hosting" }, relay), "")
same(judged({ block = "hosting relay" }, relay), "relay")
local proxies = "pubproxy resproxy mobproxy dcproxy ispproxy"
local pooled = with(relay, { is_pubproxy = true, is_resproxy = true, is_mobproxy = true, is_dcproxy = true, is_ispproxy = true })
same(judged({ block = proxies }, pooled), "")
same(judged({ block = proxies .. " relay" }, pooled), "relay")
same(judged({ block = proxies }, with(pooled, { is_relay = false })), proxies)
same(judged({ block = "vpn", block_countries = country }, with(pooled, { is_vpn = true })), "vpn country")
local everything = { block = "vpn hosting", allow_countries = "AQ" }
same(judged(everything, with(paid, { bot = { verified = true } })), "")
same(judged(everything, with(paid, { bot = { verified = false } })), "vpn hosting country")
same(judged({ allow_countries = "AQ" }, with(paid, { location = {} })), "")

-- A field the plan leaves out is absent, never false.
local found = private.record_of(free)
same(found.flags.vpn, nil)
same(found.flags.tor, false)
same(found.company, nil)
same(judged({ block = "vpn", block_companies = paid.company.domain }, free), "")
for _, answer in ipairs({ {}, { ip = "8.8.8.8" }, { ip = "8.8.8.8", location = cjson.null }, "text" }) do
    same(private.record_of(answer), nil, "an answer that is none")
end

-- A policy adds to the server's rules, and a country list of its own stands in for the server's.
local policies = { block = "tor", block_countries = { country }, policies = {
    login = { block = { "vpn" } }, home = { allow_countries = { country } }, open = { action = "log" },
} }
same(judged(policies), "country")
same(judged(policies, paid, "login"), "vpn country")
same(judged(policies, paid, "home"), "")
same(private.policy("open").action, "log")
same(private.policy("login").action, "block")
same(judged({ allow_countries = "US", policies = { office = { block_countries = "" } } }, paid, "office"), "country")
same(judged({ block_countries = country, policies = { office = { allow_countries = " " } } }, paid, "office"), "country")
same(judged({ allow_countries = "US", policies = { office = { allow_countries = "" } } }, paid, "office"), "country")
same(judged({ block_countries = country, policies = { office = { block_countries = { "" } } } }, paid, "office"), "country")
same(judged({ block = "vpn", policies = { office = { block = "" } } }, with(paid, { is_vpn = true }), "office"), "vpn")
same(judged({ allow_countries = "US", policies = { office = { allow_countries = { os.getenv("NONE") } } } }, paid, "office"), "country")
same(judged({ block_companies = paid.company.name, policies = { office = { block_companies = ";" } } }, paid, "office"), "company")
-- `false` lifts the server's list, which no unset variable says.
same(judged({ allow_countries = "US", policies = { office = { allow_countries = false } } }, paid, "office"), "")
same(judged({ block = "vpn", policies = { office = { block = false } } }, with(paid, { is_vpn = true }), "office"), "")

-- The memory outlives a reload, so a new key never reads what an old one's plan answered.
local function keys_with(options)
    internetdata.setup(options)
    return private.policy().keys
end
same(keys_with({ api_key = "one" }), keys_with({ api_key = "one", block = "vpn" }))
same(keys_with({ api_key = "one" }) ~= keys_with({ api_key = "two" }), true, "two keys that share answers")

-- Sets of settings that stand side by side share answers by key and by how they are kept, and leave setup's own alone.
local own = private.policy()
local one = internetdata.compile({ api_key = " one ", block = "tor" }, "internetdata-kong/1.0.0")
same(one.agent, "internetdata-kong/1.0.0 internetdata-openresty/" .. internetdata._VERSION)
same(one.keys, internetdata.compile({ api_key = "one", block = "vpn" }, "x/1").keys)
for _, other in ipairs({ { api_key = "two" }, { api_key = "one", cache_ttl = 60 }, { api_key = "one", timeout_ms = 50 } }) do
    same(one.keys ~= internetdata.compile(other, "x/1").keys, true, "sets that share no answers")
end
same(table.concat(private.judge(one, private.record_of(with(paid, { is_tor = true }))), " "), "tor")
same(private.policy(), own)
same(select(2, pcall(internetdata.compile, { api_key = "k", block = "proxies" }, "x/1")):find("block names", 1, true) ~= nil, true)
same(select(2, pcall(internetdata.compile, {}, "x/1")), "internetdata: api_key is not set")

-- A wrong setting is named, and raised before nginx starts.
for message, options in pairs({
    ["api_key is not set"] = { api_key = " " },
    ["api_key holds a character no key has"] = { api_key = "\226\128\156k\226\128\157" },
    ['block names "proxies", which is none of vpn, tor'] = { block = { "tor", "proxies" } },
    ['"uk", which is not a two-letter country code: Britain\'s is GB'] = { allow_countries = { "uk" } },
    ['block_countries names "Cuba"'] = { block_countries = "Cuba" },
    ["block_countries and allow_countries are both set"] = { block_countries = { "CU" }, allow_countries = { "US" } },
    ['block_asns names "AS0"'] = { block_asns = { "AS0" } },
    ['block_asns names "4294967296"'] = { block_asns = { 4294967296 } },
    ['allow_ips names "office"'] = { allow_ips = "10.0.0.1 office" },
    ['action is "deny", not block or log'] = { action = "deny" },
    ["fail_closed is on, not true or false"] = { fail_closed = "on" },
    ["timeout_ms is 0, not a number"] = { timeout_ms = 0 },
    ["cache_ttl is 1h, not a number"] = { cache_ttl = "1h" },
    ["blocks is no setting"] = { blocks = "vpn" },
    ["block is a number, not a list"] = { block = 1 },
    ['block has "tor" as a key'] = { block = { tor = true } },
    ['block_countries has "3" as a key'] = { block_countries = { "CU", [3] = "IR" } },
    ["block_message is a table, not a sentence"] = { block_message = { "Sorry" } },
    ["base_url is not a URL"] = { base_url = "api.internetdata.io" },
    ['dict is "other", which nginx has none of'] = { dict = "other" },
    ['policies names "api_key" in login'] = { policies = { login = { api_key = "k" } } },
}) do
    options.api_key = options.api_key or "secret"
    local ok, err = pcall(internetdata.setup, options)
    same(ok, false, message)
    same(err:find(message, 1, true) ~= nil, true, message .. " in " .. err)
    same(err:find("secret", 1, true), nil, "a key is never in the message")
end

-- Addresses and ranges, in every spelling.
for _, case in ipairs({
    { "203.0.113.7", "203.0.113.7", true }, { "203.0.113.7", "203.0.113.0/29", true }, { "203.0.113.8", "203.0.113.0/29", false },
    { "10.0.0.1", "0.0.0.0/0", true }, { "2001:db8::1", "0.0.0.0/0", false }, { "2001:db8:0:1::", "2001:db8::/48", true },
    { "2001:DB8:1::", "2001:db8::/48", false }, { "2001:db8::ffff", "2001:db8::fff0/124", true },
    { "::ffff:10.1.2.3", "10.0.0.0/8", true }, { "10.1.2.3", "::ffff:10.0.0.0/104", true },
    { "64:ff9b::8.8.8.8", "64:ff9b::808:808", true }, { "::", "::/128", true }, { "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8", true },
}) do
    local inside = private.in_ranges(private.parse_address(case[1]), { private.parse_range(case[2]) })
    same(inside, case[3], case[1] .. " in " .. case[2])
end
for _, wrong in ipairs({
    "", "1.2.3", "1.2.3.256", "01.2.3.4", "1.2.3.4/33", "1.2.3.4/", ":::", "1::2::3", "1:2:3:4:5:6:7", "::g", "unix:", "::/129",
    "1/2/3", "1.2.3.4.5", "12345::", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::8:9",
}) do
    same(private.parse_range(wrong), nil, "'" .. wrong .. "'")
end

-- No private or reserved address is looked up.
for _, address in ipairs({
    "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "192.168.1.1", "224.0.0.1", "255.255.255.255", "::1",
    "::", "fe80::1", "fd00::1", "ff02::1", "2001:db8::1", "::ffff:10.0.0.1",
}) do
    same(private.is_public(private.parse_address(address)), false, address)
end
for _, address in ipairs({ "8.8.8.8", "100.128.0.1", "172.32.0.1", "223.255.255.255", "2001:4860:4860::8888", "::ffff:8.8.8.8" }) do
    same(private.is_public(private.parse_address(address)), true, address)
end

-- A refusal names what was found, and what to do about it.
same(private.reason({ "vpn", "tor", "resproxy", "dcproxy" }),
    "This site doesn't accept connections through a VPN, through Tor or through a proxy. Turn it off and reload the page.")
same(private.reason({ "hosting" }), "This site doesn't accept connections from a hosting or cloud network.")
same(private.reason({ "country" }), "This site isn't available in your country.")
same(private.reason({ "country", "asn" }), "This site doesn't accept connections from the network you're on.")
same(private.reason({ "unavailable" }), "This site couldn't check your connection just now. Try again in a minute.")

-- Your own sentence is for people your rules refuse, not for one nobody could look up.
ngx.var = { http_accept = "text/html", remote_addr = "203.0.113.7" }
for signal, sentence in pairs({ vpn = "<p>Turn your VPN off.</p>", unavailable = "Try again in a minute.</p>" }) do
    local page = internetdata.refusal({ block_message = "Turn your VPN off." }, { signal })
    same(page:find(sentence, 1, true) ~= nil, true, signal .. " reads " .. page)
end

-- Asked before a check, `spared` drops what the visitor forged, and after one it leaves what the check told the app.
local sent
ngx.req = {
    get_headers = function() return sent end,
    clear_header = function(name) sent[name] = nil end,
}
ngx.var = { binary_remote_addr = "\10\0\0\1", remote_addr = "10.0.0.1" }
for when, ctx in pairs({ before = {}, after = { internetdata = { matched = {} } } }) do
    ngx.ctx, sent = ctx, { ["x_internetdata_country"] = "US" }
    same(internetdata.spared(), true, "a private address")
    same(sent["x_internetdata_country"], when == "after" and "US" or nil, when .. " a check")
end

print("ok: " .. checks .. " checks")
