-- InternetData for OpenResty: it looks each visitor up before their request reaches your app, tells the app who they
-- are in request headers, and can refuse them by country, network, company and privacy signals.

local bit = require "bit"
local cjson = require "cjson.safe"
local http = require "resty.http"
local resty_lock = require "resty.lock"

local _M = { _VERSION = "1.3.1" }

local USER_AGENT = "internetdata-openresty/" .. _M._VERSION

local SIGNALS = { "vpn", "tor", "pubproxy", "resproxy", "mobproxy", "dcproxy", "ispproxy", "hosting", "relay", "smtp" }
local PROXIES = { "pubproxy", "resproxy", "mobproxy", "dcproxy", "ispproxy" }

--- What `block` may name.
_M.signals = SIGNALS

-- Every country InternetData answers with: ISO 3166-1's two-letter codes, and XK for Kosovo.
local COUNTRIES = [[
    AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW
    BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI
    FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN
    IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME
    MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF
    PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV
    SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK
    YE YT ZA ZM ZW
]]

-- A failed lookup is remembered this long, so an outage costs an address one wait and not one for every request.
local FAILURE_TTL = 10
-- Three failures in a row, whoever they were for, and lookups rest this long, so an outage holds up a few visitors.
local REST_AFTER, REST_TTL = 3, 30
-- The least an answer is kept, so that requests arriving together share it whatever the setting.
local SHARED_TTL = 1

-- A base URL's scheme, host, port and path.
local URL = "^(https?)://([^/:]+):?(%d*)(.-)/*$"

local DEFAULTS = {
    base_url = "https://api.internetdata.io",
    dict = "internetdata",
    timeout_ms = 2500,
    cache_ttl = 3600,
    block = {},
    block_countries = {},
    allow_countries = {},
    block_asns = {},
    block_companies = {},
    allow_ips = {},
    action = "block",
    fail_closed = false,
    forward = true,
}

-- What a policy may set for itself. The rest is one for the server.
local RULES = {
    block = true, block_countries = true, allow_countries = true, block_asns = true, block_companies = true,
    allow_ips = true, action = true, block_message = true, fail_closed = true, forward = true,
}

-- The settings that are lists, and what an entry of each is where it's text. A company's name can have a comma and spaces
-- in it.
local LISTS = {
    block = "[^,%s]+", block_countries = "[^,%s]+", allow_countries = "[^,%s]+", block_asns = "[^,%s]+",
    block_companies = "[^;]+", allow_ips = "[^,%s]+",
}

local base, policies

local function set_of(list)
    local set = {}
    for _, entry in ipairs(list) do
        set[entry] = true
    end
    return set
end

local IS_SIGNAL = set_of(SIGNALS)
-- Many of iCloud Private Relay's own addresses are on hosting networks or seen in proxy pools too, so neither counts
-- against one: the relay signal alone says what becomes of its people.
local NOT_FOR_RELAYS = set_of(PROXIES)
NOT_FOR_RELAYS.hosting = true
local IS_COUNTRY = {}
for code in COUNTRIES:gmatch("%u%u") do
    IS_COUNTRY[code] = true
end

---- Addresses, as their 4 or 16 bytes, which is how nginx keeps $binary_remote_addr

local function parse_four(text)
    local bytes = {}
    for part in (text .. "."):gmatch("([^.]*)%.") do
        if not part:find("^%d%d?%d?$") or (#part > 1 and part:sub(1, 1) == "0") or tonumber(part) > 255 then
            return nil
        end
        bytes[#bytes + 1] = tonumber(part)
    end
    return #bytes == 4 and string.char(bytes[1], bytes[2], bytes[3], bytes[4]) or nil
end

local function groups_of(half)
    local bytes = {}
    if half == "" then
        return bytes
    end
    for group in (half .. ":"):gmatch("([^:]*):") do
        if not group:find("^%x%x?%x?%x?$") then
            return nil
        end
        local value = tonumber(group, 16)
        bytes[#bytes + 1] = string.char(math.floor(value / 256), value % 256)
    end
    return bytes
end

local MAPPED = ("\0"):rep(10) .. "\255\255"

local function dotted(address)
    return ("%d.%d.%d.%d"):format(address:byte(1, 4))
end

local function parse_address(text)
    if not text:find(":", 1, true) then
        return parse_four(text)
    end
    -- An IPv4 address at the end stands for the last two groups.
    local head, tail = text:match("^(.*:)([^:]*%.[^:]*)$")
    if tail then
        local four = parse_four(tail)
        if not four then
            return nil
        end
        local a, b, c, d = four:byte(1, 4)
        text = head .. ("%x:%x"):format(a * 256 + b, c * 256 + d)
    end
    local before, after = text:match("^(.-)::(.*)$")
    local first, last = groups_of(before or text), groups_of(after or "")
    if not first or not last then
        return nil
    end
    local missing = 8 - #first - #last
    if (before and missing < 1) or (not before and missing ~= 0) then
        return nil
    end
    local bytes = table.concat(first) .. ("\0\0"):rep(missing) .. table.concat(last)
    -- An IPv4-mapped IPv6 address is the IPv4 address it carries.
    return bytes:sub(1, 12) == MAPPED and bytes:sub(13) or bytes
end

local function parse_range(text)
    local address, bits = text:match("^([^/]+)/(%d%d?%d?)$")
    local bytes = parse_address(address or text)
    if not bytes then
        return nil
    end
    local width = #bytes * 8
    local prefix = tonumber(bits) or width
    if bits and width == 32 and address:find(":", 1, true) then
        -- An IPv4-mapped range counts its bits from the start of the IPv6 address.
        prefix = prefix - 96
    end
    if prefix < 0 or prefix > width then
        return nil
    end
    return { bytes = bytes, prefix = prefix }
end

local function in_ranges(bytes, ranges)
    for _, range in ipairs(ranges) do
        if #range.bytes == #bytes then
            local whole = math.floor(range.prefix / 8)
            local rest = range.prefix % 8
            if bytes:sub(1, whole) == range.bytes:sub(1, whole) and (rest == 0 or
                bit.rshift(bytes:byte(whole + 1), 8 - rest) == bit.rshift(range.bytes:byte(whole + 1), 8 - rest)) then
                return true
            end
        end
    end
    return false
end

local PRIVATE = {}
for range in ([[
    0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16
    198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 2001:db8::/32
]]):gmatch("%S+") do
    PRIVATE[#PRIVATE + 1] = parse_range(range)
end

-- Whether an address can be a visitor's. A private one is a health check's, or that of a proxy nginx isn't told of.
-- Every IPv6 address given out so far is in 2000::/3.
local function is_public(bytes)
    return not in_ranges(bytes, PRIVATE) and (#bytes == 4 or bit.rshift(bytes:byte(1), 5) == 1)
end

---- Settings

local function wrong(name, message)
    error("internetdata: " .. name .. " " .. message, 0)
end

-- A list as a table, or as text with commas or spaces between, which is what an environment variable holds. Blank
-- entries are left out, such as one an unset variable leaves behind.
local function list_of(name, value)
    local entries = value
    if type(value) == "string" then
        entries = {}
        for entry in value:gmatch(LISTS[name]) do
            entries[#entries + 1] = entry
        end
    elseif type(value) ~= "table" then
        wrong(name, "is a " .. type(value) .. ", not a list")
    end
    for key in pairs(entries) do
        if type(key) ~= "number" or key < 1 or key > #entries then
            wrong(name, 'has "' .. tostring(key) .. '" as a key: write a list, such as { "one", "another" }')
        end
    end
    local list = {}
    for _, entry in ipairs(entries) do
        entry = tostring(entry):match("^%s*(.-)%s*$")
        if entry ~= "" then
            list[#list + 1] = entry
        end
    end
    return list
end

-- Whether a policy gives a list that says something. An unset variable leaves one that doesn't, `{ os.getenv("X") }`
-- included, and the server's stays in place. `false` is how a policy lifts the server's.
local function says(name, value)
    return value ~= nil and value ~= false and next(list_of(name, value)) ~= nil
end

local function countries_of(name, value)
    local set = {}
    for _, entry in ipairs(list_of(name, value)) do
        local code = entry:upper()
        if not IS_COUNTRY[code] then
            wrong(name, 'names "' .. entry .. '", which is not a two-letter country code' ..
                (code == "UK" and ": Britain's is GB" or ""))
        end
        set[code] = true
    end
    return set
end

local function ranges_of(value)
    local ranges = {}
    for _, entry in ipairs(list_of("allow_ips", value)) do
        local range = parse_range(entry)
        if not range then
            wrong("allow_ips", 'names "' .. entry .. '", which is not an address or a range')
        end
        ranges[#ranges + 1] = range
    end
    return ranges
end

local function read_settings(options)
    local read = {}
    for name, default in pairs(DEFAULTS) do
        read[name] = default
    end
    for name, value in pairs(options) do
        if name ~= "policies" and name ~= "api_key" and name ~= "block_message" and DEFAULTS[name] == nil then
            wrong(tostring(name), "is no setting")
        end
        read[name] = value
    end

    local block, seen = {}, {}
    for _, entry in ipairs(list_of("block", read.block)) do
        local signal = entry:lower()
        if not IS_SIGNAL[signal] then
            wrong("block", 'names "' .. entry .. '", which is none of ' .. table.concat(SIGNALS, ", "))
        end
        if not seen[signal] then
            seen[signal] = true
            block[#block + 1] = signal
        end
    end
    read.block = block
    read.block_countries = countries_of("block_countries", read.block_countries)
    read.allow_countries = countries_of("allow_countries", read.allow_countries)
    if next(read.block_countries) and next(read.allow_countries) then
        wrong("block_countries", "and allow_countries are both set: set one of them")
    end
    local asns = {}
    for _, entry in ipairs(list_of("block_asns", read.block_asns)) do
        local number = entry:match("^[aA]?[sS]?([1-9]%d*)$")
        if not number or tonumber(number) > 4294967295 then
            wrong("block_asns", 'names "' .. entry .. '", which is not an AS number like AS9009')
        end
        asns[number] = true
    end
    read.block_asns = asns
    local companies = {}
    for _, entry in ipairs(list_of("block_companies", read.block_companies)) do
        companies[entry:lower()] = true
    end
    read.block_companies = companies
    read.allow_ips = ranges_of(read.allow_ips)
    if read.block_message ~= nil and type(read.block_message) ~= "string" then
        wrong("block_message", "is a " .. type(read.block_message) .. ", not a sentence")
    end
    if not tostring(read.base_url):find(URL) then
        wrong("base_url", "is not a URL")
    end
    if read.action ~= "block" and read.action ~= "log" then
        wrong("action", 'is "' .. tostring(read.action) .. '", not block or log')
    end
    for _, name in ipairs({ "fail_closed", "forward" }) do
        if type(read[name]) ~= "boolean" then
            wrong(name, "is " .. tostring(read[name]) .. ", not true or false")
        end
    end
    for _, name in ipairs({ "timeout_ms", "cache_ttl" }) do
        if type(read[name]) ~= "number" or read[name] < (name == "timeout_ms" and 1 or 0) then
            wrong(name, "is " .. tostring(read[name]) .. ", not a number")
        end
    end
    return read
end

-- The settings with the key and the memory they need, which a policy takes from the server's.
local function read_whole(options)
    local read = read_settings(options)
    if type(read.api_key) ~= "string" or read.api_key:find("^%s*$") then
        wrong("api_key", "is not set")
    end
    read.api_key = read.api_key:match("^%s*(.-)%s*$")
    if read.api_key:find("[^!-~]") then
        -- A key copied out of a document can bring a curly quote or an invisible space along. Never log the key.
        wrong("api_key", "holds a character no key has: copy it again from the console")
    end
    if not ngx.shared[read.dict] then
        local name = tostring(read.dict)
        wrong("dict", 'is "' .. name .. '", which nginx has none of: declare it with lua_shared_dict ' .. name ..
            " 16m;")
    end
    -- nginx keeps the memory across a reload, and what an answer holds is up to the key's plan.
    read.keys = "internetdata:" ..
        ngx.md5(table.concat({ read.base_url, read.api_key, read.cache_ttl, read.timeout_ms }, " ")) .. ":"
    read.agent = USER_AGENT
    return read
end

--- Reads the settings, for init_by_lua. One that is wrong raises an error that names it, so nginx refuses to start.
function _M.setup(options)
    options = options or {}
    local read = read_whole(options)
    local named = {}
    for name, own in pairs(options.policies or {}) do
        local merged = {}
        for setting, value in pairs(options) do
            merged[setting] = value
        end
        for setting, value in pairs(own) do
            if not RULES[setting] then
                wrong("policies", 'names "' .. tostring(setting) .. '" in ' .. tostring(name) ..
                    ", which is a setting of the whole server or none")
            end
            if LISTS[setting] and value == false then
                merged[setting] = {}
            elseif not LISTS[setting] or says(setting, value) then
                merged[setting] = value
            end
        end
        -- One list of countries in a policy stands in for either of the server's.
        local blocks, allows = says("block_countries", own.block_countries), says("allow_countries", own.allow_countries)
        if blocks and not allows then
            merged.allow_countries = nil
        elseif allows and not blocks then
            merged.block_countries = nil
        end
        named[name] = read_settings(merged)
        named[name].api_key, named[name].keys, named[name].agent = read.api_key, read.keys, read.agent
    end
    base, policies = read, named
end

--- Reads settings that stand beside setup's, for a plugin that holds several sets at once, as Kong's does. `check` and
-- `refusal` take what it returns, and `agent` names the plugin to the API. A wrong setting raises an error that names it.
-- Two sets share answers where they share a key, whose plan decides what an answer holds, and what decides how long one
-- is kept and when a lookup has failed: one set's short timeout never rests another's lookups.
function _M.compile(options, agent)
    local read = read_whole(options)
    read.agent = agent .. " " .. USER_AGENT
    return read
end

---- Rules

-- What a visitor matches: a signal block names, or country, asn or company. A bot whose operator vouches for its
-- address is never refused for where it comes from: search engines crawl from hosting networks, and from one country.
local function judge(settings, found)
    local matched = {}
    if found.verified_bot then
        return matched
    end
    for _, signal in ipairs(settings.block) do
        if found.flags[signal] and not (found.flags.relay and NOT_FOR_RELAYS[signal]) then
            matched[#matched + 1] = signal
        end
    end
    -- A visitor whose country is unknown matches neither list.
    if found.country ~= "" and (settings.block_countries[found.country] or
        (next(settings.allow_countries) and not settings.allow_countries[found.country])) then
        matched[#matched + 1] = "country"
    end
    if found.asn ~= "" and settings.block_asns[found.asn] then
        matched[#matched + 1] = "asn"
    end
    if found.company and (settings.block_companies[found.company.name:lower()] or
        settings.block_companies[found.company.domain:lower()]) then
        matched[#matched + 1] = "company"
    end
    return matched
end

-- A misconfiguration is the same on every request, so each message is logged once in a while.
local function say(settings, message, every)
    if ngx.shared[settings.dict]:add(settings.keys .. "said:" .. message, true, every) then
        ngx.log(ngx.ERR, "internetdata: ", message)
    end
end

-- Says which rules the key's answers can't decide, since nothing else shows that they never match, and which can catch
-- a search engine where no answer says who is one.
local function warn_of_gaps(settings, found)
    local never = ", which your plan's answers don't include, so it never matches"
    for _, signal in ipairs(settings.block) do
        if found.flags[signal] == nil then
            say(settings, "block names " .. signal .. never, 3600)
        end
    end
    if next(settings.block_companies) and not found.company then
        say(settings, "block_companies is a rule on the company" .. never, 3600)
    end
    if not found.bots and (next(settings.allow_countries) or set_of(settings.block).hosting) then
        say(settings, "your plan's answers don't say which crawlers are genuine, so block's hosting and allow_countries " ..
            "can refuse a search engine: name its ranges in allow_ips", 3600)
    end
end

---- Lookups

local function text_of(value)
    return (type(value) == "string" or type(value) == "number") and tostring(value) or ""
end

local function table_of(value)
    return type(value) == "table" and value or {}
end

-- What is kept of an answer. A field your plan leaves out stays absent, which is not the same as false.
local function record_of(answer)
    if type(answer) ~= "table" or type(answer.ip) ~= "string" or type(answer.location) ~= "table" then
        return nil
    end
    local flags = {}
    for _, signal in ipairs(SIGNALS) do
        local flag = answer["is_" .. signal]
        if type(flag) == "boolean" then
            flags[signal] = flag
        end
    end
    local asn, number = table_of(answer.asn), tonumber(table_of(answer.asn).asn) or 0
    local found = {
        flags = flags,
        country = text_of(answer.location.country),
        city = text_of(answer.location.city),
        asn = number > 0 and ("%.0f"):format(number) or "",
        as_name = text_of(asn.name),
        network_type = text_of(asn.type),
        vpn_provider = text_of(table_of(answer.vpn).provider),
        verified_bot = table_of(answer.bot).verified == true,
        bots = type(answer.bot) == "table",
    }
    if type(answer.company) == "table" then
        found.company = {
            name = text_of(answer.company.name),
            domain = text_of(answer.company.domain),
            type = text_of(answer.company.type),
        }
    end
    return found
end

local function failure(kind, message)
    return { error = kind, message = message }
end

local function ask(settings, ip)
    local deadline = ngx.now() + settings.timeout_ms / 1000
    local scheme, host, port, prefix = settings.base_url:match(URL)
    local client = http.new()
    -- Each step gets what is left of the one timeout.
    local function left()
        ngx.update_time()
        client:set_timeout(math.max(1, (deadline - ngx.now()) * 1000))
    end
    -- Two steps in one: the TCP connection and the TLS handshake take this long each.
    client:set_timeout(settings.timeout_ms / 2)
    local ok, err = client:connect({
        scheme = scheme,
        host = host,
        port = tonumber(port) or (scheme == "https" and 443 or 80),
        ssl_server_name = scheme == "https" and host or nil,
        ssl_verify = scheme == "https",
    })
    if not ok then
        return failure("network", "can't connect to the API: " .. tostring(err))
    end
    left()
    local res
    res, err = client:request({
        path = prefix .. "/" .. ngx.escape_uri(ip),
        headers = {
            Host = port == "" and host or host .. ":" .. port,
            Authorization = "Bearer " .. settings.api_key,
            Accept = "application/json",
            ["User-Agent"] = settings.agent,
            -- An empty list sends none. lua-resty-http 0.18 sends the visitor's own where a request doesn't say.
            traceparent = {},
        },
    })
    local body
    if res then
        left()
        body, err = res:read_body()
    end
    if not body then
        client:close()
        return failure("network", "the API didn't answer: " .. tostring(err))
    end
    client:set_keepalive(60000, 16)
    if res.status == 401 then
        return failure("unauthorized", "the API doesn't know this key")
    elseif res.status == 403 then
        return failure("forbidden", "the key isn't allowed to look addresses up")
    elseif res.status == 429 then
        -- With no Retry-After it is a used-up quota, which waiting a moment doesn't help.
        return res.headers["Retry-After"] and failure("rate_limited", "too many lookups at once")
            or failure("quota_exceeded", "your organization's quota is used up")
    elseif res.status ~= 200 then
        return failure("server_error", "the API answered " .. res.status)
    end
    return record_of(cjson.decode(body)) or failure("server_error", "the answer isn't one the library can read")
end

local function kept(dict, key)
    local entry = dict:get(key)
    return entry and cjson.decode(entry) or nil
end

local function keep(dict, key, found, ttl)
    dict:set(key, cjson.encode(found), math.max(SHARED_TTL, ttl))
end

-- The phases a lookup may open a connection in.
local CONNECTS = {
    server_rewrite = true, rewrite = true, access = true, content = true, timer = true, ssl_cert = true,
    ssl_client_hello = true,
}

-- What the API says of an address, given in bytes and as text, or a table with error and message. Every worker shares the
-- answer, however the address was written, and requests from one address that arrive together wait for one lookup.
local function look_up(settings, address, ip)
    local dict = ngx.shared[settings.dict]
    local key, rest, failures = settings.keys .. "ip:" .. address, settings.keys .. "rest", settings.keys .. "failures"
    local found = kept(dict, key) or kept(dict, rest)
    if found then
        return found
    end
    local phase = ngx.get_phase()
    if not CONNECTS[phase] then
        return failure("phase", "nginx makes no connection in its " .. phase .. " phase")
    end
    local seconds = settings.timeout_ms / 1000
    local lock, err = resty_lock:new(settings.dict, { timeout = seconds, exptime = seconds + 1 })
    if not lock then
        return failure("network", tostring(err))
    end
    local waited
    waited, err = lock:lock(settings.keys .. "lock:" .. address)
    if not waited then
        return failure("network", "the lookup it waited for never ended: " .. tostring(err))
    end
    found = kept(dict, key)
    if not found then
        local ok, answer = pcall(ask, settings, ip)
        if not ok then
            -- Our own fault and no answer of the API's, so nothing is kept of it.
            lock:unlock()
            return failure("internal", tostring(answer))
        end
        found = answer
        keep(dict, key, found, found.error and math.min(FAILURE_TTL, settings.cache_ttl) or settings.cache_ttl)
        if found.error == "network" or found.error == "server_error" then
            if (dict:incr(failures, 1, 0) or 0) >= REST_AFTER then
                keep(dict, rest, found, REST_TTL)
            end
        else
            dict:delete(failures)
        end
    end
    lock:unlock()
    return found
end

---- The headers

local function tell(name, value)
    if value ~= "" then
        -- A control character in a name would break the request that carries it.
        ngx.req.set_header("X-InternetData-" .. name, (value:gsub("%c", " ")))
    end
end

-- 1 where any of the signals holds, 0 where none of those known does, and nothing where none is known.
local function flag_of(found, signals)
    local value = ""
    for _, signal in ipairs(signals) do
        if found.flags[signal] then
            return "1"
        elseif found.flags[signal] == false then
            value = "0"
        end
    end
    return value
end

local function tell_all(found)
    local company = found.company or { name = "", domain = "", type = "" }
    tell("Country", found.country)
    tell("City", found.city)
    tell("ASN", found.asn)
    tell("AS-Name", found.as_name)
    tell("Network-Type", found.network_type)
    tell("Company", company.name)
    tell("Company-Domain", company.domain)
    tell("Company-Type", company.type)
    tell("VPN", flag_of(found, { "vpn" }))
    tell("VPN-Provider", found.vpn_provider)
    tell("Proxy", flag_of(found, PROXIES))
    tell("Tor", flag_of(found, { "tor" }))
    tell("Relay", flag_of(found, { "relay" }))
    tell("Hosting", flag_of(found, { "hosting" }))
end

--- Drops every header a visitor sent under one of these names, whatever mark stands for each "-", since some apps read
-- them all as one. That is what lets your app trust the ones it gets.
-- access does it by itself: call this in a location that reaches the same app without it.
function _M.strip()
    for name in pairs(ngx.req.get_headers(0, true)) do
        if name:lower():gsub("[^%w]", "-"):find("^x%-internetdata") then
            ngx.req.clear_header(name)
        end
    end
end

---- The refusal

-- How a refusal names each signal, and whether it is something the visitor can turn off.
local PHRASES = {
    vpn = { "through a VPN", true },
    tor = { "through Tor", true },
    pubproxy = { "through a proxy", true },
    resproxy = { "through a proxy", true },
    mobproxy = { "through a proxy", true },
    dcproxy = { "through a proxy", true },
    ispproxy = { "through a proxy", true },
    relay = { "through a privacy relay such as iCloud Private Relay", true },
    hosting = { "from a hosting or cloud network", false },
    smtp = { "from a mail server", false },
}

local function reason(signals)
    if signals[1] == "unavailable" then
        return "This site couldn't check your connection just now. Try again in a minute."
    end
    if #signals == 1 and signals[1] == "country" then
        return "This site isn't available in your country."
    end
    local phrases, seen, off = {}, {}, ""
    for _, signal in ipairs(signals) do
        local phrase = PHRASES[signal]
        if phrase and not seen[phrase[1]] then
            seen[phrase[1]] = true
            phrases[#phrases + 1] = phrase[1]
        end
        if phrase and phrase[2] then
            off = " Turn it off and reload the page."
        end
    end
    if #phrases == 0 then
        return "This site doesn't accept connections from the network you're on."
    end
    local last = table.remove(phrases)
    local all = #phrases > 0 and table.concat(phrases, ", ") .. " or " .. last or last
    return "This site doesn't accept connections " .. all .. "." .. off
end

local function escaped(text)
    return (text:gsub("[&<>\"']", function(letter) return "&#" .. letter:byte() .. ";" end))
end

local PAGE = [[
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Access denied</title>
<style>
:root { color-scheme: light dark; --fg: #1b1f24; --muted: #5b6470; --bg: #ffffff; --line: #d9dee4; }
@media (prefers-color-scheme: dark) { :root { --fg: #e6e9ed; --muted: #9aa4af; --bg: #14171b; --line: #2b3138; } }
body { margin: 0; background: var(--bg); color: var(--fg); font: 16px/1.55 system-ui, sans-serif; }
main { max-width: 34rem; margin: 12vh auto; padding: 0 16px; }
h1 { font-size: 1.6rem; line-height: 1.25; margin: 0 0 1rem; }
code { font-size: 0.92em; overflow-wrap: anywhere; }
.details { color: var(--muted); font-size: 0.9rem; border-top: 1px solid var(--line); padding-top: 1rem; }
</style>
</head>
<body><main>
<h1>Access denied</h1>
<p>{message}</p>
<p class="details">Your IP address: <code>{ip}</code></p>
</main></body>
</html>
]]

--- What a refused visitor is answered, and its content type: a page for a browser, and JSON for anything else.
function _M.refusal(settings, signals)
    if not (ngx.var.http_accept or ""):find("text/html", 1, true) then
        return '{"error":"access denied"}', "application/json"
    end
    -- Your sentence is for people your rules refuse. One nobody could look up may be on no VPN at all.
    local own = signals[1] ~= "unavailable" and settings.block_message
    local values = { message = own or reason(signals), ip = ngx.var.remote_addr }
    local page = PAGE:gsub("{(%a+)}", function(name) return values[name] and escaped(values[name]) end)
    return page, "text/html; charset=utf-8"
end

local function refuse(settings, signals)
    -- As ngx_lua's documentation asks of an answer that leaves the request's body unread.
    ngx.req.discard_body()
    ngx.status = ngx.HTTP_FORBIDDEN
    ngx.header["Cache-Control"] = "no-store"
    local body, content_type = _M.refusal(settings, signals)
    ngx.header["Content-Type"] = content_type
    ngx.print(body)
    return ngx.exit(ngx.HTTP_FORBIDDEN)
end

-- The visitor's address, in bytes and as text. nginx's own realip module puts it here when a proxy it trusts is in front.
local function visitor()
    local address, ip = ngx.var.binary_remote_addr, ngx.var.remote_addr
    if #address == 16 and address:sub(1, 12) == MAPPED then
        -- An IPv4 visitor on a listener for both.
        address = address:sub(13)
        ip = dotted(address)
    end
    return address, ip
end

-- A socket's client has no address at all.
local function is_spared(address, ranges)
    return (#address ~= 4 and #address ~= 16) or not is_public(address) or in_ranges(address, ranges)
end

--- Whether check would let this visitor through with no lookup: one at a private address, or at one allow_ips names. For
-- a plugin whose other settings can't be read just now, its key's vault being down, say. A wrong entry raises an error.
-- Drops first whatever the visitor sent under our headers' names, as check does, so it's for a request check never sees: after
-- one, it would drop what that told the app.
function _M.spared(allow_ips)
    _M.strip()
    local address = visitor()
    return is_spared(address, ranges_of(allow_ips or {}))
end

--- Looks the visitor up and tells the app who they are, by settings that compile read. Returns the rules to refuse them
-- for, or nil where they may pass. What is found is left in ngx.ctx.internetdata, `{ found, matched, error }`. Drops
-- first whatever the visitor sent under our headers' names, as strip does.
function _M.check(settings)
    _M.strip()
    ngx.ctx.internetdata = { matched = {} }
    local address, ip = visitor()
    if is_spared(address, settings.allow_ips) then
        return nil
    end

    local found = look_up(settings, address, ip)
    if found.error then
        ngx.ctx.internetdata = { error = found.error, matched = {} }
        say(settings, "a lookup failed (" .. found.error .. "): " .. found.message, 60)
        tell("Error", found.error)
        if settings.fail_closed then
            tell("Matched", "unavailable")
            return settings.action == "block" and { "unavailable" } or nil
        end
        return nil
    end
    warn_of_gaps(settings, found)
    local matched = judge(settings, found)
    ngx.ctx.internetdata = { found = found, matched = matched }
    if settings.forward then
        tell_all(found)
    end
    tell("Matched", table.concat(matched, ","))
    return #matched > 0 and settings.action == "block" and matched or nil
end

--- Checks the visitor, for access_by_lua: by the server's rules, or those of the policy it names. What is found is left
-- in ngx.ctx.internetdata for your own code, `{ found, matched, error }`.
function _M.access(policy)
    if not base then
        _M.strip()
        ngx.ctx.internetdata = { matched = {} }
        ngx.log(ngx.ERR, "internetdata: setup was never called: call it in init_by_lua")
        return
    end
    local settings = base
    if policy then
        settings = policies[policy]
        if not settings then
            say(base, 'access names the policy "' .. tostring(policy) .. '", and setup has none', 60)
            settings = base
        end
    end
    local refused = _M.check(settings)
    if refused then
        return refuse(settings, refused)
    end
end

--- What the API says of any address, for your own code: a table, or nil and why. In a phase that can't connect, such as
-- log, it answers for an address already looked up.
function _M.lookup(ip)
    if not base then
        return nil, "setup was never called: call it in init_by_lua"
    end
    local address = type(ip) == "string" and parse_address(ip)
    if not address then
        return nil, "not an IP address"
    end
    local found = look_up(base, address, #address == 4 and dotted(address) or ip)
    if found.error then
        return nil, found.error
    end
    return found
end

-- For the tests alone.
_M._private = {
    judge = judge, record_of = record_of, reason = reason, parse_address = parse_address, parse_range = parse_range,
    in_ranges = in_ranges, is_public = is_public, policy = function(name) return name and policies[name] or base end,
}

return _M
