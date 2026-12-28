# [<img src="https://s3.internetdata.io/internetdata-public/brand/mark.svg" alt="InternetData" height="28"/>](https://internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=lua-resty-internetdata) InternetData OpenResty Library

[![release](https://img.shields.io/github/v/release/internetdata/lua-resty-internetdata)](CHANGELOG.md)
[![license](https://img.shields.io/github/license/internetdata/lua-resty-internetdata)](LICENSE)

The official [InternetData](https://internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=lua-resty-internetdata) library for [OpenResty](https://openresty.org). It looks up every visitor's IP address before their request reaches your app, and hands the app their country, network and company in request headers. It can refuse visitors by any of those, or by whether they come through a VPN, a proxy or Tor.

On plain nginx, use the [nginx module](https://github.com/internetdata/nginx-plugin).

## Getting Started

1. Create a free API key, with no card, in the [InternetData console](https://app.internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=lua-resty-internetdata).
2. Install the library, one file, beside [lua-resty-http](https://github.com/ledgetech/lua-resty-http), which sends its requests:

```bash
opm get ledgetech/lua-resty-http
sudo curl -fsSL -o /usr/local/openresty/site/lualib/resty/internetdata.lua \
  https://raw.githubusercontent.com/internetdata/lua-resty-internetdata/main/lib/resty/internetdata.lua
```

   With [LuaRocks](https://luarocks.org/modules/internetdata/lua-resty-internetdata), `sudo luarocks --lua-version=5.1 --tree=/usr/local install lua-resty-internetdata` installs both where OpenResty looks for them.

3. Set it up in `nginx.conf`, with your key and the visitors to refuse, and call it in the locations to check:

```nginx
events {}

http {
    resolver 1.1.1.1 8.8.8.8;
    resolver_timeout 3s;
    lua_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
    lua_ssl_verify_depth 3;
    lua_shared_dict internetdata 16m;

    init_by_lua_block {
        require("resty.internetdata").setup({
            api_key = "YOUR_API_KEY",
            block = { "tor" },
            block_countries = { "CU", "IR", "KP" },
        })
    }

    server {
        listen 80;
        server_name shop.example.com;

        location / {
            access_by_lua_block { require("resty.internetdata").access() }
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:3000;
        }
    }
}
```

4. Check and load it: `sudo openresty -t && sudo openresty -s reload`. A setting that's wrong stops OpenResty from starting, and the error names it.

`resolver` is where OpenResty looks up the API's own address: your network's DNS server, or a public one as above. On Red Hat, Fedora and Amazon Linux the certificates are in `/etc/pki/tls/certs/ca-bundle.crt`. If your configuration has an `init_by_lua_block` already, put the call in it, since nginx takes one. With no rules, the library refuses no one and only tells your app who each visitor is.

To keep the key out of `nginx.conf`, write `api_key = os.getenv("INTERNETDATA_API_KEY")` and add `env INTERNETDATA_API_KEY;` to the top of the file.

### Behind a load balancer or CDN

Have nginx's [realip module](https://nginx.org/en/docs/http/ngx_http_realip_module.html) take the visitor's address from the proxy in front, trusting only that proxy's ranges. The library looks up the address it sets:

```nginx
    set_real_ip_from 10.0.0.0/8;
    real_ip_header X-Forwarded-For;
    real_ip_recursive on;
```

## Read the visitor

Your app gets a header for each thing that is known, and none for what isn't. `access` drops every header a visitor sends under one of these names, so your app can trust them. In a location that reaches the same app without a check, call `strip` in place of `access`, which does only that.

| Header | Example | What it holds |
| --- | --- | --- |
| `X-InternetData-Country` | `NL` | Where the address is, as a two-letter code |
| `X-InternetData-City` | `Amsterdam` | The city, in UTF-8 |
| `X-InternetData-ASN` | `39351` | The AS number of the network |
| `X-InternetData-AS-Name` | `31173 Services AB` | Who runs that network |
| `X-InternetData-Network-Type` | `hosting` | `isp`, `hosting`, `business`, `education` or `government` |
| `X-InternetData-Company` | `31173 Services Netherlands` | The company behind the address |
| `X-InternetData-Company-Domain` | `31173.se` | Its domain |
| `X-InternetData-Company-Type` | `business` | What kind of organization it is |
| `X-InternetData-VPN` | `1` | `1` for a VPN server, else `0` |
| `X-InternetData-VPN-Provider` | `mullvad` | Whose VPN it is, where that's known |
| `X-InternetData-Proxy` | `0` | `1` for a public, residential, mobile, datacenter or ISP proxy |
| `X-InternetData-Tor` | `0` | `1` for a Tor node |
| `X-InternetData-Relay` | `0` | `1` for a privacy relay, such as iCloud Private Relay |
| `X-InternetData-Hosting` | `1` | `1` for a server at a hosting or cloud provider |
| `X-InternetData-Matched` | `vpn,country` | The rules this visitor matched |
| `X-InternetData-Error` | `quota_exceeded` | Why a lookup failed |

A log format can name them too, as `$http_x_internetdata_country`. Your own Lua code has the same in `ngx.ctx.internetdata` after `access`: a table with `matched`, a list, and `found` or `error` where a lookup was made. `lookup` answers for any address:

```lua
local internetdata = require "resty.internetdata"
local found, err = internetdata.lookup("185.65.134.1")
if found then
    ngx.say(found.country, " ", found.as_name)
end
```

If you're writing a plugin for another gateway that runs on OpenResty, `compile` reads settings that stand beside `setup`'s, and `check` and `refusal` leave the answer to your code. While your plugin can't read its key, `spared` says whether `check` would have let the visitor through without a lookup.

## Settings

What `setup` takes. A list is a table, or text with commas or spaces between, as an environment variable holds one.

| Setting | Default | What it does |
| --- | --- | --- |
| `api_key` | | Your API key |
| `block` | | Signals to act on, from the table below |
| `block_countries` | | Countries to act on, as two-letter codes |
| `allow_countries` | | The only countries to let through; set this or `block_countries` |
| `block_asns` | | Networks to act on by AS number, such as `AS9009` |
| `block_companies` | | Companies to act on by domain or full name; in text, separated by semicolons |
| `action` | `block` | `block` answers a visitor who matches with a `403`; `log` lets them through marked |
| `allow_ips` | | Addresses and ranges never looked up |
| `block_message` | | The sentence a visitor your rules refuse reads, in place of one naming what was found |
| `fail_closed` | `false` | `true` refuses visitors while a lookup can't be made, or marks them where `action` is `log` |
| `forward` | `true` | `false` leaves everything but the match and the error out of the headers |
| `timeout_ms` | `2500` | How long a lookup may hold a request before the visitor is let through |
| `cache_ttl` | `3600` | How long an answer is kept, in seconds |
| `dict` | `internetdata` | The `lua_shared_dict` that keeps the answers |
| `policies` | | Rules by name, for locations that need their own |

A policy starts from the settings around it and changes the rules it names:

```lua
require("resty.internetdata").setup({
    api_key = "YOUR_API_KEY",
    block = { "tor" },
    policies = {
        login = { block = { "tor", "vpn", "resproxy" } },
    },
})
```

`access_by_lua_block { require("resty.internetdata").access("login") }` then checks a location by it.

To turn one of the server's lists off for a location, set it to `false` in the policy, as in `block = false`. A list left empty keeps the server's, so an environment variable you forgot to set opens nothing.

Under `satisfy any`, OpenResty takes a Lua handler that returns as permission, password or not. End the block with `ngx.exit(ngx.DECLINED)` there, after the call.

## Signals

| Signal | Matches | Answered on |
| --- | --- | --- |
| `tor` | Any Tor node | a free key |
| `relay` | iCloud Private Relay and company web gateways, mostly ordinary people | a free key |
| `vpn` | Commercial and self-hosted VPN servers | a paid plan |
| `pubproxy` | Open proxies anyone can connect through | a paid plan that includes it |
| `resproxy` | Home connections rented out as proxies | a paid plan that includes it |
| `mobproxy` | Phone connections rented out as proxies | a paid plan that includes it |
| `dcproxy` | Proxies running in datacenters | a paid plan that includes it |
| `ispproxy` | Datacenter proxies on an internet provider's address space | a paid plan that includes it |
| `hosting` | Servers at hosting and cloud providers | a paid plan |
| `smtp` | Addresses that run a mail server | a paid plan that includes it |

Country and network rules work on a free key, and company rules on a paid plan that includes the company, at the volume you need. The [pricing page](https://internetdata.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=lua-resty-internetdata) says which plan answers what. A rule on something your plan doesn't answer never matches, and the error log says so once an hour.

A crawler whose operator vouches for its address, such as Googlebot, is never refused, where your plan answers `bot`. Without that, let the ranges your search engines publish through with `allow_ips` before you act on `hosting` or let in only some countries. The log reminds you once.

Most people on a privacy relay have an iPhone or a company laptop, and many of its addresses are on hosting networks or in proxy pools as well. So one never matches `hosting` or a proxy signal: `relay` alone decides about them.

## Costs and failures

An address is looked up once and its answer kept for an hour, in memory every worker shares. Requests that arrive together from one address share a lookup. Private addresses are never looked up.

If the API doesn't answer within `timeout_ms`, or your quota is used up, the visitor goes through with the reason in `X-InternetData-Error`, unless `fail_closed` is `true`. `resolver_timeout` bounds the DNS query before a lookup. After three failures in a row, lookups rest for half a minute, so an outage holds up a few visitors and not all of them.

## What it sends

The visitor's IP address, with your API key, to `https://api.internetdata.io`. Nothing else about the visitor leaves your server.

## Development

`bash scripts/e2e.sh` runs the rules' tests, and then the library in two releases of OpenResty, in Docker.

## Other Libraries

There are official InternetData client libraries available for many languages including PHP, Python, Go, Java, and Ruby. See our GitHub at https://github.com/internetdata for more.

## About InternetData

Geolocation, anonymity, ownership, network, service and domain data for any IP address, AS or domain, by API or as databases you download.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.internetdata.io/internetdata-public/brand/logo-dark.svg"><img src="https://s3.internetdata.io/internetdata-public/brand/logo.svg" alt="InternetData" height="40"/></picture>](https://internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=lua-resty-internetdata)

## License

This project is licensed under the [MIT License](LICENSE).
