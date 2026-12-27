#!/bin/bash
# The library in real OpenResty, each release beside the others:
#   bash scripts/e2e.sh [<openresty image>...]
set -euo pipefail

node="${NODE_IMAGE:-node:24-slim}"
http_version=0.18.0
images=("$@")
[ "${#images[@]}" -gt 0 ] || images=(openresty/openresty:1.31.9.1-bookworm openresty/openresty:1.25.3.2-0-bookworm)

here="$(cd "$(dirname "$0")/.." && pwd)"
network="internetdata-openresty-$$"
work="$(mktemp -d)"
trap 'docker ps -aq --filter "network=$network" | xargs -r docker rm -f > /dev/null; docker network rm "$network" > /dev/null; rm -rf "$work"' EXIT
docker network create "$network" > /dev/null
subnet="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$network")"
mkdir -p "$work/resty"
for file in http http_connect http_headers ; do
    curl -fsSL -o "$work/resty/$file.lua" \
        "https://raw.githubusercontent.com/ledgetech/lua-resty-http/v$http_version/lib/resty/$file.lua"
done
echo 'staff:{PLAIN}secret' > "$work/staff"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=tls.test \
    -keyout "$work/tls.key" -out "$work/tls.crt" 2> /dev/null
chmod -R a+rX "$work"

# One nginx.conf: <host> <the block rule> [<another setting>].
config() {
    set -- "$1" "$2" "${3:-}"
    cat <<CONF
events {}
http {
    access_log off;
    resolver 127.0.0.11;
    set_real_ip_from $subnet;
    real_ip_header X-Forwarded-For;
    # As they are by default nginx drops both itself. Here the library has to.
    underscores_in_headers on;
    ignore_invalid_headers off;
    lua_package_path "/library/?.lua;/work/?.lua;;";
    lua_shared_dict internetdata 16m;
    init_by_lua_block {
        require("resty.internetdata").setup({
            api_key = "test-key",
            base_url = "http://api-$1:9001/",
            timeout_ms = 1000, $3
            policies = {
                refuse = {
                    block = $2, block_countries = { "KP", "SE" }, block_asns = { "AS15169" },
                    allow_ips = { "203.0.113.0/24", "2001:db8::1" },
                },
                login = { block_countries = "GB" },
                log = {
                    block = { "vpn" }, allow_countries = { "US", "CA" }, action = "log",
                    block_companies = { "Example Hosting, Inc.", "31173.SE" },
                },
                quiet = { block = "vpn", action = "log", forward = false },
                closed = { fail_closed = true },
                trial = { fail_closed = true, action = "log" },
            },
        })
    }

    server { listen 80; server_name plain.test; location / { proxy_pass http://stand-in:9002; } }
    server {
        listen 80; server_name tag.test;
        location / { access_by_lua_block { require("resty.internetdata").access() } proxy_pass http://stand-in:9002; }
    }
    server {
        listen 80; server_name fastcgi.test;
        location / { access_by_lua_block { require("resty.internetdata").access() } fastcgi_pass stand-in:9003; }
    }
    server {
        listen 80; server_name refuse.test;
        location / { access_by_lua_block { require("resty.internetdata").access("refuse") } proxy_pass http://stand-in:9002; }
        location /open { access_by_lua_block { require("resty.internetdata").strip() } proxy_pass http://stand-in:9002; }
        location /login { access_by_lua_block { require("resty.internetdata").access("login") } proxy_pass http://stand-in:9002; }
        location /typo { access_by_lua_block { require("resty.internetdata").access("logn") } proxy_pass http://stand-in:9002; }
        location /staff {
            satisfy any;
            auth_basic staff;
            auth_basic_user_file /work/staff;
            access_by_lua_block {
                require("resty.internetdata").access("refuse")
                ngx.exit(ngx.DECLINED)
            }
            proxy_pass http://stand-in:9002;
        }
    }
    server {
        listen 80; server_name log.test;
        location / { access_by_lua_block { require("resty.internetdata").access("log") } proxy_pass http://stand-in:9002; }
    }
    server {
        listen 80; server_name quiet.test;
        location / { access_by_lua_block { require("resty.internetdata").access("quiet") } proxy_pass http://stand-in:9002; }
    }
    server {
        listen 80; server_name closed.test;
        location / { access_by_lua_block { require("resty.internetdata").access("closed") } proxy_pass http://stand-in:9002; }
    }
    server {
        listen 80; server_name trial.test;
        location / { access_by_lua_block { require("resty.internetdata").access("trial") } proxy_pass http://stand-in:9002; }
    }
    server {
        listen 80; server_name early.test;
        server_rewrite_by_lua_block { require("resty.internetdata").access("refuse") }
        location / { proxy_pass http://stand-in:9002; }
    }
    server {
        listen 443 ssl; server_name tls.test;
        ssl_certificate /work/tls.crt;
        ssl_certificate_key /work/tls.key;
        # Before the handshake there is no request yet, so what it finds is told by letting the visitor in or not.
        ssl_client_hello_by_lua_block {
            local found, why = require("resty.internetdata").lookup("45.33.0.7")
            if not found or found.country ~= "US" then
                ngx.log(ngx.ERR, "client hello: ", tostring(why))
                ngx.exit(ngx.ERROR)
            end
        }
        location / { return 200 "in"; }
    }
    server {
        listen 80; server_name spared.test;
        location / {
            access_by_lua_block {
                if not require("resty.internetdata").spared("203.0.113.0/24") then
                    ngx.exit(403)
                end
            }
            proxy_pass http://stand-in:9002;
        }
    }
    server {
        listen 80; server_name twice.test;
        location / {
            access_by_lua_block { require("resty.internetdata").access() }
            content_by_lua_block {
                local internetdata = require "resty.internetdata"
                local found = {}
                for spelling in ngx.var.arg_ip:gmatch("[^,]+") do
                    local answer, why = internetdata.lookup(spelling)
                    found[#found + 1] = answer and answer.country or why
                end
                ngx.say(table.concat(found, " "))
            }
        }
    }
    server {
        listen 80; server_name own.test;
        location / {
            content_by_lua_block {
                local internetdata = require "resty.internetdata"
                local found = internetdata.lookup(ngx.var.arg_ip)
                local none, why = internetdata.lookup("example.com")
                local absent, reason = internetdata.lookup(ngx.var.arg_other)
                internetdata.access()
                ngx.say(found.country, " ", found.asn, " ", tostring(none), " ", why, " ", tostring(absent), " ", reason, " ",
                    require("cjson").encode(ngx.ctx.internetdata.matched))
            }
            log_by_lua_block {
                local found, why = require("resty.internetdata").lookup("45.34.0.1")
                if found or why ~= "phase" then
                    ngx.log(ngx.ERR, "log phase: ", tostring(why))
                end
            }
        }
    }
}
CONF
}

serve() {
    local image="$1" conf="$2"
    shift 2
    docker run --rm -v "$here/lib:/library:ro" -v "$work:/work:ro" \
        -v "$work/$conf:/usr/local/openresty/nginx/conf/nginx.conf:ro" --network "$network" "$@" "$image"
}

run() {
    local image="$1" host="$2" refused said
    config "$host" '"VPN tor"' > "$work/$host.conf"
    config "$host" '"proxies"' > "$work/$host-broken.conf"
    docker run --rm -v "$here:/w:ro" -w /w "$image" /usr/local/openresty/luajit/bin/luajit t/rules.lua || return 1
    if refused="$(serve "$image" "$host-broken.conf" --network-alias "$host-broken" 2>&1)"; then
        echo "nginx started with a wrong setting"
        return 1
    fi
    grep -qF 'internetdata: block names "proxies", which is none of vpn' <<< "$refused" || { echo "$refused"; return 1; }
    config "$host" '"tor"' 'cache_ttl = 0,' > "$work/$host-fresh.conf"
    serve "$image" "$host-fresh.conf" --detach --network-alias "$host-fresh" > /dev/null
    serve "$image" "$host.conf" --detach --name "$network-$host" --network-alias "$host" > /dev/null
    docker run --rm --network "$network" -v "$here/scripts/visit.mjs:/visit.mjs:ro" "$node" node /visit.mjs "$host" || return 1
    said="$(docker logs "$network-$host" 2>&1; docker exec "$network-$host" sh -c 'cat /usr/local/openresty/nginx/logs/error.log 2> /dev/null' || true)"
    grep -qF 'which crawlers are genuine' <<< "$said" || { echo "the log never warned of refusing a search engine"; return 1; }
}

hosts=()
aliases=()
for image in "${images[@]}" ; do
    host="$(sed 's#.*:##; s#[^a-z0-9]#-#g' <<< "$image")"
    hosts+=("$host")
    aliases+=(--network-alias "api-$host")
done
docker run --rm --detach --network "$network" --network-alias stand-in "${aliases[@]}" \
    -v "$here/scripts/stand-in.mjs:/stand-in.mjs:ro" "$node" node /stand-in.mjs > /dev/null
runs=()
for i in "${!images[@]}" ; do
    run "${images[$i]}" "${hosts[$i]}" > "$work/${hosts[$i]}.log" 2>&1 &
    runs+=($!)
done
failed=0
for i in "${!images[@]}" ; do
    if wait "${runs[$i]}"; then
        echo "ok: ${images[$i]} runs the library ($(tail -1 "$work/${hosts[$i]}.log"))"
        continue
    fi
    failed=1
    { echo "${images[$i]}:"; cat "$work/${hosts[$i]}.log"; docker logs "$network-${hosts[$i]}" 2>&1 | tail -20; } >&2
done
exit "$failed"
