#!/bin/bash
# Publishes the version checked out to OPM and LuaRocks, with OpenResty's own tools in its own image:
#   OPM_GITHUB_TOKEN=... LUAROCKS_API_KEY=... bash scripts/publish.sh
# The first is a GitHub token with user:email and read:org, of a member of the internetdata organization. Without it
# LuaRocks alone takes the version. With DRY_RUN=1 it needs neither: it builds both packages, installs each into an empty
# tree, and loads the library from there.
set -euo pipefail

image="${OPENRESTY_IMAGE:-openresty/openresty:1.31.9.1-bookworm-fat}"

here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'docker run --rm -v "$work:/w" "$image" sh -c "rm -rf /w/..?* /w/.[!.]* /w/*" > /dev/null 2>&1 || true; rm -rf "$work"' EXIT
tar -C "$here" --exclude=./.git -cf - . | tar -C "$work" -xf -
version="$(sed -nE 's/^local _M = \{ _VERSION = "([0-9.]+)" \}$/\1/p' "$here/lib/resty/internetdata.lua")"
rockspec="lua-resty-internetdata-$version-1.rockspec"
[ -f "$here/$rockspec" ] || { echo "no $rockspec" >&2; exit 1; }

# LuaRocks packs an upload's source from a clone, and the image has neither tool that takes.
build='
    apt-get update -qq > /dev/null && apt-get install -y -qq --no-install-recommends git zip > /dev/null 2>&1
    export HOME=/tmp/home
    mkdir -p "$HOME"
    (umask 077 && printf "%s\n" github_account=internetdata "github_token=${OPM_GITHUB_TOKEN:-none}" \
        upload_server=https://opm.openresty.org download_server=https://opm.openresty.org > "$HOME/.opmrc")
    opm build > /tmp/opm.out 2>&1 || { cat /tmp/opm.out >&2; exit 1; }
    ls -- lua-resty-internetdata-*.tar.gz
    luarocks lint "$ROCKSPEC"
'
if [ "${DRY_RUN:-}" = 1 ]; then
    docker run --rm -v "$work:/w" -w /w -e ROCKSPEC="$rockspec" -e VERSION="$version" "$image" bash -ec "$build"'
        mkdir /tmp/opm /tmp/clone /tmp/pack
        tar -xzf lua-resty-internetdata-*.tar.gz -C /tmp/opm --strip-components=1
        cp -r lib "$ROCKSPEC" /tmp/clone/
        git -C /tmp/clone init -q
        git -C /tmp/clone add -A
        git -C /tmp/clone -c user.name=dry -c user.email=dry@example.com commit -qm dry
        git -C /tmp/clone tag "v$VERSION"
        cd /tmp/pack
        sed "s#git+https://[^\"]*#git+file:///tmp/clone#" "/w/$ROCKSPEC" > "$ROCKSPEC"
        { luarocks pack "$ROCKSPEC" && luarocks install --tree=/tmp/rocks --deps-mode=none "${ROCKSPEC%.rockspec}.src.rock"; } \
            > /tmp/rocks.out 2>&1 || { cat /tmp/rocks.out >&2; exit 1; }
        for from in /tmp/opm/lib /tmp/rocks/share/lua/5.1 ; do
            LUA_PATH="$from/?.lua;/usr/local/openresty/lualib/?.lua" LUA_CPATH="/usr/local/openresty/lualib/?.so" \
                /usr/local/openresty/luajit/bin/luajit -e "
                    package.loaded[\"resty.http\"] = {}
                    package.loaded[\"resty.lock\"] = {}
                    print(\"$from: \" .. require(\"resty.internetdata\")._VERSION)"
        done'
    exit
fi

[ -n "${LUAROCKS_API_KEY:-}" ] || { echo "set LUAROCKS_API_KEY" >&2; exit 1; }
git -C "$here" describe --exact-match --tags HEAD | grep -qx "v$version" || { echo "HEAD is not v$version" >&2; exit 1; }
[ -z "$(git -C "$here" status --porcelain)" ] || { echo "the checkout has changes v$version doesn't" >&2; exit 1; }
docker run --rm -v "$work:/w" -w /w -e ROCKSPEC="$rockspec" -e VERSION="$version" -e OPM_GITHUB_TOKEN -e LUAROCKS_API_KEY "$image" bash -ec "$build"'
    # Each registry refuses a version it has, so a run that stopped between the two can be finished by another.
    has() { curl -sS -o /dev/null -w "%{http_code}" "$1" | grep -qE "^(200|302)$"; }
    if [ -z "${OPM_GITHUB_TOKEN:-}" ]; then
        echo "no OPM_GITHUB_TOKEN: OPM is left as it is" >&2
    else
        has "https://opm.openresty.org/api/pkg/fetch?account=internetdata&name=lua-resty-internetdata&op=eq&version=$VERSION" ||
            opm upload
    fi
    has "https://luarocks.org/$ROCKSPEC" || luarocks upload --api-key="$LUAROCKS_API_KEY" "$ROCKSPEC"'
