# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff.

## 1.3.3 - 2026-12-28

### Fixes

- Leave the headers that `check` and `access` set in place when `spared` is asked after them ([`f3453cc`](https://github.com/internetdata/lua-resty-internetdata/commit/f3453cc62236e9d6b3e51ebabe25323a54efbe5a))

## 1.3.2 - 2026-12-28

### Fixes

- Ask somebody nobody could look up to try again in a minute, where `fail_closed` showed them your `block_message` ([`5b2e657`](https://github.com/internetdata/lua-resty-internetdata/commit/5b2e6575c743f647eb3e269a173d4cd70e2ba3ff))

## 1.3.1 - 2026-12-27

### Fixes

- Look an address up once however it's written. On a server that listens on IPv6, `lookup(ngx.var.remote_addr)` asked again for an IPv4 visitor `access` had just looked up, and found nothing in the log phase ([`41253f6`](https://github.com/internetdata/lua-resty-internetdata/commit/41253f61003ffd10279fc4fba33e8926316b5b11))
- Look up in `server_rewrite_by_lua` and `ssl_client_hello_by_lua` too, where a lookup was refused ([`41253f6`](https://github.com/internetdata/lua-resty-internetdata/commit/41253f61003ffd10279fc4fba33e8926316b5b11))
- Drop what a visitor sends under the library's header names in `spared`, as `check` does ([`35ef048`](https://github.com/internetdata/lua-resty-internetdata/commit/35ef0482bb3ac5c73e0bdad885a48be759f232a5))

## 1.3.0 - 2026-12-26

### Features

- Let a plugin of another gateway ask, with `spared`, whether a visitor would go through without a lookup, for when it can't read its key ([`99baef2`](https://github.com/internetdata/lua-resty-internetdata/commit/99baef286899fbbf0f9a9a6ea905e78ec2de3cdd))

## 1.2.0 - 2026-12-26

### Features

- Turn one of the server's lists off in a policy with `false`, as in `block = false` ([`dc906d8`](https://github.com/internetdata/lua-resty-internetdata/commit/dc906d8205aa141715bf7094b532f467ba570c5b))

### Fixes

- Keep the server's list wherever a policy's own is empty, `{}` included: until now only the two country lists did. A policy that turned a list off with `{}` needs `false` instead ([`f066acb`](https://github.com/internetdata/lua-resty-internetdata/commit/f066acb00d1ab61adc82775055875d4fe0c91866)), ([`dc906d8`](https://github.com/internetdata/lua-resty-internetdata/commit/dc906d8205aa141715bf7094b532f467ba570c5b))
- Drop a header a visitor sends under one of the library's names whatever mark stands for each `-` in it ([`f066acb`](https://github.com/internetdata/lua-resty-internetdata/commit/f066acb00d1ab61adc82775055875d4fe0c91866))
- README: the LuaRocks command installs where OpenResty looks, on Fedora too ([`f066acb`](https://github.com/internetdata/lua-resty-internetdata/commit/f066acb00d1ab61adc82775055875d4fe0c91866))

## 1.1.1 - 2026-12-26

### Fixes

- Let visitors through while a lookup can't be made where `action` is `log`, with `fail_closed` on too: they were all refused ([`297a757`](https://github.com/internetdata/lua-resty-internetdata/commit/297a75732cb845f704867d68044a873e65912d57))
- Ask again after you change your key: for up to `cache_ttl`, the new one read what the old one's plan had answered ([`297a757`](https://github.com/internetdata/lua-resty-internetdata/commit/297a75732cb845f704867d68044a873e65912d57))
- Keep the server's country list where a policy's own is blank, as an unset variable's is: every country got in ([`297a757`](https://github.com/internetdata/lua-resty-internetdata/commit/297a75732cb845f704867d68044a873e65912d57)), ([`b0dfd58`](https://github.com/internetdata/lua-resty-internetdata/commit/b0dfd58a46607e9b7e81fb50a2f871c88862a005))

## 1.1.0 - 2026-12-23

### Features

- Let a plugin of another OpenResty gateway hold several sets of settings at once, with `compile`, `check` and `refusal` ([`6de0bba`](https://github.com/internetdata/lua-resty-internetdata/commit/6de0bba45b520df2ac9851a092ac10324455d5d1))

### Fixes

- Never count a privacy relay, such as iCloud Private Relay, as a proxy ([`6de0bba`](https://github.com/internetdata/lua-resty-internetdata/commit/6de0bba45b520df2ac9851a092ac10324455d5d1))

## 1.0.0 - 2026-12-23

### Features

- Look up every visitor from OpenResty, and refuse the ones your rules match ([`187aebc`](https://github.com/internetdata/lua-resty-internetdata/commit/187aebc77de2dc58994bd4b3ffd0c6c074542f81))
