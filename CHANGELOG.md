# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff.

## 1.1.0 - 2026-12-23

### Features

- Let a plugin of another OpenResty gateway hold several sets of settings at once, with `compile`, `check` and `refusal` ([`6de0bba`](https://github.com/internetdata/lua-resty-internetdata/commit/6de0bba45b520df2ac9851a092ac10324455d5d1))

### Fixes

- Never count a privacy relay, such as iCloud Private Relay, as a proxy ([`6de0bba`](https://github.com/internetdata/lua-resty-internetdata/commit/6de0bba45b520df2ac9851a092ac10324455d5d1))

## 1.0.0 - 2026-12-23

### Features

- Look up every visitor from OpenResty, and refuse the ones your rules match ([`187aebc`](https://github.com/internetdata/lua-resty-internetdata/commit/187aebc77de2dc58994bd4b3ffd0c6c074542f81))
