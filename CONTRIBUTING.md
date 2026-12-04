# Contributing

1. `make bootstrap` once (provisions V into `.toolchain/v`).
2. `make check` before every commit: `v fmt -verify`, `v vet`, full test suite.
3. New detection rule? Add it to a profile under `config/profiles/<region>/<domain>.yaml`, give it
   a unique id, and run `vsiem rules validate`. Rules that do not parse do not ship.
4. New feed format? Add a parser in `internal/enrichment/feeds.v` plus a fixture test.
5. New alert channel? Implement `render_channel` + delivery in `internal/alert/alert.v`, extend
   `config.channel_kinds`, and add a payload contract test.
6. Never commit secrets, webhook URLs with tokens, or real IOC exports from a live incident.

Style: V formatting is authoritative; comments explain *why* (especially thresholds, limits and
security decisions) rather than restating code.
