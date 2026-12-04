# Testing, CI and deployment

## Test suite

```bash
make check          # v fmt -verify + v vet + v test internal/ + v test cmd/
make test
```

Coverage highlights (~30 test files):

- `model` — JSON flattening, vendor alias mapping, eTLD+1, `/24`, defang round-trip, timestamps.
- `kql` — grammar/error cases, filters, aggregations, `bin()`, stream isolation; `regexlite`
  table tests including alternation, anchors, lazy quantifiers and a ReDoS budget test.
- `store` — dedupe/upsert monotonicity, corroboration counting, cooldowns, alerts, purge, stats.
- `config` — defaults validity, sample config load, env expansion, invalid-region/channel rejection.
- `enrichment` — feed parsers (URLhaus/Feodo/ThreatFox/KEV/OpenPhish/Blocklist), scoring exact
  values, index clusters, provider payload mapping with fake transports, live-lookup merging.
- `rules` — all 8 shipped profiles validate; 30+ rules compile; brute-force alert fires;
  cooldown suppression; profile isolation; invalid KQL and duplicate ids rejected.
- `ingest` — jsonl/gzip/csv decoding, line-size guard, SQS EventBridge/SNS refs, XML helpers, and
  a full pipeline run (ingest → enrich → alerts → cooldown) against fixtures, including the
  zero-alert-channel case (alerts stored, `dispatched == 0`, `queued == 0`, empty outbox).
- `alert` — per-channel payload contracts, routing filters, dry-run dispatcher, and the
  zero-configuration contract (placeholder endpoint → skipped, never failed or queued).
- `tui` — every tab renders at 80×24/120×40/200×60 with no line exceeding width; ANSI dump stable.

All network paths use injectable transports, so the suite is deterministic and offline. SigV4 is
verified against AWS's published reference signature.

## CI

`.github/workflows/ci.yml` builds V from source (pinned tag), runs `v fmt -verify`, `v vet`,
the full test suite, then a release build plus a demo smoke test (`init` → import → ingest →
`tui --dump`).

## Deployment

```bash
make build-release            # bin/vsiem, -prod -O2, static
docker build -t vsiem .       # multi-stage, scratch-ish runtime
docker run --rm -v $PWD/config:/config -v $PWD/data:/.vsiem \
  -e SLACK_WEBHOOK_URL vsiem run
```

Operational assumptions: one daemon per database file; the data directory is the only state;
secrets arrive as environment variables (Kubernetes Secret / systemd EnvironmentFile / AWS
Secrets Manager injected env).
