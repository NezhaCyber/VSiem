# VSiem

**A defender-first, terminal-native SIEM written in [V](https://vlang.io).**

VSiem exists because incident response should not begin with a browser tab. It ingests logs
from an AWS S3 bucket, normalizes them into one canonical event, enriches them against a
local IOC database with an auditable risk score, evaluates curated KQL detection rules, and
alerts responders on Slack, Discord, Telegram, TikTok (via an Events API receiver you own),
email or a generic SOAR webhook — all from a single static binary and one SQLite file.

```
╭─────────────────────────────────────────────────────────────────────────────╮
│  VSIEM  defender-first SIEM  │ AUTO │ 26 events  5 IOCs  9 alerts          │
│  1 Live Alerts   2 KQL Explorer   3 Profiles & Rules   4 IOC Clusters       │
├─────────────────────────────────────────────────────────────────────────────┤
│  TIME (UTC)          SEV       RULE            SRC IP          DOMAIN        │
│▶ 2026-01-01 13:57:33 HIGH      AUTH-001        203.0.113.55    -             │
│  2026-01-01 13:57:33 HIGH      DNS-002         192.0.2.77      brand-new.evil│
╰─────────────────────────────────────────────────────────────────────────────╯
  1-4 tabs  ↑/↓ select  e export selected IOC  E export 24h  r reload  q quit
```

## Why this is different

| | Typical stack | VSiem |
|---|---|---|
| Interface | Browser dashboard + Kibana | TUI (term.ui), CLI, JSON |
| Install | Elasticsearch + ingest nodes | one binary, one SQLite file |
| Alert path | years of tuning on a cluster | YAML profiles, hot reload |
| P0 export | click 14 menus | one keystroke, or `vsiem export` |
| Cross-border | single resolver path | dual intl/CN resolvers and providers |

## Quick start

```bash
# 1. build (V 0.5.x; `make bootstrap` provisions it into .toolchain/v)
make build

# 2. initialize local state
./bin/vsiem init --local

# 3. load the sample IOC intel + telemetry shipped in the repo
./bin/vsiem ioc import --file testdata/feeds/threatfox_sample.json --source offline-tf
./bin/vsiem ingest --source dir://testdata/logs

# 4. look at it
./bin/vsiem tui
./bin/vsiem tui --dump --width 120 --height 40   # non-tty frame
./bin/vsiem query 'AuthLogs | summarize count() as failures by src_ip | sort by failures desc'
./bin/vsiem export --since 24h --risk-level high --out exports/p0.csv
```

## Capabilities

- **AWS S3 ingestion** — list/read objects from the "extra" bucket (native SigV4, no SDK),
  gzip/jsonl/csv decoding, per-file profile inference, SQS (EventBridge/SNS) polling.
- **Embedded IOC database** — SQLite WAL with idempotent `ON CONFLICT` upserts, a
  corroboration ledger (distinct sources, not replay counts), and a documented risk model.
- **Curated KQL** — parser + evaluator with `where/project/summarize/sort by/take`,
  `contains/has/matches regex/in/between`, aggregations and `bin()` time windows. A custom
  regex engine is included because vlib/regex cannot do alternation.
- **Risk scoring** — additive, auditable, clamped 0..100, with `info/low/medium/high/critical`
  levels used consistently by rules, TUI and exports.
- **Five alert sinks** — Slack, Discord, Telegram, TikTok receiver, Email, plus a signed
  generic webhook; per-channel severity/profile/region routing, retries and an offline outbox.
  **No platform setup is required**: unconfigured or placeholder channels are skipped (never
  reported as delivered, never queued), and detection, storage, the TUI and CSV export all work
  with zero alert configuration.
- **Dual-region intelligence** — intl providers (Shodan, VirusTotal, URLScan, OTX, AbuseIPDB,
  crt.sh, RDAP) and CN providers (ThreatBook, FOFA, Quake, CNNIC RDAP), with DoH resolvers per
  region and a `netcheck` view that tells you which path is healthy right now.
- **P0 ergonomics** — CSV export with defanged values, deduplicated IOCs, hit counts and
  first/last seen timestamps; one key in the TUI.

## Runs with zero alert setup

`config/defaults()` has no channels at all, and the shipped sample config only contains
placeholders (`${SLACK_WEBHOOK_URL}`). Both are valid installs:

```bash
./bin/vsiem init --local          # no secrets needed
./bin/vsiem ingest --source dir://testdata/logs
# ingested 26 event(s) ... alerts 2  dispatched 0  queued 0
./bin/vsiem tui                   # alerts are visible in the Live Alerts tab
```

Unconfigured sinks are reported as `skipped`, not `failed`; the offline outbox is only written
for *attempted* deliveries that failed. `vsiem alert test` prints one line per unconfigured
channel instead of erroring. For a fully local daemon use `vsiem run --no-feeds` (no passive
feed sync) or `vsiem run --offline` (no outbound HTTP at all).

## Documentation

| Doc | Contents |
|---|---|
| [Architecture](docs/01-architecture.md) | data flow, modules, storage schema |
| [Layout & rationale](docs/02-layout.md) | V-standard vs C-style layout decision |
| [Configuration](docs/03-configuration.md) | every key, defaults, secrets |
| [Detection rules & KQL](docs/04-detection-rules.md) | profile schema, KQL grammar, examples |
| [IOC database & risk model](docs/05-ioc-and-risk.md) | dedupe, corroboration, formula |
| [Ingestion](docs/06-ingestion.md) | S3/SQS/local, formats, limits |
| [Alert connectors](docs/07-alerts.md) | payload contracts, routing, retries |
| [Cross-border operation](docs/08-cross-border.md) | intl vs CN, GFW behaviour, failover |
| [TUI & P0 runbook](docs/09-operations.md) | keys, exports, incident workflow |
| [CLI reference](docs/10-cli.md) | every command and flag |
| [Testing & deployment](docs/11-deployment.md) | test suite, CI, Docker, hard limits |

## Status

Pre-1.0 (`0.1.0`). The engine, CLI, TUI, storage, rules and connectors are implemented and
covered by tests; live provider calls and S3/SQS paths require credentials and are exercised
through injectable transports in tests rather than against real cloud accounts. See
[roadmap](docs/01-architecture.md#roadmap) for the honest gap list.

## License

Apache-2.0. See [LICENSE](LICENSE).
