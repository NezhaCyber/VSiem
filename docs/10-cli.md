# CLI reference

```
vsiem [--config PATH] [--db PATH] [--json] [--quiet] <command> [options]
```

| Command | Purpose |
|---|---|
| `init [--local] [--force]` | create data dir + starter config + database |
| `doctor` | environment, config, rules and DB integrity check (exit 1 on failure) |
| `netcheck` | dual-region reachability + suggested `region_preference` |
| `rules list\|validate\|test` | inventory, CI gate, and "what fires on current data" |
| `ingest --source dir://…\|file://…\|s3://\|sqs:// [--profile P]` | one ingest run |
| `run [--once] [--interval N] [--dry-run] [--offline] [--no-feeds] [--verbose]` | daemon: SQS/S3 poll + feed sync + retention |
| `query '<kql>' [--limit N]` | ad-hoc KQL over stored events (table or `--json`) |
| `export [--since 24h] [--risk-level high] [--min-risk 60] [--type ipv4] [--out file.csv]` | P0 IOC export |
| `ioc lookup <value>` | local state + live dual-region providers |
| `ioc list [--limit N] [--min-risk N]` | highest-risk indicators |
| `ioc clusters` | root domain / `/24` / URI path aggregates |
| `ioc import --file path [--format] [--source name]` | offline feed import (air-gapped) |
| `alert test [--channel name] [--dry-run]` | render/send a self-test |
| `alert flush` | retry the offline outbox |
| `tui [--dump] [--width 120] [--height 40]` | interactive workspace |
| `db stats \| db purge` | counters / retention enforcement |
| `version` | version |

Exit codes: `0` success (including "no channels configured" for `alert test`), `1` error or
validation failure, `2` ingest completed with zero events.
`--json` is honoured by `ingest`, `query`, `export` (stdout), `db stats`.

Daemon flags: `--offline` disables all outbound HTTP (no resolvers, providers or feed sync);
`--no-feeds` keeps providers but skips passive feed downloads; `--verbose` prints per-feed
errors instead of the one-line summary. With no channels configured the daemon is silent on the
alert path — alerts are stored and visible in the TUI, `dispatched` stays 0.

Examples:

```bash
vsiem query 'DnsLogs | where ioc.matched == true | summarize count() by domain | sort by count_ desc'
vsiem export --since 7d --risk-level medium --format csv --out exports/week.csv
vsiem ioc lookup evil.example.com
vsiem run --once --dry-run
```
