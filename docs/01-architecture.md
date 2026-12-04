# Architecture

## One line

`S3/SQS/local objects -> decoders -> canonical Event -> IOC enrichment -> KQL rules -> alerts -> SQLite + sinks`

## Data flow

```
            ┌──────────────┐   ┌───────────────┐   ┌──────────────┐
 S3 bucket ─▶│ ingest       │──▶│ enrichment    │──▶│ rules (KQL)  │
 SQS queue  ─▶│ decoders     │   │ index+scoring │   │ profiles     │
 local dirs ─▶│ normalize    │   │ live providers│   │ cooldowns    │
            └──────────────┘   └───────────────┘   └──────┬───────┘
                    │                                     │
                    ▼                                     ▼
             ┌─────────────┐                      ┌────────────────┐
             │ SQLite WAL  │◀─────────────────────│ alert dispatch │
             │ events/iocs │                      │ slack discord  │
             │ alerts      │                      │ telegram tiktok│
             │ cooldowns   │                      │ email webhook  │
             └─────────────┘                      └────────────────┘
                    ▲
             ┌──────┴───────┐
             │ TUI / CLI    │
             └──────────────┘
```

## Modules (`internal/`)

| Module | Responsibility |
|---|---|
| `model` | canonical `Event`, `Ioc`, `Alert`, severity/verdict enums, normalization, defanging, eTLD+1, `/24`, URI path |
| `config` | global YAML config, `${ENV}` expansion, validation (errors vs warnings) |
| `store` | SQLite schema + migrations, WAL, batch inserts, IOC upserts, clusters, cooldowns, stats |
| `kql` | lexer, parser, AST, evaluator, aggregations, and `regexlite` (alternation-capable regex) |
| `rules` | profile YAML loader, KQL compilation, validation, alert generation with profile isolation |
| `enrichment` | hot IOC index, feed parsers, risk scoring, intl/CN providers, dual-region merge |
| `ingest` | decoders (json/jsonl/csv/gzip/text), local/S3 readers, SigV4 SQS client, pipeline |
| `alert` | per-channel renderers, dispatcher with retries/outbox, signature headers |
| `netx` | HTTP transport with deadlines, SigV4 signer (AWS vectors), DoH, region detection, probes |
| `tui` | pure renderer (testable, dumpable) + term.ui shell |

## Design decisions

- **SQLite over a cluster.** A SIEM that cannot block an IP until Elasticsearch is healthy is
  not a SIEM. WAL gives concurrent readers (TUI) and one writer (ingest); `ON CONFLICT` makes
  feed replay idempotent; the DB is one file that fits in an incident zip.
- **Events are enriched before persistence.** The stored copy carries IOC verdict/risk, so a
  post-incident query does not depend on feed state at query time.
- **Profile isolation in the rule engine.** An `intl/auth` rule never scores `cn/auth`
  telemetry, even when both live in one database.
- **Cooldowns live in the database.** Restarting the daemon must not re-page responders for
  the same brute force.
- **Secrets are references, never values.** Config holds `${ENV}` names; payloads are signed
  with values read at send time; errors go through `redact_url`.

## Storage schema (v1)

- `events` — canonical columns + enrichment + `extra` JSON of flattened vendor fields; indexes
  on ts, src_ip, domain, root_domain, subnet_24, ioc_matched, profile.
- `iocs` — PK `(ioc_type, value)`; verdict/risk escalate monotonically on upsert.
- `ioc_sources` — PK `(ioc_type, value, source)`; `source_count` is derived from this table.
- `source_state` — feed/provider sync provenance for `doctor` and the TUI.
- `alerts` — rule identity, dedupe key, dispatched flag, channel list, IOC summaries.
- `cooldowns` — PK rule+src+domain key, last_fired, count.
- `meta` — schema version.

## Roadmap (honest gaps)

- S3/SQS integration tested via injectable transports, not a live AWS account.
- Email delivery uses `net.smtp`; STARTTLS variants beyond 587 were not live-tested.
- TikTok requires your own Events/Leads API receiver; no public generic webhook exists.
- No multi-writer HA: one daemon per database file (documented assumption).
- KQL subset: no joins, no `extend`, no `where` on aggregates beyond post-summarize filtering.
