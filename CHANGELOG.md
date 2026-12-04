# Changelog

## 0.1.0 — initial release

- Canonical event model + normalization (JSON flattening, vendor aliases, UTC timestamps).
- SQLite/WAL store: events, IOC upserts with corroboration ledger, alerts, cooldowns, stats.
- KQL engine (lexer/parser/evaluator, aggregations, `bin()`) and `regexlite` (alternation-capable
  regex with a backtracking budget).
- Profile-scoped YAML detection rules: 8 shipped profiles (intl/cn × auth, dns_proxy, cloudtrail,
  agent_telemetry), 36 curated rules, validation and hot reload.
- IOC enrichment: in-memory index, URLhaus/ThreatFox/Feodo/OpenPhish/Blocklist.de/CISA KEV
  parsers, additive risk model, root-domain//24/URI-path clustering.
- Dual-region providers: Shodan, VirusTotal, URLScan, OTX, AbuseIPDB, crt.sh, RDAP + ThreatBook,
  FOFA, Quake, CNNIC RDAP, with DoH resolvers and `netcheck`.
- Ingestion: S3 (pure-V SigV4), SQS (EventBridge/SNS), local dirs, gzip, jsonl/csv/text.
- Alerts: Slack, Discord, Telegram, TikTok receiver, Email, signed webhook; routing, retries,
  offline outbox.
- TUI (term.ui) with four tabs, one-key IOC export and a headless `--dump` renderer.
- CLI: init, doctor, netcheck, rules, ingest, run, query, export, ioc, alert, tui, db.
- Docs, CI workflow, Dockerfile, Apache-2.0 license.
