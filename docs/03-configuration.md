# Configuration

`config/config.yaml` holds system constants and alert sinks. Absent keys keep the defaults
declared on struct fields in `internal/config/config.v`, so partial configs are valid; an
explicit `false` still means false. `${VAR}` and `${VAR:-fallback}` are expanded at load time;
unresolved placeholders become **warnings** so a template config still loads.

Sections: `deployment` (region_preference, db paths, retention), `ingest` (batch size, S3, SQS,
local sources), `enrichment` (feeds, providers, risk weights), `detection` (profiles dir, active
profiles, severity floor, cooldown), `alerts` (channels, outbox, grouping), `tui`, `netx`,
`logging`.

Validation is the single gate: `vsiem doctor` and `vsiem rules validate` print every error and
warning. Errors stop startup (bad region, unknown channel kind, missing webhook); warnings do not
(unresolved secret, empty S3 prefix).

Secrets are referenced by environment variable name only:

| Channel | Variables |
|---|---|
| Slack/Discord/webhook | `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `SOAR_WEBHOOK_URL`, `SOAR_HMAC_SECRET` |
| Telegram | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` |
| Email | `VSIEM_SMTP_PASSWORD` |
| TikTok receiver | `TIKTOK_ACCESS_TOKEN`, `TIKTOK_EVENTS_ENDPOINT` |
| Providers | `VT_API_KEY`, `URLSCAN_API_KEY`, `OTX_API_KEY`, `ABUSEIPDB_API_KEY`, `THREATBOOK_API_KEY`, `FOFA_API_KEY`/`FOFA_EMAIL`, `QUAKE_API_KEY` |
| AWS | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_REGION`, `VSIEM_S3_BUCKET`, `VSIEM_SQS_QUEUE_URL` |

Risk weights are configurable (`enrichment.risk.*`) and documented in 05-ioc-and-risk.md.
