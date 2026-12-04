# Alert connectors

| kind | Transport | Required config | Notes |
|---|---|---|---|
| `slack` | webhook POST | `webhook_url` | text message with severity emoji and defanged IOCs |
| `discord` | webhook POST | `webhook_url` | embed with colour by severity, rule/profile fields |
| `telegram` | Bot API `sendMessage` | `bot_token_env`, `chat_id` | HTML parse mode; token read at send time |
| `tiktok` | your Events/Leads receiver | `webhook_url` or `access_token_env` | no generic public webhook exists; stable JSON contract |
| `email` | SMTP (`net.smtp`) | `smtp_host`, `from`, `to`, `smtp_pass_env` | STARTTLS on 587 |
| `webhook` | POST JSON | `webhook_url`, optional `secret_env` | `X-VSiem-Signature: sha256=…` HMAC over the body |

Routing per channel: `min_severity`, `profiles`, `region` (`global|intl|cn`). A `cn`-only sink
never receives `intl` alerts.

Delivery is at-least-once with `retry_max` retries. Persistent failures are written as JSON into
`alerts.outbox_dir` and retried by `vsiem alert flush`. An unresolved `${SECRET}` placeholder
means the sink is **skipped**, never reported as delivered — responders must be able to trust
that a green check means a message landed.

Test without spending anything: `vsiem alert test --channel soc-slack --dry-run` renders the
payload and prints the endpoint; `vsiem alert test` sends for real.

## Zero-configuration behaviour (important)

VSiem must be useful before any chat platform exists. Therefore:

- `defaults()` ships **no channels**; `alerts.enabled` defaults true but iterates nothing.
- A channel whose endpoint still contains `${SECRET}`, whose webhook is empty, or whose bot token
  env var is unset is **skipped**: `render_channel` returns none, the dispatcher records
  `skipped`, and nothing is written to the outbox.
- The offline outbox only receives messages for deliveries that were actually attempted and
  failed (e.g. a configured webhook returning 500, or an SMTP relay that is down).
- Alerts are still detected, risk-scored and persisted with `dispatched=0`, so the TUI, `vsiem
  query` and `vsiem export` work with zero platform setup.
- `vsiem alert test` with no usable channels prints `skipped (channel not configured)` per
  channel and exits 0; with no channels at all it explains that alerts are still stored and
  exits 0 (an unconfigured install is not an error).
- Regression tests: `internal/alert/alert_test.v` (placeholder → skipped, not failed) and
  `internal/ingest/ingest_test.v` (zero channels → alerts stored, `queued == 0`, empty outbox).
