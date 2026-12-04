# TUI and P0 operations

## Keys

| Key | Action |
|---|---|
| `1`–`4` / `Tab` | switch Live Alerts / KQL Explorer / Profiles & Rules / IOC Clusters |
| `↑` / `↓` | move selection (alerts) |
| `Enter` | run the KQL query in the explorer |
| `e` | export the selected alert's IOCs to `.vsiem/exports/*.csv` |
| `E`/`c` | export all high-risk indicators (clusters view) |
| `r` | reload profiles + data from disk |
| `t` | render a channel self-test |
| `q` / `Esc` | quit |

`vsiem tui --dump --width 120 --height 40` renders one frame with ANSI colour and exits: used by
CI, docs and quick screenshots.

## P0 runbook

1. `vsiem netcheck` — establish which region path is alive.
2. `vsiem tui` — Live Alerts, sort by severity; open IOC Clusters for rotating infrastructure.
3. `vsiem export --since 24h --risk-level high --out p0_iocs.csv` — hand to firewall/EDR.
4. `vsiem ioc lookup <indicator>` — on-demand dual-region enrichment for a single IOC.
5. `vsiem alert test --channel p0-discord` — verify the pager path still works mid-incident.
6. After the incident: `vsiem db purge` (retention) and `vsiem doctor` for a clean bill.

## Reliability notes

- Cooldowns survive restarts (SQLite), so a redeploy does not re-page.
- Every stored event keeps its `raw` field for post-incident re-parsing.
- The TUI opens its own read connection; the daemon's writes never block the view.
