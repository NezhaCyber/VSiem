# Cross-border operation (intl / cn)

VSiem treats the global internet and mainland China as two networks with different reachability,
latency and intelligence coverage.

## Resolution

- intl: Cloudflare DoH, Google DoH
- cn: AliDNS (`223.5.5.5`), DNSPod (`doh.pub`)

`vsiem netcheck` probes both paths plus provider endpoints and prints reachability/latency, then
suggests `deployment.region_preference`. `auto` enriches through both families, ordered by
health; `intl`/`cn` force one path with the other as fallback.

## Providers

intl: Shodan InternetDB (keyless), VirusTotal v3, URLScan, AlienVault OTX, AbuseIPDB, crt.sh,
RDAP.
cn: ThreatBook X API v3, FOFA, 360 Quake, CNNIC RDAP.

A missing API key is reported as **skipped** with the variable name, never as "clean". Provider
errors are contained per provider so one GFW-stalled call cannot zero out the others; timeouts are
bounded by `enrichment.providers.timeout_ms`.

## Degraded modes

- `enrichment.offline_mode: true` — no outbound HTTP at all; local IOC DB and rules only
  (air-gapped or during a border incident).
- Feed sync failures are recorded in `source_state` and surfaced by `vsiem doctor`; the daemon
  keeps running on the last good database.
- Alert sinks are region-tagged so a domestic mailbox is not expected to accept intl traffic at
  3am.
