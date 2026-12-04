# IOC database and risk model

## Storage

`iocs` is keyed by `(ioc_type, value)` with normalized values (lowercased domains, stripped
ports, canonical URLs). `ioc_sources` records each distinct source; `source_count` is derived
from that table, so replaying one feed never inflates trust while a second independent feed
raises it. Upserts escalate monotonically: verdict and risk only move upward, `first_seen` is
preserved, `last_seen` advances.

## Scoring formula

```
risk = clamp(
  base(verdict)                       # malicious 70, suspicious 45, unknown 20, benign 5
  + min(max_source_bonus, per_source × (source_count - 1))
  + recency_max × (1 - age_hours / recency_window_hours)      # 0 when older
  + min(max_hit_bonus, hit_pressure × observed_hits)
  + min(api_bonus, api_signals × api_bonus/2)
  + dispatched_bonus (when part of a live incident),
  0, 100)
```

Levels: `critical >= 80`, `high >= 60`, `medium >= 40`, `low >= 20`, else `info`. Tests assert
exact values for each component (`internal/enrichment/scoring_test.v`).

## Pattern recognition beyond exact hits

- **Root-domain clustering** — new host under a root with ≥2 known IOCs is `suspicious` and
  tagged `extra.ioc.pattern = "root_domain_cluster"`.
- **Subnet clustering** — same for a `/24` with ≥2 known IOCs.
- **URI path fingerprinting** — shared malicious path across hosts.
- **Multi-feed corroboration** — `source_count` drives the corroboration component.

## P0 export

`vsiem export --since 24h --risk-level high --out p0.csv` writes RFC4180 CSV with raw and
defanged values, verdict, level, risk, confidence, hit count, source count, first/last seen and
sources — ready for firewall/WAF blocklists, EDR hunting, or an incident report.
