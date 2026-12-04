# Detection rules and KQL

Rules live in `config/profiles/<region>/<domain>.yaml`. A profile groups rules for one
telemetry domain in one region; the daemon loads only `detection.active_profiles`.

```yaml
profile: intl/auth
region: intl
version: 1
rules:
  - id: AUTH-001                 # unique across all active profiles
    name: Brute force against a single account
    description: ...
    severity: high               # info|low|medium|high|critical
    kql: |
      AuthLogs
      | where action contains "fail"
      | summarize count() as failures, countdistinct(src_ip) as sources by user, src_ip
      | where failures >= 5
    min_rows: 1                  # result rows needed to fire
    cooldown_s: 900              # per (rule, src_ip, domain)
    tags: [auth, brute-force]
    mitre: [T1110.001]
```

Rule ids must be unique; duplicate ids, unknown severity, unparsable KQL and empty queries are
load errors (`vsiem rules validate` exits non-zero). Profile isolation: an `intl/auth` rule only
evaluates events whose `profile` is `intl/auth`.

## KQL subset

```
Stream | where <expr> | project f1, f2 | summarize <aggs> [by k1, bin(ts,5m)] | sort by f desc | take N
```

- Streams: `AuthLogs`, `DnsLogs`, `CloudTrail`, `AgentEvents`, `Events`, `*`. Stream selection is
  enforced, so a CloudTrail rule cannot fire on DNS telemetry.
- Operators: `== = != < <= > >=`, `contains`, `startswith`, `endswith`, `has`, `matches regex`,
  `in (...)`, `between (a,b)`, `and`, `or`, `not`, parentheses.
- Functions: `count()`, `countdistinct(f)`, `sum`, `avg`, `min`, `max`, `make_set`,
  `bin(timestamp, 5m)`, `ago(1h)`, `now()`, `tolower`, `toupper`, `len`.
- Enrichment fields: `ioc.matched`, `ioc.verdict`, `ioc.type`, `ioc.value`, `ioc.risk`,
  `ioc.source_count`, `ioc.root_domain_hits`, `ioc.subnet_24_hits`, and `extra.<vendor.key>`.
- `has` matches whole alphanumeric terms (Kusto semantics): `action has "log"` does **not** match
  `failed_login`; use `contains` for substrings.
- `matches regex` is **case-insensitive** (documented deviation from Kusto) and supports
  alternation, classes, anchors and quantifiers via the bundled `regexlite` engine.

Example: `extra.ioc.pattern == "root_domain_cluster"` selects events caught by rotating-infra
clustering rather than an exact IOC hit.
