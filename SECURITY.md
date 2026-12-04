# Security policy

VSiem handles attacker-controlled telemetry and is a defender's tool; treat its inputs as hostile.

## Reporting

Open a private security advisory (GitHub) or email the maintainer listed in `v.mod`. Do not file
public issues for memory-safety or auth-bypass findings.

## Invariants this project maintains

- No secret is ever written to config, logs, errors or evidence: config stores `${ENV}` names,
  payloads read values at send time, and user-visible URLs go through `redact_url`.
- Detection rules are compiled and validated before they can run; unparsable rules are load
  errors, not silent no-ops.
- IOC evidence is defanged in every alert and export column by default.
- SQL is parameter-bound except for static fragments; user input is never interpolated.
- Regex matching runs under a step budget to bound backtracking on hostile fields.
- Alerts are at-least-once; a skipped channel is reported as skipped, never as delivered.

## Known limitations

- One daemon per SQLite database file; multiple writers are unsupported.
- Provider payload schemas are parsed defensively; unknown shapes yield "no signal", never a
  guessed verdict.
