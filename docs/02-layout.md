# Layout: Vlang structure vs C-style, and why

## The question

V has no enforced project layout. Two candidates were on the table:

1. **V-standard flat modules** — `core/ store/ ioc/ kql/` at the repository root, imported as
   `import core`.
2. **C-style grouped layout** — `cmd/vsiem/`, `internal/…`, imported as `import internal.core`.

Both compile to identical binaries; V resolves a module directory relative to the importing
file's ancestors up to `v.mod`, so `cmd/vsiem` can import either shape.

## What was measured (not assumed)

Probe in a scratch project:

```
flat:      core/core.v            -> import core            (works)
grouped:   internal/core/core.v   -> import internal.core    (works)
           internal/core/core.v   -> import core             (fails: vlib/config collision)
```

The last line is the decisive detail: a bare `import config` from a grouped module resolves to
**vlib's** `config` module, silently shadowing our own. With grouped layout every import must be
fully qualified, which is compiler-enforced rather than stylistic.

## Decision

**C-style grouped layout.**

```
VSiem/
├── cmd/vsiem/            # one binary, subcommand files
├── internal/             # engine modules, imported as internal.<name>
├── config/               # config.yaml + profiles/<region>/*.yaml (data, not code)
├── testdata/             # fixtures used by tests and the demo
├── docs/
├── scripts/ (bootstrap via Makefile)
└── v.mod
```

Rationale:

- **Namespace clarity at the call site.** `internal.store.Open` / `internal.rules.load_active`
  makes provenance obvious in review and prevents the `config` collision found above.
- **Root stays readable.** Ten engine modules live under one roof instead of ten peer
  directories next to `README.md`, `LICENSE`, `Makefile`, Dockerfile and docs.
- **Familiar to blue-team engineers** who read Go codebases: `cmd/` + `internal/` needs no
  explanation.
- **V-idiomatic where it matters.** Each directory is a real V module with `module <name>`;
  there is no wrapper package, no generated glue, no `init()` magic.

## What would make us switch

If V gains a first-class workspace/module-root feature, or if `internal/` depth causes
import-cycle friction in a future plugin system, the flat layout becomes preferable. The
migration is mechanical (move directories, rewrite import prefixes) and is left documented
rather than half-done.

## Non-decisions

- We do **not** use `vweb`/`veb`: the product surface is the terminal.
- We do **not** vendor dependencies: stdlib only, by design, for a single static binary.
- Rules and config are **data**, kept outside `internal/` so operators can edit them without
  touching a compiler.
