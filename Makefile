# VSiem — Makefile. Every target is a one-liner so it maps 1:1 to CI.
# `make` with no args builds the binary.
#
# The local V toolchain lives in .toolchain/v (see `make bootstrap`); if `v` is
# already on PATH it is used instead. Override with `make V=/usr/local/bin/v`.

# Prefer the pinned toolchain in .toolchain/v so builds are reproducible; fall
# back to a `v` on PATH.
V       ?= $(shell test -x .toolchain/v/v && echo .toolchain/v/v || command -v v 2>/dev/null || echo v)
BIN     ?= bin/vsiem
CONFIG  ?= config/config.yaml
TESTDATA?= testdata
VFLAGS  ?=

.PHONY: all help bootstrap build build-release install test fmt vet check clean \
        demo init ingest query tui export rules netcheck doctor version docs-serve

all: build

help:
	@echo "VSiem targets:"
	@echo "  bootstrap       clone + build the pinned V toolchain into .toolchain/v"
	@echo "  build           compile bin/vsiem (debug-ish, keeps symbols)"
	@echo "  build-release   compile bin/vsiem with -prod -cflags -O2"
	@echo "  install         copy bin/vsiem to /usr/local/bin/vsiem"
	@echo "  test            run the full test suite"
	@echo "  fmt / vet       format / vet the tree"
	@echo "  check           fmt -verify + vet + test (what CI runs)"
	@echo "  demo            seed .vsiem with sample data and dump a TUI frame"
	@echo "  init / ingest / query / tui / export / rules / netcheck / doctor"

bootstrap:
	@test -d .toolchain/v || git clone --depth 1 https://github.com/vlang/v .toolchain/v
	@$(MAKE) -C .toolchain/v
	@.toolchain/v/v version

build:
	@mkdir -p bin
	$(V) $(VFLAGS) -o $(BIN) cmd/vsiem

build-release:
	@mkdir -p bin
	$(V) $(VFLAGS) -prod -cflags -O2 -o $(BIN) cmd/vsiem

install: build-release
	install -m 0755 $(BIN) /usr/local/bin/vsiem

test:
	$(V) $(VFLAGS) test internal/
	$(V) $(VFLAGS) test cmd/

fmt:
	$(V) fmt -w cmd/ internal/

vet:
	$(V) vet cmd/ internal/

check:
	$(V) fmt -verify cmd/ internal/
	$(V) vet cmd/ internal/
	$(V) test internal/
	$(V) test cmd/

# Demo runs against its own generated config so `make demo` never overwrites the
# curated sample in config/config.yaml.
DEMO_CONFIG ?= .vsiem/demo.yaml

demo: build
	@mkdir -p .vsiem
	@rm -f .vsiem/demo.db .vsiem/demo.db-wal .vsiem/demo.db-shm
	./$(BIN) --config $(DEMO_CONFIG) --db .vsiem/demo.db init --local --force
	./$(BIN) --config $(DEMO_CONFIG) --db .vsiem/demo.db ioc import --file $(TESTDATA)/feeds/threatfox_sample.json --source demo-intel
	./$(BIN) --config $(DEMO_CONFIG) --db .vsiem/demo.db ingest --source dir://$(TESTDATA)/logs
	./$(BIN) --config $(DEMO_CONFIG) --db .vsiem/demo.db rules test
	./$(BIN) --config $(DEMO_CONFIG) --db .vsiem/demo.db tui --dump --width 120 --height 16
	@echo 'demo: state in .vsiem/demo.db, config .vsiem/demo.yaml; repo config untouched'

init:
	./$(BIN) --config $(CONFIG) init --local

ingest:
	./$(BIN) --config $(CONFIG) ingest --source dir://$(TESTDATA)/logs

query:
	./$(BIN) --config $(CONFIG) query '$$(KQL)'

tui:
	./$(BIN) --config $(CONFIG) tui

export:
	./$(BIN) --config $(CONFIG) export --since 24h --format csv --out exports/iocs.csv

rules:
	./$(BIN) --config $(CONFIG) rules list

netcheck:
	./$(BIN) --config $(CONFIG) netcheck

doctor:
	./$(BIN) --config $(CONFIG) doctor

clean:
	rm -rf bin .vsiem
