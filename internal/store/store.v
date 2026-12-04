// VSiem storage: a single embedded SQLite database in WAL mode.
//
// Why SQLite and not a cluster: a SIEM that needs an Elasticsearch fleet before
// it can block an IP during a P0 is the reason responders build parallel
// spreadsheets. WAL gives concurrent readers (the TUI) while the ingest worker
// writes, `ON CONFLICT ... DO UPDATE` gives idempotent IOC dedupe for free, and
// the whole database still fits in one file that can be triaged offline.
module store

import db.sqlite
import json2
import os
import time

pub const schema_version = 1

pub struct Store {
pub mut:
	path string
mut:
	db sqlite.DB
}

// open connects, applies pragmas and runs migrations.
pub fn open(path string) !Store {
	dir := os.dir(path)
	if dir != '' && dir != '.' {
		os.mkdir_all(dir) or {
			if !os.exists(dir) {
				return error('cannot create db dir ${dir}: ${err}')
			}
		}
	}
	db := sqlite.connect(path)!
	mut s := Store{
		path: path
		db:   db
	}
	s.pragmas()!
	s.migrate()!
	return s
}

// open_memory is used by tests and `vsiem demo`; WAL is not applicable to
// :memory: but the schema and SQL are identical.
pub fn open_memory() !Store {
	db := sqlite.connect(':memory:')!
	mut s := Store{
		path: ':memory:'
		db:   db
	}
	s.pragmas()!
	s.migrate()!
	return s
}

fn (mut s Store) pragmas() ! {
	// WAL lets the TUI read while ingestion writes. busy_timeout makes the
	// occasional writer/checkpoint contention a wait, not an error.
	s.db.exec('PRAGMA journal_mode=WAL')!
	s.db.exec('PRAGMA synchronous=NORMAL')!
	s.db.exec('PRAGMA busy_timeout=5000')!
	s.db.exec('PRAGMA foreign_keys=ON')!
	s.db.exec('PRAGMA wal_autocheckpoint=1000')!
}

pub fn (mut s Store) close() {
	s.db.close() or {}
}

fn (mut s Store) migrate() ! {
	s.db.exec('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')!
	s.db.exec("INSERT INTO meta (key, value) VALUES ('schema_version', '${schema_version}')
		ON CONFLICT(key) DO NOTHING")!

	s.db.exec('CREATE TABLE IF NOT EXISTS events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts_unix INTEGER NOT NULL,
		profile TEXT NOT NULL,
		source TEXT NOT NULL,
		event_type TEXT NOT NULL,
		src_ip TEXT NOT NULL,
		dst_ip TEXT NOT NULL,
		domain TEXT NOT NULL,
		url TEXT NOT NULL,
		user TEXT NOT NULL,
		process TEXT NOT NULL,
		action TEXT NOT NULL,
		severity INTEGER NOT NULL,
		raw TEXT NOT NULL,
		root_domain TEXT NOT NULL,
		subnet_24 TEXT NOT NULL,
		url_path TEXT NOT NULL,
		ioc_matched INTEGER NOT NULL,
		ioc_verdict INTEGER NOT NULL,
		ioc_type INTEGER NOT NULL,
		ioc_value TEXT NOT NULL,
		ioc_risk REAL NOT NULL,
		ioc_source_count INTEGER NOT NULL,
		ioc_root_hits INTEGER NOT NULL,
		ioc_subnet_hits INTEGER NOT NULL,
		extra TEXT NOT NULL
	)')!
	// Indexes mirror the filters the TUI and KQL actually use. Every one of
	// these exists because an operator waits on it otherwise.
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_unix DESC)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_events_domain ON events(domain)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_events_root ON events(root_domain)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_events_subnet ON events(subnet_24)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_events_ioc ON events(ioc_matched)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_events_profile ON events(profile)')!

	s.db.exec('CREATE TABLE IF NOT EXISTS iocs (
		ioc_type INTEGER NOT NULL,
		value TEXT NOT NULL,
		defanged TEXT NOT NULL,
		root_domain TEXT NOT NULL,
		subnet_24 TEXT NOT NULL,
		url_path TEXT NOT NULL,
		verdict INTEGER NOT NULL,
		risk REAL NOT NULL,
		confidence REAL NOT NULL,
		hit_count INTEGER NOT NULL,
		source_count INTEGER NOT NULL,
		first_seen INTEGER NOT NULL,
		last_seen INTEGER NOT NULL,
		tags TEXT NOT NULL,
		note TEXT NOT NULL,
		PRIMARY KEY (ioc_type, value)
	)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_iocs_risk ON iocs(risk DESC)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_iocs_root ON iocs(root_domain)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_iocs_subnet ON iocs(subnet_24)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_iocs_path ON iocs(url_path)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_iocs_verdict ON iocs(verdict)')!

	// ioc_sources is the corroboration ledger: source_count is derived from it,
	// so re-importing the same feed never inflates confidence.
	s.db.exec('CREATE TABLE IF NOT EXISTS ioc_sources (
		ioc_type INTEGER NOT NULL,
		value TEXT NOT NULL,
		source TEXT NOT NULL,
		first_seen INTEGER NOT NULL,
		last_seen INTEGER NOT NULL,
		PRIMARY KEY (ioc_type, value, source)
	)')!

	s.db.exec('CREATE TABLE IF NOT EXISTS source_state (
		name TEXT PRIMARY KEY,
		kind TEXT NOT NULL,
		region TEXT NOT NULL,
		last_sync INTEGER NOT NULL,
		records INTEGER NOT NULL,
		status TEXT NOT NULL,
		detail TEXT NOT NULL
	)')!

	s.db.exec('CREATE TABLE IF NOT EXISTS alerts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts_unix INTEGER NOT NULL,
		rule_id TEXT NOT NULL,
		rule_name TEXT NOT NULL,
		profile TEXT NOT NULL,
		region TEXT NOT NULL,
		severity INTEGER NOT NULL,
		kql TEXT NOT NULL,
		src_ip TEXT NOT NULL,
		domain TEXT NOT NULL,
		hit_count INTEGER NOT NULL,
		summary TEXT NOT NULL,
		dedupe_key TEXT NOT NULL,
		dispatched INTEGER NOT NULL,
		channels TEXT NOT NULL,
		iocs TEXT NOT NULL
	)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts_unix DESC)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id)')!
	s.db.exec('CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts(dedupe_key)')!

	s.db.exec('CREATE TABLE IF NOT EXISTS cooldowns (
		key TEXT PRIMARY KEY,
		last_fired INTEGER NOT NULL,
		count INTEGER NOT NULL
	)')!
}

pub fn (mut s Store) schema_version() int {
	rows := s.db.exec("SELECT value FROM meta WHERE key = 'schema_version'") or { return 0 }
	if rows.len == 0 {
		return 0
	}
	return rows[0].val(0).int()
}

// integrity_check backs `vsiem doctor`.
pub fn (mut s Store) integrity_check() !string {
	rows := s.db.exec('PRAGMA integrity_check')!
	if rows.len == 0 {
		return 'unknown'
	}
	return rows[0].val(0)
}

pub fn (mut s Store) db_size() i64 {
	if s.path == ':memory:' {
		return 0
	}
	return os.file_size(s.path)
}

pub fn (mut s Store) vacuum() ! {
	s.db.exec('PRAGMA wal_checkpoint(TRUNCATE)')!
	s.db.exec('VACUUM')!
}

// ---------------------------------------------------------------- helpers

fn esc(s string) string {
	// Only used for LIKE patterns built server-side, never for values.
	return s.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
}

fn json_extra(m map[string]string) string {
	if m.len == 0 {
		return '{}'
	}
	return json2.encode(m)
}

fn parse_extra(s string) map[string]string {
	if s == '' || s == '{}' {
		return map[string]string{}
	}
	return json2.decode[map[string]string](s) or { map[string]string{} }
}

fn ts_from_unix(u i64) time.Time {
	return time.unix(u)
}

fn enc_tags(tags []string) string {
	return tags.join(',')
}

fn dec_tags(s string) []string {
	if s == '' {
		return []
	}
	return s.split(',')
}
