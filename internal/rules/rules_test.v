module rules

import internal.config
import internal.model
import internal.store
import os
import time

const t0 = 1767225600

fn repo_root() string {
	return os.dir(os.dir(os.dir(os.abs_path(@FILE))))
}

fn base_dataset_config() config.Config {
	mut cfg := config.defaults()
	cfg.detection.profiles_dir = os.join_path(repo_root(), 'config', 'profiles')
	cfg.detection.active_profiles = [
		'intl/auth',
		'intl/dns_proxy',
		'intl/cloudtrail',
		'intl/agent_telemetry',
		'cn/auth',
		'cn/dns_proxy',
		'cn/cloudtrail',
		'cn/agent_telemetry',
	]
	return cfg
}

fn auth_event(i int, user string, src string, action string) model.Event {
	return model.Event{
		timestamp:  time.unix(t0 + i * 10)
		profile:    'intl/auth'
		source:     'testdata/logs/auth.jsonl'
		event_type: 'auth'
		user:       user
		src_ip:     src
		action:     action
		severity:   .high
		raw:        '${action} for ${user} from ${src}'
		extra:      {}
	}.canonical()
}

fn test_all_profiles_validate() {
	cfg := base_dataset_config()
	report := validate_only(cfg)
	assert report.errors.len == 0, report.errors.join('; ')
	assert report.profiles == 8, 'expected 8 profiles, got ${report.profiles}'
	assert report.rules >= 30
}

fn test_load_active_compiles_every_rule() {
	cfg := base_dataset_config()
	ds := load_active(cfg) or { panic(err) }
	assert ds.profiles.len == 8
	assert ds.rules.len >= 30
	mut ids := map[string]bool{}
	for r in ds.rules {
		assert !ids[r.rule.id], 'duplicate id ${r.rule.id}'
		ids[r.rule.id] = true
		assert r.statement.stream != ''
		assert r.severity.rank() >= 0
	}
}

fn test_auth_bruteforce_alert_fires() {
	cfg := base_dataset_config()
	ds := load_active(cfg) or { panic(err) }
	mut st := store.open_memory() or { panic(err) }
	defer { st.close() }
	mut events := []model.Event{}
	for i in 0 .. 6 {
		events << auth_event(i, 'alice', '203.0.113.9', 'failed_login')
	}
	events << auth_event(7, 'bob', '198.51.100.4', 'login_success')
	alerts := alerts_for(ds, events, .low, 900, mut st, time.unix(t0 + 3600))
	mut found := false
	for a in alerts {
		if a.rule_id == 'AUTH-001' {
			found = true
			assert a.severity.rank() >= model.Severity.high.rank()
			assert a.src_ip == '203.0.113.9'
			assert a.hit_count >= 1
			assert a.summary.contains('Brute force')
			assert a.dedupe_key.contains('AUTH-001')
			assert a.profile == 'intl/auth'
		}
	}
	assert found, 'AUTH-001 did not fire'
}

fn test_cooldown_suppresses_repeat_alerts() {
	cfg := base_dataset_config()
	ds := load_active(cfg) or { panic(err) }
	mut st := store.open_memory() or { panic(err) }
	defer { st.close() }
	mut events := []model.Event{}
	for i in 0 .. 6 {
		events << auth_event(i, 'alice', '203.0.113.9', 'failed_login')
	}
	first := alerts_for(ds, events, .low, 900, mut st, time.unix(t0))
	assert first.len > 0
	second := alerts_for(ds, events, .low, 900, mut st, time.unix(t0 + 60))
	assert second.len == 0, 'cooldown should suppress the repeat'
	third := alerts_for(ds, events, .low, 900, mut st, time.unix(t0 + 901))
	assert third.len > 0
}

fn test_severity_floor_filters() {
	cfg := base_dataset_config()
	ds := load_active(cfg) or { panic(err) }
	mut st := store.open_memory() or { panic(err) }
	defer { st.close() }
	mut events := []model.Event{}
	for i in 0 .. 6 {
		events << auth_event(i, 'alice', '203.0.113.9', 'failed_login')
	}
	alerts := alerts_for(ds, events, .critical, 900, mut st, time.unix(t0))
	for a in alerts {
		assert a.severity == .critical
	}
}

fn test_dns_rule_does_not_fire_on_auth_events() {
	cfg := base_dataset_config()
	ds := load_active(cfg) or { panic(err) }
	mut st := store.open_memory() or { panic(err) }
	defer { st.close() }
	mut events := []model.Event{}
	for i in 0 .. 6 {
		events << auth_event(i, 'alice', '203.0.113.9', 'failed_login')
	}
	alerts := alerts_for(ds, events, .low, 900, mut st, time.unix(t0))
	for a in alerts {
		assert !a.rule_id.starts_with('DNS-'), 'DNS rule fired on auth telemetry: ${a.rule_id}'
		assert !a.rule_id.starts_with('CN-DNS-')
	}
}

fn test_invalid_kql_profile_rejected() {
	dir := os.join_path(os.temp_dir(), 'vsiem_rules_bad')
	os.mkdir_all(dir) or { panic(err) }
	path := os.join_path(dir, 'bad.yaml')
	os.write_file(path, 'profile: intl/bad\nregion: intl\nrules:\n  - id: BAD-001\n    name: bad\n    severity: high\n    kql: |\n      AuthLogs | where\n') or {
		panic(err)
	}
	p := load_profile(path) or { panic(err) }
	if _ := compile(p, 900) {
		assert false, 'expected compile failure'
	} else {
		assert err.msg().contains('BAD-001')
	}
	os.rm(path) or {}
}

fn test_duplicate_rule_ids_rejected() {
	dir := os.join_path(os.temp_dir(), 'vsiem_rules_dupe')
	os.mkdir_all(dir) or { panic(err) }
	for name in ['a', 'b'] {
		os.write_file(os.join_path(dir, '${name}.yaml'), 'profile: intl/${name}\nregion: intl\nrules:\n  - id: DUP-001\n    name: dup\n    severity: low\n    kql: |\n      AuthLogs | where src_ip == "1.2.3.4"\n') or {
			panic(err)
		}
	}
	mut cfg := config.defaults()
	cfg.detection.profiles_dir = dir
	cfg.detection.active_profiles = ['a', 'b']
	if _ := load_active(cfg) {
		assert false, 'expected duplicate id error'
	} else {
		assert err.msg().contains('duplicate rule id DUP-001')
	}
	os.rmdir_all(dir) or {}
}
