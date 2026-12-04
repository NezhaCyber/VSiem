module store

import internal.model
import time

const t0 = 1767225600 // 2026-01-01T00:00:00Z

fn test_open_memory_and_schema() {
	mut s := open_memory() or { panic(err) }
	defer { s.close() }
	assert s.schema_version() == schema_version
	assert (s.integrity_check() or { 'fail' }) == 'ok'
	assert s.count_events(model.EventFilter{}) == 0
	assert s.count_iocs() == 0
}

fn mk_event(offset int, src string, domain string, sev model.Severity, ioc bool) model.Event {
	return model.Event{
		timestamp:   time.unix(t0 + offset)
		profile:     'intl/auth'
		source:      'testdata/logs/sample.jsonl'
		event_type:  'auth'
		src_ip:      src
		domain:      domain
		root_domain: model.root_domain(domain)
		subnet_24:   model.subnet24(src)
		action:      'failed_login'
		severity:    sev
		ioc_matched: ioc
		ioc_verdict: if ioc { model.Verdict.malicious } else { model.Verdict.unknown }
		ioc_risk:    if ioc { f64(87.5) } else { f64(0) }
		extra:       {
			'vendor': 'test'
		}
	}
}

fn test_insert_and_query_events() {
	mut s := open_memory() or { panic(err) }
	defer { s.close() }
	events := [
		mk_event(0, '203.0.113.9', 'evil.example.com', .high, true),
		mk_event(60, '198.51.100.4', 'good.example.com', .low, false),
		mk_event(120, '203.0.113.9', 'bad.example.net', .critical, true),
	]
	assert (s.insert_events(events) or { -1 }) == 3
	assert s.count_events(model.EventFilter{}) == 3
	assert s.count_events(model.EventFilter{ ioc_only: true }) == 2

	all := s.query_events(model.EventFilter{})
	assert all.len == 3
	assert all[0].timestamp.unix() == t0 + 120 // newest first
	assert all[0].extra['vendor'] == 'test'

	by_ip := s.query_events(model.EventFilter{ src_ip: '203.0.113.9' })
	assert by_ip.len == 2

	by_min := s.query_events(model.EventFilter{ min_severity: .critical })
	assert by_min.len == 1
	assert by_min[0].severity == .critical

	by_domain := s.query_events(model.EventFilter{ domain: 'example.com' })
	assert by_domain.len == 2

	ranged := s.query_events(model.EventFilter{
		range: model.TimeRange{
			since: time.unix(t0 + 30)
			until: time.unix(t0 + 200)
		}
	})
	assert ranged.len == 2

	limited := s.query_events(model.EventFilter{ limit: 1 })
	assert limited.len == 1
}

fn test_ioc_upsert_dedupes_and_counts_sources() {
	mut s := open_memory() or { panic(err) }
	defer { s.close() }
	seen := time.unix(t0)
	ioc := model.Ioc{
		ioc_type:  .domain
		value:     'evil.example.com'
		verdict:   .malicious
		risk:      72.0
		last_seen: seen
		tags:      ['urlhaus']
	}
	// same source twice: no double counting
	(s.upsert_iocs([ioc], 'urlhaus') or { panic(err) })
	(s.upsert_iocs([ioc], 'urlhaus') or { panic(err) })
	got := s.get_ioc(.domain, 'evil.example.com') or { panic('ioc missing') }
	assert got.source_count == 1
	assert got.risk == 72.0
	assert got.hit_count == 0
	assert got.root_domain == 'example.com'
	assert got.defanged == 'evil[.]example[.]com'

	// a second source corroborates and raises risk/verdict monotonically
	mut stronger := ioc
	stronger.risk = 84.5
	stronger.verdict = .malicious
	stronger.tags = ['threatfox']
	(s.upsert_iocs([stronger], 'threatfox') or { panic(err) })
	again := s.get_ioc(.domain, 'evil.example.com') or { panic('ioc missing') }
	assert again.source_count == 2
	assert again.risk == 84.5
	assert again.tags == ['urlhaus', 'threatfox']

	// verdict can only escalate, risk can only grow
	mut weaker := ioc
	weaker.risk = 10.0
	weaker.verdict = .benign
	(s.upsert_iocs([weaker], 'noisy-feed') or { panic(err) })
	final := s.get_ioc(.domain, 'evil.example.com') or { panic('ioc missing') }
	assert final.risk == 84.5
	assert final.verdict == .malicious
	assert final.source_count == 3
	assert 'urlhaus' in final.tags
	assert 'threatfox' in final.tags

	// hits are observations, separate from feed trust
	(s.record_hit(.domain, 'evil.example.com', time.unix(t0 + 10)) or { panic(err) })
	assert (s.get_ioc(.domain, 'evil.example.com') or { panic('') }).hit_count == 1
}

fn test_ioc_search_and_ordering() {
	mut s := open_memory() or { panic(err) }
	defer { s.close() }
	iocs := [
		model.Ioc{
			ioc_type: .ipv4
			value:    '203.0.113.9'
			verdict:  .suspicious
			risk:     55.0
		},
		model.Ioc{
			ioc_type: .domain
			value:    'a.evil.example.com'
			verdict:  .malicious
			risk:     91.0
		},
		model.Ioc{
			ioc_type: .ipv4
			value:    '198.51.100.4'
			verdict:  .malicious
			risk:     79.0
		},
	]
	(s.upsert_iocs(iocs, 'test') or { panic(err) })
	by_risk := s.find_iocs(model.IocFilter{ limit: 10 })
	assert by_risk.len == 3
	assert by_risk[0].risk == 91.0
	by_type := s.find_iocs(model.IocFilter{
		ioc_type: .ipv4
		limit:    10
	})
	assert by_type.len == 2
	high := s.find_iocs(model.IocFilter{ min_risk: 80, limit: 10 })
	assert high.len == 1
	searched := s.find_iocs(model.IocFilter{ search: 'example.com', limit: 10 })
	assert searched.len == 1
}

fn test_clusters() {
	mut s := open_memory() or { panic(err) }
	defer { s.close() }
	iocs := [
		model.Ioc{
			ioc_type: .domain
			value:    'a.evil.com'
			risk:     90.0
			verdict:  .malicious
		},
		model.Ioc{
			ioc_type: .domain
			value:    'b.evil.com'
			risk:     70.0
			verdict:  .malicious
		},
		model.Ioc{
			ioc_type: .domain
			value:    'c.other.com'
			risk:     30.0
			verdict:  .suspicious
		},
	]
	(s.upsert_iocs(iocs, 'test') or { panic(err) })
	cl := s.clusters('root_domain', 10)
	assert cl.len == 2
	assert cl[0].key == 'evil.com'
	assert cl[0].hits == 2
	assert cl[0].max_risk == 90.0
	assert cl[0].ioc_count == 2
}

fn test_cooldown() {
	mut s := open_memory() or { panic(err) }
	defer { s.close() }
	now := time.unix(t0)
	assert s.cooldown_allows('rule-a|203.0.113.9', 900, now)
	assert !s.cooldown_allows('rule-a|203.0.113.9', 900, time.unix(t0 + 100))
	assert s.cooldown_allows('rule-a|203.0.113.9', 900, time.unix(t0 + 901))
	assert s.cooldown_allows('rule-b|203.0.113.9', 900, now)
	assert s.cooldown_allows('rule-a|198.51.100.4', 0, now)
}

fn test_alerts_roundtrip() {
	mut s := open_memory() or { panic(err) }
	defer { s.close() }
	alert := model.Alert{
		timestamp:  time.unix(t0)
		rule_id:    'AUTH-001'
		rule_name:  'Brute force'
		profile:    'intl/auth'
		region:     'intl'
		severity:   .critical
		kql:        'AuthLogs | where action == "failed_login"'
		src_ip:     '203.0.113.9'
		domain:     'evil.example.com'
		hit_count:  7
		summary:    '7 failed logins'
		dedupe_key: 'AUTH-001|203.0.113.9'
		iocs:       [
			model.IocSummary{
				ioc_type: .domain
				value:    'evil.example.com'
				defanged: 'evil[.]example[.]com'
				verdict:  .malicious
				risk:     88.0
				hits:     3
			},
		]
	}
	id := s.insert_alert(alert) or { panic(err) }
	assert id > 0
	got := s.query_alerts(model.AlertFilter{})
	assert got.len == 1
	assert got[0].rule_id == 'AUTH-001'
	assert got[0].iocs.len == 1
	assert got[0].iocs[0].defanged == 'evil[.]example[.]com'
	assert !got[0].dispatched
	(s.mark_alert_dispatched(id, ['slack']) or { panic(err) })
	again := s.alert_by_id(id) or { panic('alert missing') }
	assert again.dispatched
	assert again.channels == ['slack']
	crit := s.query_alerts(model.AlertFilter{ min_severity: .high })
	assert crit.len == 1
	none_found := s.query_alerts(model.AlertFilter{ rule_id: 'NOPE' })
	assert none_found.len == 0
}

fn test_source_state_and_stats() {
	mut s := open_memory() or { panic(err) }
	defer { s.close() }
	(s.record_source('urlhaus', 'feed', 'intl', 120, 'ok', '') or { panic(err) })
	(s.record_source('urlhaus', 'feed', 'intl', 130, 'ok', 'refreshed') or { panic(err) })
	states := s.source_states()
	assert states.len == 1
	assert states[0].records == 130
	assert (s.insert_events([mk_event(0, '203.0.113.9', 'evil.example.com', .high, true)]) or {
		panic(err)
	}) == 1
	(s.upsert_iocs([
		model.Ioc{
			ioc_type: .domain
			value:    'evil.example.com'
			risk:     88.0
			verdict:  .malicious
		},
	], 'urlhaus') or { panic(err) })
	st := s.stats()
	assert st.events == 1
	assert st.iocs == 1
	assert st.feeds == 1
	assert st.risk_critical == 1
	assert !st.newest_event.is_zero()
}

fn test_purge_events() {
	mut s := open_memory() or { panic(err) }
	defer { s.close() }
	(s.insert_events([
		mk_event(0, '203.0.113.9', 'old.example.com', .low, false),
		mk_event(86400 * 40, '203.0.113.9', 'new.example.com', .low, false),
	]) or { panic(err) })
	deleted := s.purge_events(time.unix(t0 + 86400)) or { panic(err) }
	assert deleted == 1
	assert s.count_events(model.EventFilter{}) == 1
}
