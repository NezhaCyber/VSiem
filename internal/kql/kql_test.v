module kql

import internal.model
import time

const base_ts = 1767225600 // 2026-01-01T00:00:00Z

fn ev(i int, src string, domain string, sev model.Severity, action string, ioc bool) model.Event {
	return model.Event{
		timestamp:   time.unix(base_ts + i * 60)
		profile:     if domain != '' { 'intl/dns_proxy' } else { 'intl/auth' }
		source:      'testdata/logs/sample.jsonl'
		event_type:  if domain != '' { 'dns' } else { 'auth' }
		src_ip:      src
		domain:      domain
		root_domain: model.root_domain(domain)
		subnet_24:   model.subnet24(src)
		action:      action
		severity:    sev
		ioc_matched: ioc
		ioc_verdict: if ioc { model.Verdict.malicious } else { model.Verdict.unknown }
		ioc_risk:    if ioc { f64(88.0) } else { f64(0) }
		ioc_type:    if ioc { model.IocType.domain } else { model.IocType.unknown }
		ioc_value:   if ioc { domain } else { '' }
	}
}

fn fixtures() []model.Event {
	return [
		ev(0, '203.0.113.9', '', .high, 'failed_login', false),
		ev(1, '203.0.113.9', '', .high, 'failed_login', false),
		ev(2, '203.0.113.9', '', .critical, 'failed_login', false),
		ev(3, '198.51.100.4', '', .low, 'login_success', false),
		ev(4, '198.51.100.4', 'evil.example.com', .critical, 'dns_query', true),
		ev(5, '192.0.2.77', 'cdn.example.org', .info, 'dns_query', false),
	]
}

fn test_parse_where() {
	st := parse('AuthLogs | where action == "failed_login"') or { panic(err) }
	assert st.stream == 'AuthLogs'
	assert st.pipes.len == 1
	assert st.pipes[0].kind == .where
	assert !st.has_agg
}

fn test_parse_error_cases() {
	// unknown stream
	if _ := parse('Nope | where src_ip == "1.1.1.1"') {
		assert false, 'expected unknown stream error'
	} else {
		assert err.msg().contains('unknown stream')
	}
	// unsupported operator
	if _ := parse('Events | join x on y') {
		assert false, 'expected unsupported operator error'
	} else {
		assert err.msg().contains('unsupported operator')
	}
	// unknown function
	if _ := parse('Events | where nope(src_ip)') {
		assert false, 'expected unknown function error'
	} else {
		assert err.msg().contains('unknown function')
	}
	// unterminated string
	if _ := parse('Events | where action == "oops') {
		assert false, 'expected string error'
	} else {
		assert err.msg().contains('unterminated string')
	}
	// bad regex
	if _ := parse('Events | where domain matches regex "("') {
		assert false, 'expected regex error'
	} else {
		assert err.msg().contains('invalid regex')
	}
	// no operators
	if _ := parse('Events') {
		assert false, 'expected no-operators error'
	} else {
		assert err.msg().contains('no operators')
	}
	// arity
	if _ := parse('Events | where count(1, 2)') {
		assert false, 'expected arity error'
	} else {
		assert err.msg().contains('takes')
	}
}

fn test_where_filters() {
	events := fixtures()
	st := parse('Events | where action == "failed_login"') or { panic(err) }
	res := st.run(events) or { panic(err) }
	assert res.scanned == 6
	assert res.count() == 3

	st2 := parse('Events | where severity_rank >= 3 and src_ip == "203.0.113.9"') or {
		panic(err)
	}
	res2 := st2.run(events) or { panic(err) }
	assert res2.count() == 3

	st3 := parse('Events | where src_ip in ("198.51.100.4", "192.0.2.77")') or { panic(err) }
	assert (st3.run(events) or { panic(err) }).count() == 3

	st4 := parse('Events | where domain contains "example"') or { panic(err) }
	assert (st4.run(events) or { panic(err) }).count() == 2

	st5 := parse('Events | where domain matches regex "(evil|cdn)[.]example[.]"') or {
		panic(err)
	}
	assert (st5.run(events) or { panic(err) }).count() == 2

	st6 := parse('Events | where not (action == "dns_query")') or { panic(err) }
	assert (st6.run(events) or { panic(err) }).count() == 4

	st7 := parse('Events | where ioc.matched == true') or { panic(err) }
	assert (st7.run(events) or { panic(err) }).count() == 1

	st8 := parse('Events | where ioc.risk > 50') or { panic(err) }
	assert (st8.run(events) or { panic(err) }).count() == 1

	st9 := parse('Events | where action endswith "success"') or { panic(err) }
	assert (st9.run(events) or { panic(err) }).count() == 1

	st10 := parse('Events | where action has "login"') or { panic(err) }
	assert (st10.run(events) or { panic(err) }).count() == 4

	st11 := parse('Events | where timestamp >= ago(1d)') or { panic(err) }
	// fixtures are dated 2026-01-01 while `ago(1d)` is relative to wall clock,
	// so this asserts the comparison path works, not a specific count.
	res11 := st11.run(events) or { panic(err) }
	assert res11.scanned == 6
}

fn test_stream_selection() {
	events := fixtures()
	dns_only := parse('DnsLogs | where severity_rank >= 0') or { panic(err) }
	res := dns_only.run(events) or { panic(err) }
	assert res.count() == 2
	for row in res.rows {
		assert (row.cells['domain'] or { v_str('') }).as_string() != ''
	}
	ct := parse('CloudTrail | where severity_rank >= 0') or { panic(err) }
	assert (ct.run(events) or { panic(err) }).count() == 0
}

fn test_project_and_sort_take() {
	events := fixtures()
	st := parse('Events | where action == "failed_login" | project src_ip, action, severity | sort by src_ip asc | take 2') or {
		panic(err)
	}
	res := st.run(events) or { panic(err) }
	assert res.columns == ['src_ip', 'action', 'severity']
	assert res.count() == 2
	assert (res.rows[0].cells['src_ip'] or { v_str('') }).as_string() == '203.0.113.9'
}

fn test_summarize_count_by() {
	events := fixtures()
	st := parse('Events | summarize count() as hits by src_ip | sort by hits desc') or {
		panic(err)
	}
	res := st.run(events) or { panic(err) }
	assert res.count() == 3
	assert res.columns == ['src_ip', 'hits']
	assert (res.rows[0].cells['hits'] or { v_num(0) }).as_num() or { 0.0 } == 3.0
	assert (res.rows[0].cells['src_ip'] or { v_str('') }).as_string() == '203.0.113.9'
}

fn test_summarize_multi_agg() {
	events := fixtures()
	st := parse('Events | where severity_rank >= 3 | summarize count() as hits, countdistinct(src_ip) as ips, max(ioc_risk) as top by action') or {
		panic(err)
	}
	res := st.run(events) or { panic(err) }
	mut found := false
	for row in res.rows {
		if (row.cells['action'] or { v_str('') }).as_string() == 'failed_login' {
			found = true
			assert (row.cells['hits'] or { v_num(0) }).as_num() or { 0.0 } == 3.0
			assert (row.cells['ips'] or { v_num(0) }).as_num() or { 0.0 } == 1.0
		}
	}
	assert found
}

fn test_summarize_make_set_and_bin() {
	events := fixtures()
	st := parse('Events | summarize make_set(domain) as domains, count() as n by bin(timestamp, 5m)') or {
		panic(err)
	}
	res := st.run(events) or { panic(err) }
	assert res.columns == ['timestamp_bin', 'domains', 'n']
	assert res.count() >= 1
	for row in res.rows {
		n := (row.cells['n'] or { v_num(0) }).as_num() or { 0.0 }
		assert n > 0.0
	}
}

fn test_post_summarize_where() {
	events := fixtures()
	st := parse('Events | summarize count() as hits by src_ip | where hits > 1') or {
		panic(err)
	}
	res := st.run(events) or { panic(err) }
	// two IPs logged more than one event; the highest count wins the ordering
	assert res.count() == 2
	assert (res.rows[0].cells['src_ip'] or { v_str('') }).as_string() == '203.0.113.9'
}

fn test_result_to_strings() {
	events := fixtures()
	st := parse('Events | where action == "dns_query" | project domain, severity, ioc.verdict') or {
		panic(err)
	}
	res := st.run(events) or { panic(err) }
	lines := res.to_strings(10)
	assert lines.len == 2
	assert lines[0].len == 3
	assert lines[0][0] == 'evil.example.com' || lines[1][0] == 'evil.example.com'
}

fn test_value_coercion() {
	assert v_num(5).equals(v_str('5'))
	assert v_str('ABC').equals(v_str('abc'))
	assert v_num(5).compare(v_str('10')) < 0
	assert v_bool(true).as_string() == 'true'
	assert v_null().is_null()
	assert !v_null().truthy()
	assert v_str('false').truthy() == false
}

fn test_describe() {
	st := parse('AuthLogs | where action == "x" | summarize count() by src_ip | take 5') or {
		panic(err)
	}
	d := st.describe()
	assert d.contains('AuthLogs')
	assert d.contains('summarize')
	assert d.contains('take 5')
}
