module model

import time

fn h() Hints {
	return Hints{
		profile: 'intl/auth'
		source:  'testdata/logs/sample.jsonl'
		now:     time.unix(1767225600) // 2026-01-01T00:00:00Z
	}
}

fn test_normalize_json_flattens_nested() {
	raw := '{"@timestamp":"2026-01-01T12:00:05Z","sourceIPAddress":"203.0.113.9","userIdentity":{"arn":"arn:aws:iam::1:user/root","principalId":"AIDA"}}'
	ev := normalize_line(raw, h())
	assert ev.src_ip == '203.0.113.9'
	assert ev.user == 'arn:aws:iam::1:user/root'
	assert ev.extra['userIdentity.principalId'] == 'AIDA'
	assert ev.timestamp.unix() == 1767268805
	assert ev.profile == 'intl/auth'
}

fn test_normalize_vendor_aliases() {
	raw := '{"time":"1767225600","clientip":"198.51.100.4","query_name":"api.dropbox.com","level":"warn","method":"POST"}'
	ev := normalize_line(raw, h())
	assert ev.src_ip == '198.51.100.4'
	assert ev.domain == 'api.dropbox.com'
	assert ev.root_domain == 'dropbox.com'
	assert ev.severity == .medium
	assert ev.action == 'POST'
}

fn test_normalize_text_line() {
	ev := normalize_line('2026-01-01 10:00:00 sshd: failed_login for root from 192.0.2.55', h())
	assert ev.src_ip == '192.0.2.55'
	assert ev.severity == .high
	assert ev.timestamp.unix() == 1767261600
	assert ev.raw.contains('failed_login')
}

fn test_normalize_never_fails_on_garbage() {
	ev := normalize_line('{{{ not json', h())
	assert ev.raw == '{{{ not json'
	assert ev.timestamp.unix() == 1767225600
	assert !ev.timestamp.is_zero()
}

fn test_root_domain() {
	assert root_domain('a.b.example.com') == 'example.com'
	assert root_domain('login.example.co.uk') == 'example.co.uk'
	assert root_domain('mail.gov.cn') == 'mail.gov.cn'
	assert root_domain('cdn.aliyun.com.cn') == 'aliyun.com.cn'
	assert root_domain('localhost') == 'localhost'
	assert root_domain('1.2.3.4') == ''
	assert root_domain('WWW.Example.COM.') == 'example.com'
}

fn test_subnet24() {
	assert subnet24('203.0.113.77') == '203.0.113.0/24'
	assert subnet24('203.0.113.77:443') == '203.0.113.0/24'
	assert subnet24('2001:db8::1') == ''
	assert subnet24('') == ''
}

fn test_url_helpers() {
	assert url_host('https://Evil.Example.COM:8443/a/b?x=1') == 'evil.example.com'
	assert url_path('https://evil.example.com/a/b?x=1') == '/a/b'
	assert url_path('https://evil.example.com') == '/'
	assert normalize_url('HTTPS://Evil.Example.COM/Path?Q=1') == 'https://evil.example.com/Path?Q=1'
}

fn test_defang_roundtrip() {
	d := defang('http://evil.example.com/a')
	assert d == 'hxxp[://]evil[.]example[.]com/a'
	assert refang(d) == 'http://evil.example.com/a'
}

fn test_normalize_ioc_value() {
	assert normalize_ioc_value(.ipv4, ' 203.0.113.9:443 ') == '203.0.113.9'
	assert normalize_ioc_value(.ipv4, '999.1.1.1') == ''
	assert normalize_ioc_value(.domain, 'Evil.Example.COM.') == 'evil.example.com'
	assert normalize_ioc_value(.sha256, 'ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789') == 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789'
	assert normalize_ioc_value(.md5, 'deadbeef') == ''
	assert normalize_ioc_value(.cve, 'cve-2026-1234') == 'CVE-2026-1234'
	assert normalize_ioc_value(.cidr, '203.0.113.9/24') == '203.0.113.9/24'
	assert normalize_ioc_value(.email, 'Bad@Example.com') == 'bad@example.com'
}

fn test_guess_ioc_type() {
	assert guess_ioc_type('203.0.113.9') == .ipv4
	assert guess_ioc_type('https://evil.example.com/x') == .url
	assert guess_ioc_type('evil.example.com') == .domain
	assert guess_ioc_type('CVE-2026-1234') == .cve
	assert guess_ioc_type('not an ioc') == .unknown
}

fn test_parse_ts_formats() {
	epoch := parse_ts('1767225600') or { panic('parse_ts failed') }
	assert epoch.unix() == 1767225600
	millis := parse_ts('1767225600000') or { panic('parse_ts failed') }
	assert millis.unix() == 1767225600
	rfc := parse_ts('2026-01-01T00:00:00Z') or { panic('parse_ts failed') }
	assert rfc.unix() == 1767225600
	plain := parse_ts('2026-01-01 00:00:00') or { panic('parse_ts failed') }
	assert plain.unix() == 1767225600
	assert parse_ts('nonsense') == none
	assert parse_ts('') == none
}

fn test_field_accessor() {
	assert fmt_utc(time.unix(1767225600)) == '2026-01-01 00:00:00'
	ev := Event{
		timestamp:   time.unix(1767225600)
		profile:     'cn/dns'
		source:      's3://logs/dns.jsonl.gz'
		src_ip:      '198.51.100.7'
		severity:    .high
		ioc_matched: true
		ioc_verdict: .malicious
		ioc_risk:    82.5
		extra:       {
			'userIdentity.principalId': 'AIDA'
		}
	}
	assert ev.field('src_ip') or { '' } == '198.51.100.7'
	assert ev.field('SRC_IP') or { '' } == '198.51.100.7'
	assert ev.field('timestamp') or { '' } == '2026-01-01T00:00:00.000Z'
	assert ev.field('severity') or { '' } == 'high'
	assert ev.field('ioc.matched') or { '' } == 'true'
	assert ev.field('ioc.verdict') or { '' } == 'malicious'
	assert ev.field('ioc.risk') or { '' } == '82.50'
	assert ev.field('extra.userIdentity.principalId') or { '' } == 'AIDA'
	assert ev.field('userIdentity.principalId') or { '' } == 'AIDA'
	assert ev.field('nope') == none
}

fn test_severity_helpers() {
	assert severity_from('CRIT') == .critical
	assert severity_from('warning') == .medium
	assert severity_from('whatever') == .info
	assert severity_max(.low, .high) == .high
	assert Severity.high.at_least(Severity.medium)
	assert !Severity.low.at_least(Severity.high)
	assert Severity.critical.label() == 'critical'
	assert Severity.critical.rank() > Severity.info.rank()
}

fn test_canonical_derives_from_url() {
	ev := Event{
		url:   'https://Evil.Example.COM/p/x?q=1'
		extra: {}
	}.canonical()
	assert ev.domain == 'evil.example.com'
	assert ev.root_domain == 'example.com'
	assert ev.url_path == '/p/x'
	assert !ev.timestamp.is_zero()
}

fn test_infer_severity() {
	assert infer_severity('bulk_download', 'cloudtrail', '') == .info
	assert infer_severity('access_denied', 'cloudtrail', '') == .high
	assert infer_severity('', '', 'detected ransomware note') == .critical
}
