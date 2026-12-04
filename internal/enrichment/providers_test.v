// Provider contract tests: keys gate skips, vendor payloads map to verdicts, and
// a provider failure never poisons the other signals. All HTTP is replayed.
module enrichment

import internal.config
import internal.model
import internal.netx
import json2

struct FakeRoute {
	status int
	body   string
}

struct FakeTransport {
	routes map[string]FakeRoute
}

fn (f &FakeTransport) get(url string, headers map[string]string) !netx.HttpResponse {
	_ = headers
	return f.lookup(url)
}

fn (f &FakeTransport) post(url string, body string, headers map[string]string) !netx.HttpResponse {
	_ = body
	_ = headers
	return f.lookup(url)
}

fn (f &FakeTransport) lookup(url string) !netx.HttpResponse {
	if url in f.routes {
		r := f.routes[url]
		return netx.HttpResponse{
			status:     r.status
			body:       r.body
			elapsed_ms: 1
		}
	}
	mut best := ''
	for k, _ in f.routes {
		if url.starts_with(k) && k.len > best.len {
			best = k
		}
	}
	if best != '' {
		r := f.routes[best]
		return netx.HttpResponse{
			status:     r.status
			body:       r.body
			elapsed_ms: 1
		}
	}
	return error('no fake route for ${url}')
}

fn ip_target() model.Ioc {
	return model.Ioc{
		ioc_type: .ipv4
		value:    '203.0.113.9'
	}
}

fn domain_target() model.Ioc {
	return model.Ioc{
		ioc_type: .domain
		value:    'evil.example.com'
	}
}

fn test_shodan_internetdb() {
	fake := FakeTransport{
		routes: {
			'https://internetdb.shodan.io/203.0.113.9': FakeRoute{
				status: 200
				body:   '{"ip":"203.0.113.9","ports":[22,443],"hostnames":["edge.example.com"],"cpes":["cpe:/a:x"],"vulns":["CVE-2026-1111"],"tags":["cdn"]}'
			}
		}
	}
	sig := ShodanInternetDbProvider{}.lookup(fake, ProviderContext{
		target: ip_target()
	}) or { panic(err) }
	assert sig.skipped == false
	assert sig.verdict == .suspicious
	assert sig.confidence > 0.5
	assert sig.summary.contains('1 CVE')
	assert 'CVE-2026-1111' in sig.tags
	assert 'port:22' in sig.tags
}

fn test_shodan_clean_ip() {
	fake := FakeTransport{
		routes: {
			'https://internetdb.shodan.io/203.0.113.9': FakeRoute{
				status: 200
				body:   '{"ip":"203.0.113.9","ports":[],"hostnames":[],"vulns":[],"tags":[]}'
			}
		}
	}
	sig := ShodanInternetDbProvider{}.lookup(fake, ProviderContext{
		target: ip_target()
	}) or { panic(err) }
	assert sig.verdict == .unknown
	assert sig.skipped == false
}

fn test_missing_key_is_skip_not_error() {
	fake := FakeTransport{}
	sig := VirusTotalProvider{
		key_env: 'VT_API_KEY'
	}.lookup(fake, ProviderContext{
		target: domain_target()
		env:    {}
	}) or { panic(err) }
	assert sig.skipped
	assert sig.skip_reason.contains('VT_API_KEY')
	assert sig.verdict == .unknown
}

fn test_virustotal_malicious() {
	fake := FakeTransport{
		routes: {
			'https://www.virustotal.com/api/v3/domains/evil.example.com': FakeRoute{
				status: 200
				body:   '{"data":{"id":"x","type":"domain","attributes":{"last_analysis_stats":{"malicious":12,"suspicious":2,"harmless":40,"undetected":10},"reputation":-42}}}'
			}
		}
	}
	sig := VirusTotalProvider{
		key_env: 'VT_API_KEY'
	}.lookup(fake, ProviderContext{
		target: domain_target()
		env:    {
			'VT_API_KEY': 'fake-key'
		}
	}) or { panic(err) }
	assert sig.verdict == .malicious
	assert sig.confidence >= 0.8
	assert sig.summary.contains('12 malicious')
	assert 'vt_reputation:-42' in sig.tags
}

fn test_virustotal_not_found() {
	fake := FakeTransport{
		routes: {
			'https://www.virustotal.com/api/v3/domains/evil.example.com': FakeRoute{
				status: 404
				body:   '{}'
			}
		}
	}
	sig := VirusTotalProvider{
		key_env: 'VT_API_KEY'
	}.lookup(fake, ProviderContext{
		target: domain_target()
		env:    {
			'VT_API_KEY': 'k'
		}
	}) or { panic(err) }
	assert sig.verdict == .unknown
	assert sig.summary.contains('not present')
}

fn test_abuseipdb_scores() {
	high := FakeTransport{
		routes: {
			'https://api.abuseipdb.com/api/v2/check': FakeRoute{
				status: 200
				body:   '{"data":{"ipAddress":"203.0.113.9","abuseConfidenceScore":90,"totalReports":31,"countryCode":"CN"}}'
			}
		}
	}
	sig := AbuseIpdBProvider{
		key_env: 'ABUSEIPDB_API_KEY'
	}.lookup(high, ProviderContext{
		target: ip_target()
		env:    {
			'ABUSEIPDB_API_KEY': 'k'
		}
	}) or { panic(err) }
	assert sig.verdict == .malicious
	assert 'country:CN' in sig.tags

	low := FakeTransport{
		routes: {
			'https://api.abuseipdb.com/api/v2/check': FakeRoute{
				status: 200
				body:   '{"data":{"abuseConfidenceScore":30,"totalReports":2}}'
			}
		}
	}
	sig2 := AbuseIpdBProvider{
		key_env: 'ABUSEIPDB_API_KEY'
	}.lookup(low, ProviderContext{
		target: ip_target()
		env:    {
			'ABUSEIPDB_API_KEY': 'k'
		}
	}) or { panic(err) }
	assert sig2.verdict == .suspicious
}

fn test_otx_pulses() {
	fake := FakeTransport{
		routes: {
			'https://otx.alienvault.com/api/v1/indicators/domain/evil.example.com/general': FakeRoute{
				status: 200
				body:   '{"pulse_info":{"count":7,"pulses":[]}}'
			}
		}
	}
	sig := OtxProvider{
		key_env: 'OTX_API_KEY'
	}.lookup(fake, ProviderContext{
		target: domain_target()
		env:    {
			'OTX_API_KEY': 'k'
		}
	}) or { panic(err) }
	assert sig.verdict == .malicious
	assert sig.summary.contains('7 OTX pulse')
}

fn test_urlscan_keyless() {
	fake := FakeTransport{
		routes: {
			'https://urlscan.io/api/v1/search/': FakeRoute{
				status: 200
				body:   '{"total":3,"results":[]}'
			}
		}
	}
	sig := UrlscanProvider{}.lookup(fake, ProviderContext{
		target: domain_target()
		env:    {}
	}) or { panic(err) }
	assert sig.verdict == .suspicious
	assert sig.summary.contains('3 prior')
}

fn test_rdap_newly_registered() {
	fake := FakeTransport{
		routes: {
			'https://rdap.org/domain/evil.example.com': FakeRoute{
				status: 200
				body:   '{"ldhName":"EVIL.EXAMPLE.COM","events":[{"eventAction":"registration","eventDate":"2026-01-01T00:00:00Z"}]}'
			}
		}
	}
	sig := RdapProvider{
		region_label: 'intl'
		base:         'https://rdap.org'
	}.lookup(fake, ProviderContext{
		target: domain_target()
	}) or { panic(err) }
	mut has_age := false
	for t in sig.tags {
		if t.starts_with('domain_age_days:') {
			has_age = true
		}
	}
	assert has_age
	assert sig.summary.contains('registered')
}

fn test_threatbook_nested_payload() {
	fake := FakeTransport{
		routes: {
			'https://api.threatbook.cn/v3/scenario/ip_address': FakeRoute{
				status: 200
				body:   '{"response_code":0,"data":{"203.0.113.9":{"is_malicious":true,"severity":"high","judgments":["C2","Scanner"]}}}'
			}
		}
	}
	sig := ThreatBookProvider{
		key_env: 'THREATBOOK_API_KEY'
	}.lookup(fake, ProviderContext{
		target: ip_target()
		env:    {
			'THREATBOOK_API_KEY': 'k'
		}
	}) or { panic(err) }
	assert sig.verdict == .malicious
	assert sig.confidence >= 0.8
	assert sig.summary.contains('high')
	assert 'C2' in sig.tags
	assert 'Scanner' in sig.tags
}

fn test_threatbook_missing_key_skips() {
	sig := ThreatBookProvider{
		key_env: 'THREATBOOK_API_KEY'
	}.lookup(FakeTransport{}, ProviderContext{
		target: ip_target()
		env:    {}
	}) or { panic(err) }
	assert sig.skipped
	assert sig.region == 'cn'
}

fn test_fofa_and_quake() {
	fofa := FakeTransport{
		routes: {
			'https://fofa.info/api/v1/search/all': FakeRoute{
				status: 200
				body:   '{"error":false,"size":4,"results":[]}'
			}
		}
	}
	sig := FofaProvider{
		key_env:   'FOFA_API_KEY'
		email_env: 'FOFA_EMAIL'
	}.lookup(fofa, ProviderContext{
		target: ip_target()
		env:    {
			'FOFA_API_KEY': 'k'
			'FOFA_EMAIL':   'a@b.cn'
		}
	}) or { panic(err) }
	assert sig.verdict == .suspicious
	assert sig.summary.contains('4 FOFA')

	quake := FakeTransport{
		routes: {
			'https://quake.360.net/api/v3/search/ip': FakeRoute{
				status: 200
				body:   '{"code":0,"data":[{"ip":"203.0.113.9","port":22}],"message":"Successful."}'
			}
		}
	}
	sig2 := QuakeProvider{
		key_env: 'QUAKE_API_KEY'
	}.lookup(quake, ProviderContext{
		target: ip_target()
		env:    {
			'QUAKE_API_KEY': 'k'
		}
	}) or { panic(err) }
	assert sig2.verdict == .suspicious
	assert sig2.summary.contains('1 quake')
}

fn test_build_providers_respects_region() {
	cfg := config.defaults().enrichment.providers
	intl := build_providers(.intl, cfg)
	assert intl.len > 0
	mut regions := []string{}
	for p in intl {
		regions << p.region()
	}
	assert 'intl' in regions
	assert 'cn' !in regions
	cn := build_providers(.cn, cfg)
	mut cn_regions := []string{}
	for p in cn {
		cn_regions << p.region()
	}
	assert 'cn' in cn_regions
	assert 'intl' !in cn_regions
	both := build_providers(.auto, cfg)
	assert both.len > intl.len
}

fn json_any(body string) json2.Any {
	return json2.decode[json2.Any](body) or { panic('bad json in test') }
}

fn test_find_key_walks_nested() {
	doc := json_any('{"a":{"b":[{"c":{"target":42}}]}}')
	found := find_key(doc, 'target', 0) or { panic('missing') }
	assert any_f64(found) == 42.0
	assert find_key(doc, 'nope', 0) == none
}
