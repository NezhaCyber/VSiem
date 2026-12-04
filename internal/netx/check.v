// Reachability probes behind `vsiem netcheck`.
//
// The point is not "is the internet up" but "which side of the border is
// answering, and which of the configured providers are usable from here". That
// single screen has saved more incident-response time than any dashboard.
module netx

import time

pub struct ProbeSpec {
pub:
	label  string
	url    string
	region string
}

pub struct ProbeResult {
pub:
	label      string
	url        string
	region     string
	ok         bool
	status     int
	elapsed_ms i64
	detail     string
}

// default_probes covers every outbound dependency VSiem has: intl enrichment,
// mainland enrichment, and the three chat sinks operators rely on at 3am.
pub fn default_probes() []ProbeSpec {
	return [
		ProbeSpec{
			label:  'Cloudflare DoH'
			url:    'https://cloudflare-dns.com/dns-query?name=example.com&type=A'
			region: 'intl'
		},
		ProbeSpec{
			label:  'Google DoH'
			url:    'https://dns.google/resolve?name=example.com&type=A'
			region: 'intl'
		},
		ProbeSpec{
			label:  'Shodan InternetDB'
			url:    'https://internetdb.shodan.io/1.1.1.1'
			region: 'intl'
		},
		ProbeSpec{
			label:  'URLhaus feed'
			url:    'https://urlhaus.abuse.ch/'
			region: 'intl'
		},
		ProbeSpec{
			label:  'CISA KEV feed'
			url:    'https://www.cisa.gov/'
			region: 'intl'
		},
		ProbeSpec{
			label:  'AliDNS DoH'
			url:    'https://223.5.5.5/resolve?name=example.com&type=A'
			region: 'cn'
		},
		ProbeSpec{
			label:  'DNSPod DoH'
			url:    'https://doh.pub/dns-query?name=example.com&type=A'
			region: 'cn'
		},
		ProbeSpec{
			label:  'ThreatBook API'
			url:    'https://api.threatbook.cn/'
			region: 'cn'
		},
		ProbeSpec{
			label:  'FOFA'
			url:    'https://fofa.info/'
			region: 'cn'
		},
		ProbeSpec{
			label:  '360 Quake'
			url:    'https://quake.360.net/'
			region: 'cn'
		},
		ProbeSpec{
			label:  'Slack'
			url:    'https://hooks.slack.com/'
			region: 'global'
		},
		ProbeSpec{
			label:  'Discord'
			url:    'https://discord.com/api/v10/gateway'
			region: 'global'
		},
		ProbeSpec{
			label:  'Telegram'
			url:    'https://api.telegram.org/'
			region: 'global'
		},
	]
}

// run_probes hits each endpoint once. Any HTTP response below 500 counts as
// reachable: 403/404 still prove DNS, TLS and routing work, which is exactly
// what a cross-border check needs to establish.
pub fn run_probes(t Transport, probes []ProbeSpec) []ProbeResult {
	mut out := []ProbeResult{cap: probes.len}
	for p in probes {
		started := time.now()
		resp := t.get(p.url, {
			'user-agent': 'vsiem-netcheck/0.1'
		}) or {
			out << ProbeResult{
				label:  p.label
				url:    redact_url(p.url)
				region: p.region
				ok:     false
				detail: err.msg()
			}
			continue
		}
		out << ProbeResult{
			label:      p.label
			url:        redact_url(p.url)
			region:     p.region
			ok:         resp.status < 500
			status:     resp.status
			elapsed_ms: time.now().unix_milli() - started.unix_milli()
			detail:     if resp.status < 500 { 'HTTP ${resp.status}' } else { 'server error' }
		}
	}
	return out
}

// region_health answers "can I reach this region's providers right now".
pub fn region_health(results []ProbeResult, region string) bool {
	mut seen := 0
	mut ok := 0
	for r in results {
		if r.region != region {
			continue
		}
		seen++
		if r.ok {
			ok++
		}
	}
	if seen == 0 {
		return false
	}
	return ok * 2 > seen
}

pub fn fastest(results []ProbeResult, region string) i64 {
	mut best := i64(0)
	for r in results {
		if r.region != region || !r.ok {
			continue
		}
		if best == 0 || r.elapsed_ms < best {
			best = r.elapsed_ms
		}
	}
	return best
}
