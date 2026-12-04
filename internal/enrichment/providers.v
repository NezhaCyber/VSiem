// Dual-region live enrichment providers.
//
// Two families, kept structurally separate because they are different networks:
//   intl: Shodan InternetDB, VirusTotal, URLScan, OTX, AbuseIPDB, crt.sh, RDAP
//   cn:   ThreatBook, FOFA, 360 Quake, CNNIC RDAP
//
// Ground rules that make this safe to run at 3am:
//   * a missing API key is a SKIP, never an error and never a silent "clean";
//   * a provider failure is contained: other providers still return signals;
//   * vendor JSON is parsed defensively and unrecognised shapes yield no signal
//     rather than a wrong verdict;
//   * secrets come from the environment and are never placed in a URL we log or
//     in an error message (netx.redact_url is used for anything user-visible).
module enrichment

import encoding.base64
import internal.config
import internal.model
import internal.netx
import json2
import time

pub struct ProviderSignal {
pub mut:
	provider    string
	region      string
	verdict     model.Verdict = .unknown
	confidence  f64
	summary     string
	tags        []string
	skipped     bool
	skip_reason string
	failed      bool
	error_text  string
	http_status int
}

pub struct ProviderContext {
pub:
	target     model.Ioc
	env        map[string]string
	timeout_ms int
}

// Provider is the seam both the CLI (`vsiem ioc lookup`) and the enricher use.
pub interface Provider {
	name() string
	region() string
	lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal
}

// build_providers returns the provider set for a region. `auto` returns both
// families, ordered intl-first, which is what an operator behind the GFW sees
// fail over to domestic sources automatically.
pub fn build_providers(region netx.Region, cfg config.Providers) []Provider {
	mut out := []Provider{}
	mut want_intl := region == .intl || region == .auto
	mut want_cn := region == .cn || region == .auto
	if region == .cn {
		want_intl = false
	}
	if region == .intl {
		want_cn = false
	}
	if want_intl && cfg.intl.enabled {
		if cfg.intl.shodan_internetdb {
			out << ShodanInternetDbProvider{}
		}
		if cfg.intl.virustotal {
			out << VirusTotalProvider{
				key_env: cfg.intl.virustotal_key_env
			}
		}
		if cfg.intl.urlscan {
			out << UrlscanProvider{
				key_env: cfg.intl.urlscan_key_env
			}
		}
		if cfg.intl.otx {
			out << OtxProvider{
				key_env: cfg.intl.otx_key_env
			}
		}
		if cfg.intl.abuseipdb {
			out << AbuseIpdBProvider{
				key_env: cfg.intl.abuseipdb_key_env
			}
		}
		if cfg.intl.crt_sh {
			out << CrtShProvider{}
		}
		if cfg.intl.rdap {
			out << RdapProvider{
				region_label: 'intl'
				base:         'https://rdap.org'
			}
		}
	}
	if want_cn && cfg.cn.enabled {
		if cfg.cn.threatbook {
			out << ThreatBookProvider{
				key_env: cfg.cn.threatbook_key_env
			}
		}
		if cfg.cn.fofa {
			out << FofaProvider{
				key_env:   cfg.cn.fofa_key_env
				email_env: cfg.cn.fofa_email_env
			}
		}
		if cfg.cn.quake {
			out << QuakeProvider{
				key_env: cfg.cn.quake_key_env
			}
		}
		if cfg.cn.whois_cn {
			out << RdapProvider{
				region_label: 'cn'
				base:         'https://rdap.cnnic.cn'
			}
		}
	}
	return out
}

// env_val reads a credential from the environment channel. Never logged.
fn env_val(ctx ProviderContext, key_env string) string {
	if key_env == '' {
		return ''
	}
	return ctx.env[key_env] or { '' }
}

fn skipped(provider string, region string, reason string) ProviderSignal {
	return ProviderSignal{
		provider:    provider
		region:      region
		skipped:     true
		skip_reason: reason
	}
}

fn json_doc(body string) ?map[string]json2.Any {
	return any_map(json2.decode[json2.Any](body) or { return none })
}

// find_key walks a decoded JSON tree looking for the first matching key. Vendor
// payloads nest the interesting object under a resource name that changes between
// API generations; searching keeps the provider working across both.
fn find_key(v json2.Any, key string, depth int) ?json2.Any {
	if depth > 4 {
		return none
	}
	match v {
		map[string]json2.Any {
			if found := v[key] {
				return found
			}
			for _, sub in v {
				if hit := find_key(sub, key, depth + 1) {
					return hit
				}
			}
		}
		[]json2.Any {
			for item in v {
				if hit := find_key(item, key, depth + 1) {
					return hit
				}
			}
		}
		else {}
	}
	return none
}

// ---------------------------------------------------------------- intl

struct ShodanInternetDbProvider {}

fn (p ShodanInternetDbProvider) name() string {
	return 'shodan_internetdb'
}

fn (p ShodanInternetDbProvider) region() string {
	return 'intl'
}

fn (p ShodanInternetDbProvider) lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal {
	mut sig := ProviderSignal{
		provider: p.name()
		region:   'intl'
	}
	if ctx.target.ioc_type != .ipv4 {
		return skipped(p.name(), 'intl', 'shodan internetdb only answers for IPv4')
	}
	url := 'https://internetdb.shodan.io/${ctx.target.value}'
	resp := t.get(url, {
		'accept': 'application/json'
	})!
	sig.http_status = resp.status
	if resp.status != 200 {
		return error('shodan returned HTTP ${resp.status}')
	}
	doc := json_doc(resp.body) or { return sig }
	ports := any_list(doc['ports'] or { json2.Any('') })
	vulns := any_list(doc['vulns'] or { json2.Any('') })
	hostnames := any_list(doc['hostnames'] or { json2.Any('') })
	tags := any_list(doc['tags'] or { json2.Any('') })
	for i, port in ports {
		if i < 5 {
			sig.tags << 'port:${any_str(port)}'
		}
	}
	for v in vulns {
		if sig.tags.len < 12 {
			sig.tags << any_str(v)
		}
	}
	for h in hostnames {
		if sig.tags.len < 16 {
			sig.tags << any_str(h)
		}
	}
	for tg in tags {
		if sig.tags.len < 20 {
			sig.tags << any_str(tg)
		}
	}
	sig.summary = '${ports.len} open port(s), ${vulns.len} CVE(s), ${hostnames.len} hostname(s)'
	if vulns.len > 0 {
		sig.verdict = .suspicious
		sig.confidence = 0.7
	} else if ports.len > 0 {
		sig.verdict = .unknown
		sig.confidence = 0.4
	}
	return sig
}

struct VirusTotalProvider {
	key_env string
}

fn (p VirusTotalProvider) name() string {
	return 'virustotal'
}

fn (p VirusTotalProvider) region() string {
	return 'intl'
}

fn (p VirusTotalProvider) lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal {
	mut sig := ProviderSignal{
		provider: p.name()
		region:   'intl'
	}
	key := env_val(ctx, p.key_env)
	if key == '' {
		return skipped(p.name(), 'intl', '${p.key_env} is not set')
	}
	path := match ctx.target.ioc_type {
		.ipv4 { 'ip_addresses/${ctx.target.value}' }
		.domain { 'domains/${ctx.target.value}' }
		.url {
			id := ctx.target.value.bytes().hex()
			'urls/${id}'
		}
		else {
			return skipped(p.name(), 'intl', 'unsupported type for virustotal')
		}
	}
	resp := t.get('https://www.virustotal.com/api/v3/${path}', {
		'x-apikey': key
		'accept':   'application/json'
	})!
	sig.http_status = resp.status
	if resp.status == 404 {
		sig.summary = 'not present in VirusTotal corpus'
		return sig
	}
	if resp.status != 200 {
		return error('virustotal returned HTTP ${resp.status}')
	}
	doc := json_doc(resp.body) or { return sig }
	data := any_map(doc['data'] or { json2.Any('') }) or { return sig }
	attrs := any_map(data['attributes'] or { json2.Any('') }) or { return sig }
	stats := any_map(attrs['last_analysis_stats'] or { json2.Any('') }) or {
		map[string]json2.Any{}
	}
	malicious := any_f64(stats['malicious'] or { json2.Any(f64(0)) })
	suspicious := any_f64(stats['suspicious'] or { json2.Any(f64(0)) })
	reputation := any_f64(attrs['reputation'] or { json2.Any(f64(0)) })
	sig.tags << 'vt_malicious:${int(malicious)}'
	sig.tags << 'vt_suspicious:${int(suspicious)}'
	sig.tags << 'vt_reputation:${int(reputation)}'
	sig.summary = '${int(malicious)} malicious / ${int(suspicious)} suspicious detections'
	total := malicious + suspicious
	if malicious >= 3 {
		sig.verdict = .malicious
		sig.confidence = if total > 10 { 0.95 } else { 0.8 }
	} else if total > 0 {
		sig.verdict = .suspicious
		sig.confidence = 0.6
	} else if reputation < -5 {
		sig.verdict = .suspicious
		sig.confidence = 0.5
	}
	return sig
}

struct UrlscanProvider {
	key_env string
}

fn (p UrlscanProvider) name() string {
	return 'urlscan'
}

fn (p UrlscanProvider) region() string {
	return 'intl'
}

fn (p UrlscanProvider) lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal {
	mut sig := ProviderSignal{
		provider: p.name()
		region:   'intl'
	}
	query := match ctx.target.ioc_type {
		.domain { 'domain:${ctx.target.value}' }
		.url { 'domain:${model.url_host(ctx.target.value)}' }
		.ipv4 { 'ip:${ctx.target.value}' }
		else {
			return skipped(p.name(), 'intl', 'unsupported type for urlscan')
		}
	}
	mut headers := map[string]string{}
	headers['accept'] = 'application/json'
	// urlscan is fully usable without a key at a low rate limit
	urlscan_key := env_val(ctx, p.key_env)
	if urlscan_key != '' {
		headers['api-key'] = urlscan_key
	}
	url := 'https://urlscan.io/api/v1/search/?q=${netx.percent_encode(query)}&size=1'
	resp := t.get(url, headers)!
	sig.http_status = resp.status
	if resp.status != 200 {
		return error('urlscan returned HTTP ${resp.status}')
	}
	doc := json_doc(resp.body) or { return sig }
	total := any_f64(doc['total'] or { json2.Any(f64(0)) })
	sig.summary = '${int(total)} prior urlscan result(s)'
	if total > 0 {
		sig.verdict = .suspicious
		sig.confidence = 0.55
		sig.tags << 'urlscan_seen'
	}
	return sig
}

struct OtxProvider {
	key_env string
}

fn (p OtxProvider) name() string {
	return 'otx'
}

fn (p OtxProvider) region() string {
	return 'intl'
}

fn (p OtxProvider) lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal {
	mut sig := ProviderSignal{
		provider: p.name()
		region:   'intl'
	}
	key := env_val(ctx, p.key_env)
	if key == '' {
		return skipped(p.name(), 'intl', '${p.key_env} is not set')
	}
	section := match ctx.target.ioc_type {
		.ipv4 { 'IPv4' }
		.domain { 'domain' }
		.url { 'url' }
		.sha256 { 'file' }
		else {
			return skipped(p.name(), 'intl', 'unsupported type for otx')
		}
	}
	resp := t.get('https://otx.alienvault.com/api/v1/indicators/${section}/${netx.percent_encode(ctx.target.value)}/general', {
		'X-OTX-API-KEY': key
		'accept':        'application/json'
	})!
	sig.http_status = resp.status
	if resp.status != 200 {
		return error('otx returned HTTP ${resp.status}')
	}
	doc := json_doc(resp.body) or { return sig }
	pulse_info := any_map(doc['pulse_info'] or { json2.Any('') }) or { return sig }
	count := any_f64(pulse_info['count'] or { json2.Any(f64(0)) })
	sig.summary = '${int(count)} OTX pulse(s)'
	if count > 5 {
		sig.verdict = .malicious
		sig.confidence = 0.85
	} else if count > 0 {
		sig.verdict = .suspicious
		sig.confidence = 0.6
	}
	return sig
}

struct AbuseIpdBProvider {
	key_env string
}

fn (p AbuseIpdBProvider) name() string {
	return 'abuseipdb'
}

fn (p AbuseIpdBProvider) region() string {
	return 'intl'
}

fn (p AbuseIpdBProvider) lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal {
	mut sig := ProviderSignal{
		provider: p.name()
		region:   'intl'
	}
	if ctx.target.ioc_type != .ipv4 {
		return skipped(p.name(), 'intl', 'abuseipdb only answers for IPv4')
	}
	key := env_val(ctx, p.key_env)
	if key == '' {
		return skipped(p.name(), 'intl', '${p.key_env} is not set')
	}
	resp := t.get('https://api.abuseipdb.com/api/v2/check?ipAddress=${ctx.target.value}&maxAgeInDays=90', {
		'Key':    key
		'Accept': 'application/json'
	})!
	sig.http_status = resp.status
	if resp.status != 200 {
		return error('abuseipdb returned HTTP ${resp.status}')
	}
	doc := json_doc(resp.body) or { return sig }
	data := any_map(doc['data'] or { json2.Any('') }) or { return sig }
	score := any_f64(data['abuseConfidenceScore'] or { json2.Any(f64(0)) })
	reports := any_f64(data['totalReports'] or { json2.Any(f64(0)) })
	country := any_str(data['countryCode'] or { json2.Any('') })
	sig.summary = 'abuse confidence ${int(score)}% from ${int(reports)} report(s)'
	if country != '' {
		sig.tags << 'country:${country}'
	}
	if score >= 75 {
		sig.verdict = .malicious
		sig.confidence = 0.9
	} else if score >= 25 {
		sig.verdict = .suspicious
		sig.confidence = 0.65
	}
	return sig
}

struct CrtShProvider {}

fn (p CrtShProvider) name() string {
	return 'crtsh'
}

fn (p CrtShProvider) region() string {
	return 'intl'
}

fn (p CrtShProvider) lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal {
	mut sig := ProviderSignal{
		provider: p.name()
		region:   'intl'
	}
	if ctx.target.ioc_type != .domain {
		return skipped(p.name(), 'intl', 'crtsh needs a domain')
	}
	url := 'https://crt.sh/?q=${netx.percent_encode('%25.${ctx.target.value}')}&output=json'
	resp := t.get(url, {
		'accept': 'application/json'
	})!
	sig.http_status = resp.status
	if resp.status != 200 {
		return error('crt.sh returned HTTP ${resp.status}')
	}
	entries := any_list(json2.decode[json2.Any](resp.body) or { json2.Any('') })
	sig.summary = '${entries.len} certificate(s) observed in CT logs'
	if entries.len > 0 {
		sig.tags << 'ct_certs:${entries.len}'
		sig.confidence = 0.4
	}
	return sig
}

struct RdapProvider {
	region_label string
	base         string
}

fn (p RdapProvider) name() string {
	if p.region_label == 'cn' {
		return 'rdap_cn'
	}
	return 'rdap'
}

fn (p RdapProvider) region() string {
	return p.region_label
}

fn (p RdapProvider) lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal {
	mut sig := ProviderSignal{
		provider: p.name()
		region:   p.region_label
	}
	path := match ctx.target.ioc_type {
		.domain { 'domain/${ctx.target.value}' }
		.ipv4 { 'ip/${ctx.target.value}' }
		else {
			return skipped(p.name(), p.region_label, 'rdap needs a domain or IP')
		}
	}
	resp := t.get('${p.base}/${path}', {
		'accept': 'application/rdap+json'
	})!
	sig.http_status = resp.status
	if resp.status == 404 {
		sig.summary = 'no registration record'
		return sig
	}
	if resp.status != 200 {
		return error('rdap returned HTTP ${resp.status}')
	}
	doc := json_doc(resp.body) or { return sig }
	name := any_str(doc['ldhName'] or { json2.Any('') })
	events := any_list(doc['events'] or { json2.Any('') })
	mut registered := ''
	mut age_days := f64(-1)
	for ev in events {
		entry := any_map(ev) or { continue }
		action := any_str(entry['eventAction'] or { json2.Any('') })
		if action == 'registration' {
			registered = any_str(entry['eventDate'] or { json2.Any('') })
		}
	}
	if registered != '' {
		if ts := model.parse_ts(registered) {
			age_days = f64(now_unix() - ts.unix()) / 86400.0
		}
	}
	mut summary := 'registered'
	if name != '' {
		summary = '${name} ${summary}'
	}
	if age_days >= 0 {
		summary += ' ${int(age_days)} day(s) ago'
		sig.tags << 'domain_age_days:${int(age_days)}'
		if age_days < 30 {
			sig.verdict = .suspicious
			sig.confidence = 0.6
			sig.tags << 'newly_registered'
		}
	}
	sig.summary = summary
	return sig
}

// ---------------------------------------------------------------- cn

struct ThreatBookProvider {
	key_env string
}

fn (p ThreatBookProvider) name() string {
	return 'threatbook'
}

fn (p ThreatBookProvider) region() string {
	return 'cn'
}

fn (p ThreatBookProvider) lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal {
	mut sig := ProviderSignal{
		provider: p.name()
		region:   'cn'
	}
	key := env_val(ctx, p.key_env)
	if key == '' {
		return skipped(p.name(), 'cn', '${p.key_env} is not set')
	}
	endpoint := match ctx.target.ioc_type {
		.ipv4 { 'ip_address' }
		.domain { 'domain' }
		else {
			return skipped(p.name(), 'cn', 'unsupported type for threatbook')
		}
	}
	resp := t.get('https://api.threatbook.cn/v3/scenario/${endpoint}?apikey=${netx.percent_encode(key)}&resource=${netx.percent_encode(ctx.target.value)}', {
		'accept': 'application/json'
	})!
	sig.http_status = resp.status
	if resp.status != 200 {
		return error('threatbook returned HTTP ${resp.status}')
	}
	doc := json_doc(resp.body) or { return sig }
	// ThreatBook nests the payload under the queried resource, whose key is the
	// IP/domain itself; search instead of hardcoding one schema generation.
	malicious := any_str(find_key(doc, 'is_malicious', 0) or { json2.Any('') }).to_lower() == 'true'
	severity := any_str(find_key(doc, 'severity', 0) or { json2.Any('') }).to_lower()
	judgments := any_tags(find_key(doc, 'judgments', 0) or { json2.Any('') })
	sig.summary = 'threatbook severity "${severity}"'
	if judgments.len > 0 {
		sig.summary += ' (${judgments.join(', ')})'
		for j in judgments {
			sig.tags << j
		}
	}
	if malicious || severity in ['high', 'critical'] {
		sig.verdict = .malicious
		sig.confidence = 0.9
	} else if severity == 'medium' {
		sig.verdict = .suspicious
		sig.confidence = 0.65
	} else if severity != '' {
		sig.tags << 'severity:${severity}'
	}
	return sig
}

struct FofaProvider {
	key_env   string
	email_env string
}

fn (p FofaProvider) name() string {
	return 'fofa'
}

fn (p FofaProvider) region() string {
	return 'cn'
}

fn (p FofaProvider) lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal {
	mut sig := ProviderSignal{
		provider: p.name()
		region:   'cn'
	}
	key := env_val(ctx, p.key_env)
	if key == '' {
		return skipped(p.name(), 'cn', '${p.key_env} is not set')
	}
	email := env_val(ctx, p.email_env)
	if email == '' {
		return skipped(p.name(), 'cn', '${p.email_env} is not set')
	}
	query := match ctx.target.ioc_type {
		.ipv4 { 'ip="${ctx.target.value}"' }
		.domain { 'domain="${ctx.target.value}"' }
		else {
			return skipped(p.name(), 'cn', 'unsupported type for fofa')
		}
	}
	qbase64 := base64_encode(query)
	url := 'https://fofa.info/api/v1/search/all?email=${netx.percent_encode(email)}&key=${netx.percent_encode(key)}&qbase64=${netx.percent_encode(qbase64)}&size=1&fields=host,ip,port,title'
	resp := t.get(url, {
		'accept': 'application/json'
	})!
	sig.http_status = resp.status
	if resp.status != 200 {
		return error('fofa returned HTTP ${resp.status}')
	}
	doc := json_doc(resp.body) or { return sig }
	errmsg := any_str(doc['errmsg'] or { json2.Any('') })
	if errmsg != '' {
		return error('fofa: ${errmsg}')
	}
	size := any_f64(doc['size'] or { json2.Any(f64(0)) })
	sig.summary = '${int(size)} FOFA asset match(es)'
	if size > 0 {
		sig.verdict = .suspicious
		sig.confidence = 0.5
		sig.tags << 'exposed_service'
	}
	return sig
}

struct QuakeProvider {
	key_env string
}

fn (p QuakeProvider) name() string {
	return 'quake'
}

fn (p QuakeProvider) region() string {
	return 'cn'
}

fn (p QuakeProvider) lookup(t netx.Transport, ctx ProviderContext) !ProviderSignal {
	mut sig := ProviderSignal{
		provider: p.name()
		region:   'cn'
	}
	key := env_val(ctx, p.key_env)
	if key == '' {
		return skipped(p.name(), 'cn', '${p.key_env} is not set')
	}
	if ctx.target.ioc_type != .ipv4 {
		return skipped(p.name(), 'cn', 'quake lookup here is IP-only')
	}
	body := '{"query":"${ctx.target.value}","start":0,"size":1,"ignore_cache":false}'
	resp := t.post('https://quake.360.net/api/v3/search/ip', body, {
		'X-QuakeToken': key
		'Content-Type': 'application/json'
	})!
	sig.http_status = resp.status
	if resp.status != 200 {
		return error('quake returned HTTP ${resp.status}')
	}
	doc := json_doc(resp.body) or { return sig }
	data := any_list(doc['data'] or { json2.Any('') })
	message := any_str(doc['message'] or { json2.Any('') })
	sig.summary = '${data.len} quake service record(s)'
	if message != '' {
		sig.tags << message
	}
	if data.len > 0 {
		sig.verdict = .suspicious
		sig.confidence = 0.5
		sig.tags << 'exposed_service'
	}
	return sig
}

// ---------------------------------------------------------------- helpers

fn now_unix() i64 {
	return time.now().unix()
}

// base64_encode keeps FOFA queries intact for qbase64.
fn base64_encode(s string) string {
	return base64.encode(s.bytes())
}
