// Normalization: raw log line -> canonical Event.
//
// Design rules:
//   1. Never fail. A malformed line still becomes an event (raw preserved) so
//      responders can search it; ingestion reports counters instead of dying.
//   2. Nested JSON is flattened with dotted keys ("userIdentity.arn"), which
//      keeps KQL field names stable across vendors.
//   3. All timestamps are UTC; anything unparseable falls back to ingestion
//      time and is flagged in `extra`.
module model

import json2
import time

// Hints carry out-of-band context (file source, profile, declared format).
pub struct Hints {
pub:
	profile    string
	source     string
	event_type string
	format     string // json | jsonl | csv | text (advisory)
	now        time.Time
}

const timestamp_keys = ['@timestamp', 'timestamp', 'time', 'eventtime', 'event_time', 'ts', 'date',
	'eventtimestamp', 'utc_time', '_time', 'created_at', 'log_time']

const source_keys = ['eventsource', 'event_source', 'log_source', 'source', 'service', 'sourcetype',
	'logsource']

const src_ip_keys = ['src_ip', 'srcip', 'source_ip', 'sourceipaddress', 'client_ip', 'clientip',
	'remote_ip', 'remote_addr', 'remoteaddr', 'srcaddr', 'src', 'source_ip_address', 'origin_ip',
	'c_ip', 'ip']

const dst_ip_keys = ['dst_ip', 'dstip', 'dest_ip', 'destination_ip', 'destinationipaddress', 'dstaddr',
	'server_ip', 'dst']

const domain_keys = ['domain', 'dns_query', 'query_name', 'queryname', 'hostname', 'host', 'server_name',
	'sni', 'fqdn', 'qname', 'dns.question.name']

const url_keys = ['url', 'uri', 'request_url', 'requesturi', 'target_url', 'cs_uri', 'path_url']

const user_keys = ['user', 'username', 'user_name', 'principal', 'identity', 'account', 'userid',
	'user_id', 'email', 'useridentity.arn', 'useridentity.principalid']

const process_keys = ['process', 'process_name', 'image', 'executable', 'exe', 'proc', 'command_line',
	'process.command_line']

const action_keys = ['action', 'event_name', 'eventname', 'activity', 'operation', 'method',
	'http_method', 'event.action']

const event_type_keys = ['event_type', 'eventtype', 'eventcategory', 'event_category', 'category',
	'type', 'event.category']

const severity_keys = ['severity', 'level', 'priority', 'threat_level', 'risk_level', 'log.level']

// normalize_line turns one raw line into an Event. When the line is JSON it is
// flattened and mapped; otherwise heuristic text extraction is used.
pub fn normalize_line(raw string, h Hints) Event {
	line := raw.trim_space()
	if line == '' {
		return Event{
			timestamp: fallback_now(h)
			profile:   h.profile
			source:    h.source
			raw:       raw
			extra:     {}
		}
	}
	if line.starts_with('{') {
		if fields := flatten_json(line) {
			return event_from_map(fields, h)
		}
	}
	return event_from_text(line, h)
}

fn fallback_now(h Hints) time.Time {
	return if h.now.is_zero() { time.now() } else { h.now }
}

// normalize_raw keeps the original bytes for the `raw` column (bounded by the
// ingest reader); separated so tests can assert on it.
pub fn (e Event) with_raw(raw string) Event {
	mut out := e
	out.raw = raw
	return out
}

// event_from_map is the vendor-field mapper: flattened key -> canonical field.
pub fn event_from_map(fields map[string]string, h Hints) Event {
	mut low := map[string]string{}
	for k, v in fields {
		low[k.to_lower()] = v
	}
	mut ev := Event{
		profile:    h.profile
		source:     pick(low, source_keys) or { h.source }
		event_type: pick(low, event_type_keys) or { h.event_type }
		src_ip:     pick(low, src_ip_keys) or { '' }
		dst_ip:     pick(low, dst_ip_keys) or { '' }
		domain:     pick(low, domain_keys) or { '' }
		url:        pick(low, url_keys) or { '' }
		user:       pick(low, user_keys) or { '' }
		process:    pick(low, process_keys) or { '' }
		action:     pick(low, action_keys) or { '' }
		raw:        ''
		extra:      map[string]string{}
	}
	ev.timestamp = pick_ts(low) or { fallback_now(h) }
	ev.severity = if sev := pick(low, severity_keys) {
		severity_from(sev)
	} else {
		infer_severity(ev.action, ev.event_type, '')
	}
	// Every original field stays queryable as extra.<key> -- including the ones
	// mapped above. Duplication is cheap here and full-fidelity beats guessing:
	// an analyst can always reach the vendor's exact spelling from KQL.
	for k, v in fields {
		if v != '' {
			ev.extra[k] = v
		}
	}
	return ev.canonical()
}

// event_from_text handles syslog-ish single-line formats.
pub fn event_from_text(line string, h Hints) Event {
	mut ev := Event{
		profile:    h.profile
		source:     h.source
		event_type: h.event_type
		raw:        line
		extra:      map[string]string{}
	}
	// Leading token may be a timestamp (common in syslog / nginx / app logs).
	parts := line.split(' ')
	if parts.len >= 2 {
		if ts := parse_ts('${parts[0]} ${parts[1]}') {
			ev.timestamp = ts
		}
	}
	if ev.timestamp.is_zero() && parts.len > 0 {
		if ts := parse_ts(parts[0]) {
			ev.timestamp = ts
		}
	}
	ev.src_ip = first_ipv4(line)
	ev.severity = infer_severity(line, h.event_type, line)
	if ev.timestamp.is_zero() {
		ev.timestamp = fallback_now(h)
	}
	return ev.canonical()
}

// consume reports whether a flattened key was already mapped into Event.
fn consume(lk string) bool {
	all := [source_keys, event_type_keys, src_ip_keys, dst_ip_keys, domain_keys, url_keys, user_keys,
		process_keys, action_keys, severity_keys, timestamp_keys]
	for group in all {
		if lk in group {
			return true
		}
	}
	return false
}

// pick returns the first non-empty value among aliases, in alias order.
fn pick(m map[string]string, keys []string) ?string {
	for k in keys {
		if v := m[k] {
			if v.trim_space() != '' {
				return v
			}
		}
	}
	return none
}

fn pick_ts(m map[string]string) ?time.Time {
	for k in timestamp_keys {
		if v := m[k] {
			if ts := parse_ts(v) {
				return ts
			}
		}
	}
	return none
}

// ---------------------------------------------------------------- coercion

// parse_ts accepts epoch seconds/millis/nanos and the handful of textual
// layouts that dominate real telemetry.
pub fn parse_ts(s string) ?time.Time {
	t := s.trim_space()
	if t == '' || t.len > 40 {
		return none
	}
	mut digits := true
	for c in t.bytes() {
		if c < `0` || c > `9` {
			digits = false
			break
		}
	}
	if digits {
		n := t.i64()
		return match t.len {
			13 { time.unix_milli(n) }
			16 { time.unix_micro(n) }
			19 { time.unix_nano(n) }
			else { time.unix(n) }
		}
	}
	if ts := time.parse_rfc3339(t) {
		return ts
	}
	if ts := time.parse_iso8601(t) {
		return ts
	}
	layouts := ['2006-01-02 15:04:05', '2006-01-02T15:04:05', '2006/01/02 15:04:05',
		'02/Jan/2006:15:04:05 -0700', '2006-01-02T15:04:05.000Z', '2006-01-02']
	for layout in layouts {
		if ts := time.parse_format(t, layout) {
			return ts
		}
	}
	if ts := time.parse(t) {
		return ts
	}
	return none
}

pub fn normalize_ip(ip string) string {
	mut s := ip.trim_space()
	if s == '' {
		return ''
	}
	// [2001:db8::1]:443 -> 2001:db8::1
	if s.starts_with('[') {
		if idx := s.index(']') {
			return s[1..idx]
		}
		return s
	}
	if s.contains('%') {
		s = s.all_before('%')
	}
	// 1.2.3.4:443 (exactly one colon + dots) -> 1.2.3.4 ; IPv6 keeps its colons.
	if s.count(':') == 1 && s.contains('.') {
		return s.all_before(':')
	}
	return s
}

pub fn is_ipv4(s string) bool {
	parts := s.split('.')
	if parts.len != 4 {
		return false
	}
	for p in parts {
		if p.len == 0 || p.len > 3 {
			return false
		}
		for c in p.bytes() {
			if c < `0` || c > `9` {
				return false
			}
		}
		if p.int() > 255 {
			return false
		}
	}
	return true
}

pub fn is_ipv6(s string) bool {
	if s.len < 3 || !s.contains(':') {
		return false
	}
	for c in s.bytes() {
		ok := (c >= `0` && c <= `9`) || (c >= `a` && c <= `f`) || (c >= `A` && c <= `F`)
			|| c == `:` || c == `.`
		if !ok {
			return false
		}
	}
	return true
}

pub fn normalize_domain(d string) string {
	mut s := d.trim_space().to_lower()
	if s.contains('://') {
		s = url_host(s)
	}
	if s.contains('/') {
		s = s.all_before('/')
	}
	if s.ends_with('.') {
		s = s[..s.len - 1]
	}
	if s.contains(':') && !s.starts_with(':') {
		// domain:port
		s = s.all_before(':')
	}
	return s
}

// root_domain returns the registrable domain (eTLD+1) using a curated
// multi-label suffix table. It is intentionally not the full public suffix list:
// ~60 suffixes cover the telemetry we see and keep the binary dependency-free.
// Extending infrastructure coverage is a one-line change to `multi_suffixes`.
pub fn root_domain(host string) string {
	hst := normalize_domain(host)
	if hst == '' || is_ipv4(hst) || is_ipv6(hst) {
		return ''
	}
	labels := hst.split('.')
	if labels.len <= 2 {
		return hst
	}
	last2 := '${labels[labels.len - 2]}.${labels[labels.len - 1]}'
	if last2 in multi_suffixes {
		if labels.len >= 3 {
			return '${labels[labels.len - 3]}.${last2}'
		}
	}
	return last2
}

pub const multi_suffixes = ['com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn', 'sh.cn',
	'bj.cn', 'gd.cn', 'zj.cn', 'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'co.jp', 'or.jp',
	'ne.jp', 'ac.jp', 'com.au', 'net.au', 'org.au', 'edu.au', 'com.br', 'com.tw', 'com.hk', 'com.sg',
	'com.my', 'com.ph', 'com.vn', 'com.id', 'co.kr', 'or.kr', 'co.in', 'co.nz', 'co.za', 'com.mx',
	'com.ar', 'com.co', 'com.tr', 'com.ru', 'com.ua', 'com.sa', 'com.eg', 'co.th', 'com.pk', 'com.bd',
	'com.ng']

pub fn subnet24(ip string) string {
	n := normalize_ip(ip)
	if !is_ipv4(n) {
		return ''
	}
	parts := n.split('.')
	return '${parts[0]}.${parts[1]}.${parts[2]}.0/24'
}

pub fn url_host(u string) string {
	mut s := u.trim_space()
	if s == '' {
		return ''
	}
	if idx := s.index('://') {
		s = s[idx + 3..]
	}
	s = s.all_before('/').all_before('?').all_before('#')
	if s.contains('@') {
		s = s.all_after('@')
	}
	if s.starts_with('[') {
		if idx := s.index(']') {
			return s[1..idx]
		}
	}
	if s.contains(':') {
		s = s.all_before(':')
	}
	return s.to_lower()
}

pub fn url_path(u string) string {
	if u == '' {
		return ''
	}
	mut s := u.trim_space()
	if idx := s.index('://') {
		s = s[idx + 3..]
	}
	if s.starts_with('//') {
		s = s[2..]
	}
	if slash := s.index('/') {
		s = s[slash..]
	} else {
		return '/'
	}
	return s.all_before('?').all_before('#')
}

// normalize_url lowercases scheme + host and leaves path/query untouched
// (paths are case-sensitive; hosts are not).
pub fn normalize_url(u string) string {
	s := u.trim_space()
	if s == '' {
		return ''
	}
	if !s.contains('://') {
		return s.to_lower()
	}
	scheme := s.all_before('://').to_lower()
	rest := s.all_after('://')
	host := url_host(s)
	mut suffix := ''
	if slash := rest.index('/') {
		suffix = rest[slash..]
	} else if query := rest.index('?') {
		suffix = '/' + rest[query..]
	}
	return '${scheme}://${host}${suffix}'
}

// normalize_ioc_value canonicalizes an indicator so the (type, value) primary
// key dedupes reliably. Returns '' when the value is not valid for the type.
pub fn normalize_ioc_value(t IocType, v string) string {
	raw := v.trim_space()
	if raw == '' {
		return ''
	}
	return match t {
		.ipv4 {
			n := normalize_ip(raw)
			if is_ipv4(n) { n } else { '' }
		}
		.ipv6 {
			n := normalize_ip(raw)
			if is_ipv6(n) { n.to_lower() } else { '' }
		}
		.domain {
			n := normalize_domain(raw)
			if n.contains('.') && !n.contains(' ') { n } else { '' }
		}
		.url {
			normalize_url(raw).to_lower()
		}
		.md5, .sha1, .sha256 {
			n := raw.to_lower()
			mut hexonly := true
			for c in n.bytes() {
				if !((c >= `0` && c <= `9`) || (c >= `a` && c <= `f`)) {
					hexonly = false
					break
				}
			}
			want := match t {
				.md5 { 32 }
				.sha1 { 40 }
				else { 64 }
			}
			if hexonly && n.len == want { n } else { '' }
		}
		.email {
			n := raw.to_lower()
			if n.contains('@') && n.after('@').contains('.') { n } else { '' }
		}
		.cidr {
			normalize_cidr(raw)
		}
		.cve {
			n := raw.to_upper()
			if n.starts_with('CVE-') { n } else { '' }
		}
		.unknown {
			raw
		}
	}
}

fn normalize_cidr(raw string) string {
	s := raw.trim_space()
	if !s.contains('/') {
		ip := normalize_ip(s)
		if is_ipv4(ip) {
			return '${ip}/32'
		}
		return ''
	}
	ip := normalize_ip(s.all_before('/'))
	bits := s.all_after('/')
	if !is_ipv4(ip) || !bits.is_int() || bits.int() > 32 {
		return ''
	}
	return '${ip}/${bits}'
}

// guess_ioc_type classifies a bare string; used by feed parsers that ship a
// single untyped column.
pub fn guess_ioc_type(v string) IocType {
	s := v.trim_space()
	if is_ipv4(normalize_ip(s)) {
		return .ipv4
	}
	if is_ipv6(s) {
		return .ipv6
	}
	if s.contains('://') {
		return .url
	}
	if s.contains('/') && s.all_after('/').is_int() {
		return .cidr
	}
	if s.contains('@') && s.after('@').contains('.') {
		return .email
	}
	if s.to_upper().starts_with('CVE-') {
		return .cve
	}
	mut hexonly := s.len == 32 || s.len == 40 || s.len == 64
	if hexonly {
		for c in s.to_lower().bytes() {
			if !((c >= `0` && c <= `9`) || (c >= `a` && c <= `f`)) {
				hexonly = false
				break
			}
		}
	}
	if hexonly {
		return match s.len {
			32 { .md5 }
			40 { .sha1 }
			else { .sha256 }
		}
	}
	if s.contains('.') && !s.contains(' ') {
		return .domain
	}
	return .unknown
}

// defang renders an indicator safe to paste into tickets and chat.
pub fn defang(s string) string {
	return s.replace('http://', 'hxxp[://]').replace('https://', 'hxxps[://]')
		.replace('.', '[.]').replace('@', '[@]')
}

pub fn refang(s string) string {
	return s.replace('hxxps[://]', 'https://').replace('hxxp[://]', 'http://')
		.replace('[.]', '.').replace('[@]', '@')
}

// infer_severity is a deliberately boring heuristic used when a vendor omits a
// severity field: verbs that imply a security decision outrank nouns.
pub fn infer_severity(action string, event_type string, raw string) Severity {
	hay := '${action} ${event_type} ${raw}'.to_lower()
	for probe in ['ransomware', 'exfiltration', 'root_login', 'malware', 'c2_beacon',
		'privilege_escalation', 'credential_dump'] {
		if hay.contains(probe) {
			return .critical
		}
	}
	for probe in ['denied', 'deny', 'blocked', 'block', 'exploit', 'brute_force', 'bruteforce',
		'failed_login', 'unauthorized', 'forbidden', 'intrusion'] {
		if hay.contains(probe) {
			return .high
		}
	}
	for probe in ['failed', 'error', 'invalid', 'timeout', 'rejected'] {
		if hay.contains(probe) {
			return .medium
		}
	}
	if hay.contains('accepted') || hay.contains('success') || hay.contains('allow') {
		return .low
	}
	return .info
}

fn first_ipv4(s string) string {
	mut token := ''
	for c in s + ' ' {
		digit_or_dot := (c >= `0` && c <= `9`) || c == `.`
		if digit_or_dot {
			token += c.ascii_str()
			continue
		}
		if token.count('.') == 3 && is_ipv4(token) {
			return token
		}
		token = ''
	}
	return ''
}

// flatten_json flattens a JSON document into dotted-path -> string pairs.
// Objects recurse; arrays become comma-joined scalars, or JSON text when they
// hold objects (so nothing is silently lost).
pub fn flatten_json(raw string) ?map[string]string {
	doc := json2.decode[map[string]json2.Any](raw) or { return none }
	mut out := map[string]string{}
	for k, v in doc {
		flatten_value(k, v, mut out)
	}
	return out
}

fn flatten_value(prefix string, v json2.Any, mut out map[string]string) {
	match v {
		map[string]json2.Any {
			for k, sub in v {
				key := if prefix == '' { k } else { '${prefix}.${k}' }
				flatten_value(key, sub, mut out)
			}
		}
		[]json2.Any {
			mut scalars := []string{}
			mut complex := false
			for item in v {
				match item {
					map[string]json2.Any { complex = true }
					[]json2.Any { complex = true }
					else { scalars << scalar_string(item) }
				}
			}
			if complex {
				out[prefix] = json2.encode(v)
			} else {
				out[prefix] = scalars.join(',')
			}
		}
		string {
			out[prefix] = v
		}
		else {
			out[prefix] = scalar_string(v)
		}
	}
}

fn scalar_string(v json2.Any) string {
	match v {
		string {
			return v
		}
		bool {
			return if v { 'true' } else { 'false' }
		}
		f64 {
			return trim_float(v)
		}
		f32 {
			return trim_float(f64(v))
		}
		else {
			return '${v}'
		}
	}
}

fn trim_float(v f64) string {
	s := '${v}'
	if s.ends_with('.0') {
		return s[..s.len - 2]
	}
	return s
}
