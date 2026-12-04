// VSiem core domain model.
//
// Everything that crosses a module boundary (ingestion -> enrichment -> rules ->
// alerts -> TUI) speaks these types. Keeping them in one leaf module means no
// import cycles and one place to review when a new telemetry field is added.
module model

import time

// Severity is the single ordering used by rules, alerts, filters and the TUI.
// Values are ordered so `int(sev)` doubles as a rank.
pub enum Severity {
	info
	low
	medium
	high
	critical
}

pub const severity_labels = ['info', 'low', 'medium', 'high', 'critical']

// severity_from parses the many spellings that show up in vendor logs and
// operator input. Unknown values degrade to .info rather than erroring: a log
// line with a weird severity must never stop ingestion.
pub fn severity_from(s string) Severity {
	return match s.trim_space().to_lower() {
		'critical', 'crit', 'fatal', 'p0', '5' { .critical }
		'high', 'error', 'err', 'p1', '4' { .high }
		'medium', 'med', 'warn', 'warning', 'p2', '3' { .medium }
		'low', 'notice', 'p3', '2' { .low }
		else { .info }
	}
}

pub fn (s Severity) label() string {
	idx := int(s)
	if idx < 0 || idx >= severity_labels.len {
		return 'info'
	}
	return severity_labels[idx]
}

pub fn (s Severity) rank() int {
	return int(s)
}

pub fn (s Severity) at_least(min Severity) bool {
	return int(s) >= int(min)
}

// *_of convert stored integers back to enums, clamping anything out of range.
// A corrupted row must degrade to the safest value instead of panicking the TUI.
pub fn severity_of(i int) Severity {
	if i < 0 || i > 4 {
		return .info
	}
	return unsafe { Severity(i) }
}

pub fn verdict_of(i int) Verdict {
	if i < 0 || i > 3 {
		return .unknown
	}
	return unsafe { Verdict(i) }
}

pub fn ioc_type_of(i int) IocType {
	if i < 0 || i > 10 {
		return .unknown
	}
	return unsafe { IocType(i) }
}

pub fn severity_max(a Severity, b Severity) Severity {
	return if int(a) >= int(b) { a } else { b }
}

// IocType classifies observable indicators. The set is deliberately small and
// closed-loop: every type has a normalizer and a defanger.
pub enum IocType {
	unknown
	ipv4
	ipv6
	domain
	url
	md5
	sha1
	sha256
	email
	cidr
	cve
}

pub const ioc_type_labels = ['unknown', 'ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256',
	'email', 'cidr', 'cve']

pub fn ioc_type_from(s string) IocType {
	return match s.trim_space().to_lower() {
		'ip', 'ipv4', 'ip-address' { .ipv4 }
		'ipv6' { .ipv6 }
		'domain', 'hostname', 'fqdn' { .domain }
		'url', 'uri' { .url }
		'md5' { .md5 }
		'sha1' { .sha1 }
		'sha256' { .sha256 }
		'email' { .email }
		'cidr', 'netblock', 'subnet' { .cidr }
		'cve' { .cve }
		else { .unknown }
	}
}

pub fn (t IocType) label() string {
	idx := int(t)
	if idx < 0 || idx >= ioc_type_labels.len {
		return 'unknown'
	}
	return ioc_type_labels[idx]
}

// Verdict is *our* assessment, not a vendor's. Feed imports map whatever the
// feed calls a threat into this scale.
pub enum Verdict {
	unknown
	benign
	suspicious
	malicious
}

pub fn verdict_from(s string) Verdict {
	return match s.trim_space().to_lower() {
		'malicious', 'bad', 'c2', 'botnet', 'phishing', 'malware', 'true', '1', 'high' {
			.malicious
		}
		'suspicious', 'suspect', 'unknown-threat', 'medium' { .suspicious }
		'benign', 'clean', 'false', '0', 'good' { .benign }
		else { .unknown }
	}
}

pub fn (v Verdict) label() string {
	return match v {
		.malicious { 'malicious' }
		.suspicious { 'suspicious' }
		.benign { 'benign' }
		.unknown { 'unknown' }
	}
}

// ---------------------------------------------------------------- events

// Event is the canonical, UTC-normalized record every log line becomes.
//
// Enrichment fields (ioc_*) are populated before rule evaluation so KQL can
// filter on them directly (ioc.matched, ioc.verdict, ...).
pub struct Event {
pub mut:
	timestamp   time.Time
	profile     string
	source      string
	event_type  string
	src_ip      string
	dst_ip      string
	domain      string
	url         string
	user        string
	process     string
	action      string
	severity    Severity = .info
	raw         string
	root_domain string
	subnet_24   string
	url_path    string
	// enrichment
	ioc_matched          bool
	ioc_verdict          Verdict = .unknown
	ioc_type             IocType = .unknown
	ioc_value            string
	ioc_risk             f64
	ioc_source_count     int
	ioc_root_domain_hits int
	ioc_subnet_24_hits   int
	// everything the normalizer could not map, flattened ("userIdentity.arn")
	extra map[string]string
}

// field resolves a KQL field name against the event. It is the single mapping
// between YAML rules and Go--sorry--V data, so adding telemetry is a one-line
// change here.
pub fn (e &Event) field(name string) ?string {
	n := name.trim_space()
	if n == '' {
		return none
	}
	key := n.to_lower()
	return match key {
		'timestamp', 'time', '@timestamp', 'ts', 'event_time' { e.timestamp.format_rfc3339() }
		'ts_unix' { '${e.timestamp.unix()}' }
		'profile' { e.profile }
		'source' { e.source }
		'event_type', 'eventtype' { e.event_type }
		'src_ip', 'srcip', 'source_ip' { e.src_ip }
		'dst_ip', 'dstip', 'dest_ip', 'destination_ip' { e.dst_ip }
		'domain', 'dns_query', 'host' { e.domain }
		'url', 'uri' { e.url }
		'user', 'username', 'principal', 'identity' { e.user }
		'process', 'process_name', 'image' { e.process }
		'action', 'event_name', 'eventname' { e.action }
		'severity' { e.severity.label() }
		'severity_rank' { '${e.severity.rank()}' }
		'raw' { e.raw }
		'root_domain' { e.root_domain }
		'subnet_24' { e.subnet_24 }
		'url_path' { e.url_path }
		'ioc.matched' {
			if e.ioc_matched { 'true' } else { 'false' }
		}
		'ioc.verdict' { e.ioc_verdict.label() }
		'ioc.type' { e.ioc_type.label() }
		'ioc.value' { e.ioc_value }
		'ioc.risk' { f64_repr(e.ioc_risk) }
		'ioc.source_count' { '${e.ioc_source_count}' }
		'ioc.root_domain_hits' { '${e.ioc_root_domain_hits}' }
		'ioc.subnet_24_hits' { '${e.ioc_subnet_24_hits}' }
		else {
			// extra.<vendorKey>: try the caller's exact spelling first, then a
			// case-insensitive fallback (KQL is case-insensitive everywhere else).
			sub := if key.starts_with('extra.') { key[6..] } else { key }
			exact := if n.to_lower().starts_with('extra.') { n[6..] } else { n }
			if v := e.extra[exact] {
				return v
			}
			for k, v in e.extra {
				if k.to_lower() == sub {
					return v
				}
			}
			return none
		}
	}
}

fn f64_repr(v f64) string {
	return '${v:.2f}'
}

// fmt_utc is the operator-facing timestamp (TUI, CSV, logs): no millis, no T.
pub fn fmt_utc(t time.Time) string {
	if t.is_zero() {
		return '-'
	}
	return '${t.custom_format('YYYY-MM-DD HH:mm:ss')}'
}

// fmt_rfc3339 is the machine-facing timestamp used for storage and JSON.
pub fn fmt_rfc3339(t time.Time) string {
	if t.is_zero() {
		return ''
	}
	return t.format_rfc3339()
}

// canonical_event returns a copy with per-field cleanup applied (defensive:
// ingestion should already have done this, but ad-hoc CSV feeds are messy).
pub fn (e Event) canonical() Event {
	mut out := e
	out.src_ip = normalize_ip(out.src_ip)
	out.dst_ip = normalize_ip(out.dst_ip)
	out.domain = normalize_domain(out.domain)
	out.root_domain = root_domain(out.domain)
	out.subnet_24 = subnet24(out.src_ip)
	out.url_path = url_path(out.url)
	if out.domain == '' && out.url != '' {
		out.domain = url_host(out.url)
		if out.root_domain == '' {
			out.root_domain = root_domain(out.domain)
		}
		if out.url_path == '' {
			out.url_path = url_path(out.url)
		}
	}
	if out.timestamp.is_zero() {
		out.timestamp = time.now()
	}
	return out
}

// ---------------------------------------------------------------- IOCs

// Ioc is a stored indicator plus its current risk picture.
pub struct Ioc {
pub mut:
	ioc_type     IocType = .unknown
	value        string
	defanged     string
	root_domain  string
	subnet_24    string
	url_path     string
	verdict      Verdict = .unknown
	risk         f64
	confidence   f64
	source_count int
	hit_count    i64
	first_seen   time.Time
	last_seen    time.Time
	sources      []string
	tags         []string
	note         string
}

pub fn (i &Ioc) summary() IocSummary {
	return IocSummary{
		ioc_type: i.ioc_type
		value:    i.value
		defanged: i.defanged
		verdict:  i.verdict
		risk:     i.risk
		hits:     int(i.hit_count)
	}
}

// IocSummary is the compact form embedded in alerts and CSV exports.
pub struct IocSummary {
pub:
	ioc_type IocType = .unknown
	value    string
	defanged string
	verdict  Verdict = .unknown
	risk     f64
	hits     int
}

// Cluster is an aggregation row for the "IOC clusters" TUI tab: rotating
// infrastructure grouped by root domain, /24 or URL path.
pub struct Cluster {
pub:
	kind      string // root_domain | subnet_24 | url_path
	key       string
	hits      int
	ioc_count int
	max_risk  f64
	last_seen time.Time
	sample    string
}

// ---------------------------------------------------------------- alerts

pub struct Alert {
pub mut:
	id         i64
	timestamp  time.Time
	rule_id    string
	rule_name  string
	profile    string
	region     string
	severity   Severity = .info
	kql        string
	src_ip     string
	domain     string
	hit_count  int
	summary    string
	dedupe_key string
	dispatched bool
	channels   []string
	iocs       []IocSummary
}

// ---------------------------------------------------------------- filters

pub struct TimeRange {
pub:
	since time.Time
	until time.Time
}

pub fn (r TimeRange) is_open() bool {
	return r.since.is_zero() && r.until.is_zero()
}

pub fn (r TimeRange) contains(t time.Time) bool {
	if !r.since.is_zero() && t.unix() < r.since.unix() {
		return false
	}
	if !r.until.is_zero() && t.unix() > r.until.unix() {
		return false
	}
	return true
}

pub struct EventFilter {
pub mut:
	range        TimeRange
	profile      string
	source       string
	event_type   string
	min_severity Severity = .info
	src_ip       string
	domain       string
	ioc_only     bool
	min_risk     f64
	limit        int = 500
	offset       int
}

pub struct IocFilter {
pub mut:
	range    TimeRange
	ioc_type IocType = .unknown
	verdict  Verdict = .unknown
	min_risk f64
	search   string
	limit    int = 500
	offset   int
	order_by string = 'risk'
}

pub struct AlertFilter {
pub mut:
	range        TimeRange
	profile      string
	min_severity Severity = .info
	rule_id      string
	limit        int = 200
}

pub struct Stats {
pub mut:
	events        i64
	iocs          i64
	alerts        i64
	feeds         int
	db_bytes      i64
	oldest_event  time.Time
	newest_event  time.Time
	risk_critical i64
	risk_high     i64
}
