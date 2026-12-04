// VSiem configuration: one global YAML file holding system constants and the
// outbound alert sinks. Detection logic lives in profiles/*.yaml (internal/rules)
// so responders can retune detections without touching this file.
//
// Secrets are never stored here. Any `${VAR}` token is expanded from the
// environment at load time, which keeps configs diffable and CI-safe.
//
// Absent keys keep the defaults declared on the struct fields (V's YAML decoder
// honours field defaults), so a partial config file is legal and an explicit
// `false` still means false.
module config

import os
import strings
import yaml

pub const supported_versions = [1]

// ---------------------------------------------------------------- sections

pub struct Deployment {
pub mut:
	name                 string = 'vsiem'
	region_preference    string = 'auto' // auto | intl | cn
	timezone             string = 'UTC'
	data_dir             string = '.vsiem'
	db_path              string = '.vsiem/vsiem.db'
	event_retention_days int    = 30
	ioc_retention_days   int    = 180
	site                 string
}

pub struct S3Ingest {
pub mut:
	enabled        bool
	bucket         string
	prefix         string = 'logs/'
	region         string = 'us-east-1'
	endpoint       string
	access_key_env string = 'AWS_ACCESS_KEY_ID'
	secret_key_env string = 'AWS_SECRET_ACCESS_KEY'
	session_env    string = 'AWS_SESSION_TOKEN'
	max_objects    int    = 500
	delete_after   bool
}

pub struct SqsIngest {
pub mut:
	enabled              bool
	queue_url            string
	region               string = 'us-east-1'
	endpoint             string
	access_key_env       string = 'AWS_ACCESS_KEY_ID'
	secret_key_env       string = 'AWS_SECRET_ACCESS_KEY'
	wait_seconds         int    = 20
	max_messages         int    = 10
	visibility_timeout   int    = 60
	delete_after_process bool   = true
}

pub struct SourceSpec {
pub mut:
	name    string
	uri     string
	profile string
	format  string = 'auto'
	region  string = 'intl'
}

pub struct Ingest {
pub mut:
	s3              S3Ingest
	sqs             SqsIngest
	batch_size      int      = 500
	poll_interval_s int      = 30
	max_line_bytes  int      = 65536
	formats         []string = ['json', 'jsonl', 'csv', 'text']
	sources         []SourceSpec
}

pub struct Feed {
pub mut:
	name      string
	url       string
	format    string = 'auto' // auto | csv | json | txt | kev
	region    string = 'intl' // intl | cn
	enabled   bool   = true
	cadence_s int    = 3600
	ioc_type  string
	verdict   string = 'malicious'
	tags      []string
}

pub struct RegionProviders {
pub mut:
	enabled            bool = true
	resolvers          []string
	shodan_internetdb  bool   = true
	virustotal         bool   = true
	virustotal_key_env string = 'VT_API_KEY'
	urlscan            bool   = true
	urlscan_key_env    string = 'URLSCAN_API_KEY'
	otx                bool   = true
	otx_key_env        string = 'OTX_API_KEY'
	abuseipdb          bool   = true
	abuseipdb_key_env  string = 'ABUSEIPDB_API_KEY'
	crt_sh             bool   = true
	rdap               bool   = true
	threatbook         bool   = true
	threatbook_key_env string = 'THREATBOOK_API_KEY'
	fofa               bool   = true
	fofa_key_env       string = 'FOFA_API_KEY'
	fofa_email_env     string = 'FOFA_EMAIL'
	quake              bool   = true
	quake_key_env      string = 'QUAKE_API_KEY'
	whois_cn           bool   = true
}

pub struct Providers {
pub mut:
	intl               RegionProviders
	cn                 RegionProviders
	timeout_ms         int    = 4000
	max_retries        int    = 1
	rate_limit_per_min int    = 60
	user_agent         string = 'vsiem/0.1 (+https://github.com/ctkqiang/VSiem)'
}

pub struct RiskWeights {
pub mut:
	verdict_malicious    f64 = 70.0
	verdict_suspicious   f64 = 45.0
	verdict_unknown      f64 = 20.0
	verdict_benign       f64 = 5.0
	per_source           f64 = 6.0
	max_source_bonus     f64 = 24.0
	recency_window_hours f64 = 72.0
	recency_max          f64 = 8.0
	max_hit_bonus        f64 = 12.0
	hit_pressure         f64 = 4.0
	api_bonus            f64 = 6.0
	dispatched_bonus     f64 = 10.0
}

pub struct Enrichment {
pub mut:
	enabled      bool = true
	offline_mode bool
	sync_feeds   bool = true
	cache_ttl_s  int  = 900
	feeds        []Feed
	providers    Providers
	risk         RiskWeights
}

pub struct Detection {
pub mut:
	profiles_dir       string   = 'config/profiles'
	active_profiles    []string = ['intl/auth', 'intl/dns_proxy', 'cn/auth', 'cn/dns_proxy']
	min_severity       string   = 'low'
	default_cooldown_s int      = 900
	max_alert_rows     int      = 500
}

pub struct Channel {
pub mut:
	name          string
	kind          string // slack | discord | telegram | tiktok | email | webhook
	enabled       bool   = true
	region        string = 'global' // global | intl | cn
	min_severity  string = 'medium'
	profiles      []string
	webhook_url   string
	bot_token_env string
	chat_id       string
	// email
	smtp_host      string
	smtp_port      int = 587
	smtp_user      string
	smtp_pass_env  string = 'VSIEM_SMTP_PASSWORD'
	starttls       bool   = true
	from           string
	to             []string
	subject_prefix string = '[VSiem]'
	// tiktok: events/leads webhook receiver co-ordinates
	access_token_env string
	event_source     string
	// generic webhook
	secret_env string
	template   string = 'text'
	// behaviour
	timeout_ms         int = 5000
	retry_max          int = 2
	rate_limit_per_min int = 30
}

pub struct Alerts {
pub mut:
	enabled        bool   = true
	offline_queue  bool   = true
	outbox_dir     string = '.vsiem/outbox'
	group_window_s int    = 60
	channels       []Channel
}

pub struct Tui {
pub mut:
	theme       string = 'midnight'
	refresh_ms  int    = 1000
	frame_rate  int    = 20
	max_rows    int    = 200
	show_banner bool   = true
	unicode     bool   = true
	mouse       bool
}

pub struct Netx {
pub mut:
	doh_timeout_ms int      = 3000
	probes         []string = [
		'https://cloudflare-dns.com/dns-query?name=example.com&type=A',
		'https://223.5.5.5/resolve?name=example.com&type=A',
		'https://internetdb.shodan.io/1.1.1.1',
	]
	force_region   string
}

pub struct Logging {
pub mut:
	level  string = 'info'
	format string = 'text'
	file   string
}

pub struct Config {
pub mut:
	version    int = 1
	deployment Deployment
	ingest     Ingest
	enrichment Enrichment
	detection  Detection
	alerts     Alerts
	tui        Tui
	netx       Netx
	logging    Logging
	// bookkeeping, not YAML
	path     string
	warnings []string
}

// ---------------------------------------------------------------- loading

// load decodes YAML on top of the struct defaults, expands `${ENV}` secrets and
// validates. A missing file is an error; a partial file is not.
pub fn load(path string) !Config {
	if !os.exists(path) {
		return error('config file not found: ${path}')
	}
	text := os.read_file(path) or { return error('cannot read ${path}: ${err}') }
	mut cfg := yaml.decode[Config](text) or { return error('invalid YAML in ${path}: ${err}') }
	cfg.path = path
	cfg = apply_defaults(cfg)
	cfg = expand_secrets(cfg)
	report := cfg.validate()
	if report.has_errors() {
		return error('config ${path} is invalid: ${report.errors.join('; ')}')
	}
	cfg.warnings = report.warnings
	return cfg
}

// load_optional returns defaults when the file does not exist. Used by commands
// that must work before `vsiem init` has been run.
pub fn load_optional(path string) !Config {
	if !os.exists(path) {
		mut cfg := defaults()
		cfg.path = ''
		return cfg
	}
	return load(path)
}

// defaults returns the same baseline the struct declarations describe, with the
// built-in feed set attached (feed lists are runtime data, not field defaults).
pub fn defaults() Config {
	mut cfg := Config{
		deployment: Deployment{}
		ingest:     Ingest{}
		enrichment: Enrichment{}
		detection:  Detection{}
		alerts:     Alerts{}
		tui:        Tui{}
		netx:       Netx{}
		logging:    Logging{}
	}
	return apply_defaults(cfg)
}

fn apply_defaults(cfg Config) Config {
	mut out := cfg
	if out.version == 0 {
		out.version = 1
	}
	if out.enrichment.feeds.len == 0 {
		out.enrichment.feeds = default_feeds()
	}
	if out.enrichment.providers.intl.resolvers.len == 0 {
		out.enrichment.providers.intl = default_intl_providers()
	}
	if out.enrichment.providers.cn.resolvers.len == 0 {
		out.enrichment.providers.cn = default_cn_providers()
	}
	return out
}

fn default_intl_providers() RegionProviders {
	return RegionProviders{
		resolvers:          ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve']
		shodan_internetdb:  true
		virustotal:         true
		virustotal_key_env: 'VT_API_KEY'
		urlscan:            true
		urlscan_key_env:    'URLSCAN_API_KEY'
		otx:                true
		otx_key_env:        'OTX_API_KEY'
		abuseipdb:          true
		abuseipdb_key_env:  'ABUSEIPDB_API_KEY'
		crt_sh:             true
		rdap:               true
	}
}

fn default_cn_providers() RegionProviders {
	return RegionProviders{
		resolvers:          ['https://223.5.5.5/resolve', 'https://doh.pub/dns-query']
		threatbook:         true
		threatbook_key_env: 'THREATBOOK_API_KEY'
		fofa:               true
		fofa_key_env:       'FOFA_API_KEY'
		fofa_email_env:     'FOFA_EMAIL'
		quake:              true
		quake_key_env:      'QUAKE_API_KEY'
		whois_cn:           true
		rdap:               true
	}
}

// default_feeds is the passive intel set. Both regions are represented so a
// mainland deployment never silently loses its domestic sources.
pub fn default_feeds() []Feed {
	return [
		Feed{
			name:      'urlhaus'
			url:       'https://urlhaus.abuse.ch/downloads/csv_recent/'
			format:    'csv'
			region:    'intl'
			cadence_s: 3600
			ioc_type:  'url'
			verdict:   'malicious'
			tags:      ['urlhaus', 'abuse.ch']
		},
		Feed{
			name:      'threatfox'
			url:       'https://threatfox.abuse.ch/export/json/recent/'
			format:    'json'
			cadence_s: 3600
			verdict:   'malicious'
			tags:      ['threatfox', 'abuse.ch']
		},
		Feed{
			name:      'feodo'
			url:       'https://feodotracker.abuse.ch/downloads/ipblocklist.csv'
			format:    'csv'
			cadence_s: 1800
			ioc_type:  'ipv4'
			verdict:   'malicious'
			tags:      ['feodo', 'c2']
		},
		Feed{
			name:      'openphish'
			url:       'https://openphish.com/feed.txt'
			format:    'txt'
			cadence_s: 3600
			ioc_type:  'url'
			verdict:   'malicious'
			tags:      ['openphish', 'phishing']
		},
		Feed{
			name:      'blocklist_de'
			url:       'https://lists.blocklist.de/lists/all.txt'
			format:    'txt'
			cadence_s: 7200
			ioc_type:  'ipv4'
			verdict:   'suspicious'
			tags:      ['blocklist.de', 'bruteforce']
		},
		Feed{
			name:      'cisa_kev'
			url:       'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
			format:    'kev'
			cadence_s: 21600
			ioc_type:  'cve'
			verdict:   'suspicious'
			tags:      ['kev', 'cisa', 'exploited']
		},
	]
}

// ---------------------------------------------------------------- secrets

// expand_secrets resolves `${VAR}` / `${VAR:-fallback}` inside operator-supplied
// strings (webhook URLs, SMTP identities, bot usernames). Secrets themselves are
// only ever read from the environment at send time, never stored in Config.
pub fn expand_secrets(cfg Config) Config {
	mut out := cfg
	mut chans := []Channel{cap: cfg.alerts.channels.len}
	for ch in cfg.alerts.channels {
		mut chan_copy := ch
		chan_copy.webhook_url = keep_placeholder(ch.webhook_url, expand_env(ch.webhook_url))
		chan_copy.from = keep_placeholder(ch.from, expand_env(ch.from))
		chan_copy.smtp_user = keep_placeholder(ch.smtp_user, expand_env(ch.smtp_user))
		chan_copy.chat_id = keep_placeholder(ch.chat_id, expand_env(ch.chat_id))
		chans << chan_copy
	}
	out.alerts.channels = chans
	out.deployment.site = expand_env(cfg.deployment.site)
	// ingest endpoints are routinely templated per environment
	out.ingest.s3.bucket = keep_placeholder(cfg.ingest.s3.bucket,
		expand_env(cfg.ingest.s3.bucket))
	out.ingest.s3.region = keep_placeholder(cfg.ingest.s3.region,
		expand_env(cfg.ingest.s3.region))
	out.ingest.s3.endpoint = keep_placeholder(cfg.ingest.s3.endpoint,
		expand_env(cfg.ingest.s3.endpoint))
	out.ingest.sqs.queue_url = keep_placeholder(cfg.ingest.sqs.queue_url,
		expand_env(cfg.ingest.sqs.queue_url))
	mut feeds := []Feed{cap: cfg.enrichment.feeds.len}
	for f in cfg.enrichment.feeds {
		mut feed_copy := f
		feed_copy.url = keep_placeholder(f.url, expand_env(f.url))
		feeds << feed_copy
	}
	out.enrichment.feeds = feeds
	return out
}

// keep_placeholder preserves the raw `${VAR}` token when the variable is unset,
// so validation can report "not configured" instead of "empty".
fn keep_placeholder(orig string, expanded string) string {
	if expanded == '' && orig != '' {
		return orig
	}
	return expanded
}

pub fn expand_env(s string) string {
	if !s.contains('\${') {
		return s
	}
	mut out := strings.new_builder(s.len)
	mut i := 0
	for i < s.len {
		if s[i] == `$` && i + 1 < s.len && s[i + 1] == `{` {
			if close_brace := s.index_after('}', i) {
				inner := s[i + 2..close_brace]
				out.write_string(lookup_env(inner))
				i = close_brace + 1
				continue
			}
		}
		out.write_u8(s[i])
		i++
	}
	return out.str()
}

fn lookup_env(inner string) string {
	if sep := inner.index(':-') {
		key := inner[..sep]
		fallback := inner[sep + 2..]
		v := os.getenv(key)
		return if v != '' { v } else { fallback }
	}
	return os.getenv(inner)
}

// secret reads a credential through the environment channel. Never log the value.
pub fn secret(env_name string) string {
	if env_name == '' {
		return ''
	}
	return os.getenv(env_name)
}

pub fn has_secret(env_name string) bool {
	return env_name != '' && os.getenv(env_name) != ''
}

// ---------------------------------------------------------------- accessors

pub fn (c &Config) region() string {
	return c.deployment.region_preference
}

pub fn (c &Config) channel_by_name(name string) ?Channel {
	for ch in c.alerts.channels {
		if ch.name == name {
			return ch
		}
	}
	return none
}

pub fn (c &Config) channels_by_kind(kind string) []Channel {
	mut out := []Channel{}
	for ch in c.alerts.channels {
		if ch.kind == kind {
			out << ch
		}
	}
	return out
}

pub fn (c &Config) enabled_channels() []Channel {
	mut out := []Channel{}
	for ch in c.alerts.channels {
		if ch.enabled {
			out << ch
		}
	}
	return out
}

pub fn (c &Config) feeds_for_region(region string) []Feed {
	mut out := []Feed{}
	for f in c.enrichment.feeds {
		if !f.enabled {
			continue
		}
		if region == 'auto' || region == '' || f.region == region {
			out << f
		}
	}
	return out
}

// profile_paths resolves active profile names to files:
// "intl/auth" -> <profiles_dir>/intl/auth.yaml
pub fn (c &Config) profile_paths() []string {
	mut out := []string{}
	for p in c.detection.active_profiles {
		name := p.trim_space()
		if name == '' {
			continue
		}
		rel := if name.ends_with('.yaml') { name } else { '${name}.yaml' }
		out << os.join_path(c.detection.profiles_dir, rel)
	}
	return out
}

// ensure_dirs creates data/outbox directories. Safe to call repeatedly.
pub fn (c &Config) ensure_dirs() ! {
	dirs := [c.deployment.data_dir, c.alerts.outbox_dir, os.dir(c.deployment.db_path)]
	for d in dirs {
		if d == '' || d == '.' {
			continue
		}
		os.mkdir_all(d) or {
			if os.exists(d) {
				continue
			}
			return error('cannot create ${d}: ${err}')
		}
	}
}
