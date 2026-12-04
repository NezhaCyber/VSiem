// Config validation: errors stop startup, warnings are surfaced by
// `vsiem doctor` and the TUI status bar. Unresolved `${SECRET}` placeholders are
// warnings, not errors, so a template config still loads on a fresh install.
module config

pub const channel_kinds = ['slack', 'discord', 'telegram', 'tiktok', 'email', 'webhook']
pub const feed_formats = ['auto', 'csv', 'json', 'txt', 'kev']
pub const source_formats = ['auto', 'json', 'jsonl', 'csv', 'text', 'gz']
pub const regions = ['auto', 'intl', 'cn', 'global']
pub const log_levels = ['debug', 'info', 'warn', 'error']
pub const themes = ['midnight', 'daylight', 'mono']

pub struct ValidationReport {
pub mut:
	errors   []string
	warnings []string
}

pub fn (r &ValidationReport) has_errors() bool {
	return r.errors.len > 0
}

pub fn (mut r ValidationReport) warn(msg string) {
	if msg !in r.warnings {
		r.warnings << msg
	}
}

pub fn (mut r ValidationReport) fail(msg string) {
	r.errors << msg
}

// validate is the single gate between "a YAML file exists" and "the daemon may
// start". Every message names the offending key so operators can fix it in one
// edit.
pub fn (cfg &Config) validate() ValidationReport {
	mut r := ValidationReport{}
	if cfg.version !in supported_versions {
		r.fail('version ${cfg.version} is not supported (expected ${supported_versions})')
	}
	cfg.validate_deployment(mut r)
	cfg.validate_ingest(mut r)
	cfg.validate_enrichment(mut r)
	cfg.validate_detection(mut r)
	cfg.validate_alerts(mut r)
	cfg.validate_tui(mut r)
	return r
}

fn (cfg &Config) validate_deployment(mut r ValidationReport) {
	d := cfg.deployment
	if d.region_preference !in regions {
		r.fail('deployment.region_preference "${d.region_preference}" must be one of ${regions}')
	}
	if d.timezone == '' {
		r.fail('deployment.timezone must not be empty')
	}
	if d.data_dir == '' {
		r.fail('deployment.data_dir must not be empty')
	}
	if d.db_path == '' {
		r.fail('deployment.db_path must not be empty')
	} else if !d.db_path.ends_with('.db') && !d.db_path.ends_with('.sqlite') {
		r.warn('deployment.db_path "${d.db_path}" does not end in .db/.sqlite')
	}
	if d.event_retention_days < 1 {
		r.fail('deployment.event_retention_days must be >= 1')
	}
	if d.ioc_retention_days < 1 {
		r.fail('deployment.ioc_retention_days must be >= 1')
	}
	if d.ioc_retention_days < d.event_retention_days {
		r.warn('deployment.ioc_retention_days < event_retention_days (IOCs age out first)')
	}
}

fn (cfg &Config) validate_ingest(mut r ValidationReport) {
	i := cfg.ingest
	if i.batch_size < 1 || i.batch_size > 50000 {
		r.fail('ingest.batch_size must be between 1 and 50000')
	}
	if i.poll_interval_s < 1 {
		r.fail('ingest.poll_interval_s must be >= 1')
	}
	if i.max_line_bytes < 512 {
		r.fail('ingest.max_line_bytes must be >= 512')
	}
	for f in i.formats {
		if f !in source_formats {
			r.fail('ingest.formats contains unknown format "${f}" (allowed: ${source_formats})')
		}
	}
	if i.s3.enabled {
		if i.s3.bucket == '' {
			r.fail('ingest.s3.enabled is true but ingest.s3.bucket is empty')
		}
		if i.s3.prefix == '' {
			r.warn('ingest.s3.prefix is empty: the whole bucket will be listed')
		}
		if i.s3.max_objects < 1 {
			r.fail('ingest.s3.max_objects must be >= 1')
		}
		if i.s3.endpoint != '' && !valid_url(i.s3.endpoint) {
			r.fail('ingest.s3.endpoint must be an http(s) URL')
		}
	}
	if i.sqs.enabled {
		if i.sqs.queue_url == '' {
			r.fail('ingest.sqs.enabled is true but ingest.sqs.queue_url is empty')
		}
		if i.sqs.wait_seconds < 0 || i.sqs.wait_seconds > 20 {
			r.fail('ingest.sqs.wait_seconds must be 0..20')
		}
		if i.sqs.max_messages < 1 || i.sqs.max_messages > 10 {
			r.fail('ingest.sqs.max_messages must be 1..10')
		}
	}
	for idx, src in i.sources {
		prefix := 'ingest.sources[${idx}]'
		if src.name == '' {
			r.fail('${prefix}.name must not be empty')
		}
		if src.uri == '' {
			r.fail('${prefix}.uri must not be empty')
		} else if !(src.uri.starts_with('dir://') || src.uri.starts_with('s3://')
			|| src.uri.starts_with('file://')) {
			r.fail('${prefix}.uri must start with dir://, file:// or s3://')
		}
		if src.format !in source_formats {
			r.fail('${prefix}.format "${src.format}" must be one of ${source_formats}')
		}
	}
}

fn (cfg &Config) validate_enrichment(mut r ValidationReport) {
	e := cfg.enrichment
	if e.cache_ttl_s < 0 {
		r.fail('enrichment.cache_ttl_s must be >= 0')
	}
	if e.providers.timeout_ms < 250 || e.providers.timeout_ms > 60000 {
		r.fail('enrichment.providers.timeout_ms must be 250..60000')
	}
	if e.providers.rate_limit_per_min < 1 {
		r.fail('enrichment.providers.rate_limit_per_min must be >= 1')
	}
	if e.enabled && !e.offline_mode {
		if e.providers.intl.enabled && e.providers.intl.resolvers.len == 0 {
			r.warn('enrichment.providers.intl has no resolvers configured')
		}
		for u in e.providers.intl.resolvers {
			if !valid_url(u) {
				r.fail('enrichment.providers.intl.resolvers contains invalid URL "${u}"')
			}
		}
		for u in e.providers.cn.resolvers {
			if !valid_url(u) {
				r.fail('enrichment.providers.cn.resolvers contains invalid URL "${u}"')
			}
		}
		mut names := map[string]bool{}
		for f in e.feeds {
			if f.name == '' {
				r.fail('enrichment.feeds: every feed needs a name')
				continue
			}
			if names[f.name] {
				r.fail('enrichment.feeds: duplicate feed name "${f.name}"')
			}
			names[f.name] = true
			if f.format !in feed_formats {
				r.fail('enrichment.feeds.${f.name}.format "${f.format}" must be one of ${feed_formats}')
			}
			if f.enabled && f.url != '' && !valid_url(f.url) {
				r.fail('enrichment.feeds.${f.name}.url must be an http(s) URL')
			}
			if f.region !in regions {
				r.fail('enrichment.feeds.${f.name}.region "${f.region}" must be one of ${regions}')
			}
		}
	}
	if e.risk.per_source < 0 || e.risk.max_source_bonus < 0 || e.risk.recency_max < 0 {
		r.fail('enrichment.risk weights must not be negative')
	}
	if e.risk.verdict_benign > e.risk.verdict_unknown {
		r.warn('enrichment.risk: benign base weight > unknown base weight')
	}
	if e.risk.verdict_malicious > 100 {
		r.warn('enrichment.risk.verdict_malicious > 100: scores will clamp')
	}
}

fn (cfg &Config) validate_detection(mut r ValidationReport) {
	d := cfg.detection
	if d.profiles_dir == '' {
		r.fail('detection.profiles_dir must not be empty')
	}
	if d.active_profiles.len == 0 {
		r.fail('detection.active_profiles must list at least one profile (e.g. intl/auth)')
	}
	if d.min_severity != '' && !valid_severity(d.min_severity) {
		r.fail('detection.min_severity "${d.min_severity}" is not a severity')
	}
	if d.default_cooldown_s < 0 {
		r.fail('detection.default_cooldown_s must be >= 0')
	}
	if d.max_alert_rows < 1 {
		r.fail('detection.max_alert_rows must be >= 1')
	}
}

fn (cfg &Config) validate_alerts(mut r ValidationReport) {
	a := cfg.alerts
	if a.outbox_dir == '' {
		r.fail('alerts.outbox_dir must not be empty')
	}
	if a.group_window_s < 0 {
		r.fail('alerts.group_window_s must be >= 0')
	}
	mut names := map[string]bool{}
	for ch in a.channels {
		label := if ch.name == '' { 'alerts.channels[?]' } else { 'alerts.channels.${ch.name}' }
		if ch.name == '' {
			r.fail('alerts.channels: channel without a name')
		} else if names[ch.name] {
			r.fail('${label}: duplicate channel name')
		}
		names[ch.name] = true
		if ch.kind !in channel_kinds {
			r.fail('${label}.kind "${ch.kind}" must be one of ${channel_kinds}')
			continue
		}
		if ch.min_severity != '' && !valid_severity(ch.min_severity) {
			r.fail('${label}.min_severity "${ch.min_severity}" is not a severity')
		}
		if ch.region !in regions {
			r.fail('${label}.region "${ch.region}" must be one of ${regions}')
		}
		if ch.timeout_ms < 250 || ch.timeout_ms > 60000 {
			r.fail('${label}.timeout_ms must be 250..60000')
		}
		if ch.retry_max < 0 || ch.retry_max > 10 {
			r.fail('${label}.retry_max must be 0..10')
		}
		match ch.kind {
			'slack', 'discord', 'webhook' {
				require_target(mut r, label, 'webhook_url', ch.webhook_url)
			}
			'telegram' {
				if ch.bot_token_env == '' {
					r.fail('${label}.bot_token_env must name an env var holding the bot token')
				} else if !has_secret(ch.bot_token_env) {
					r.warn('${label}: ${ch.bot_token_env} is not set; channel will queue offline')
				}
				require_target(mut r, label, 'chat_id', ch.chat_id)
			}
			'email' {
				require_target(mut r, label, 'smtp_host', ch.smtp_host)
				if ch.smtp_port < 1 || ch.smtp_port > 65535 {
					r.fail('${label}.smtp_port must be 1..65535')
				}
				require_target(mut r, label, 'from', ch.from)
				if ch.to.len == 0 {
					r.fail('${label}.to must list at least one recipient')
				}
				if ch.smtp_pass_env != '' && !has_secret(ch.smtp_pass_env) {
					r.warn('${label}: ${ch.smtp_pass_env} is not set; channel will queue offline')
				}
			}
			'tiktok' {
				if ch.webhook_url == '' && ch.access_token_env == '' {
					r.fail('${label} needs webhook_url or access_token_env')
				}
				if ch.access_token_env != '' && !has_secret(ch.access_token_env) {
					r.warn('${label}: ${ch.access_token_env} is not set; channel will queue offline')
				}
			}
			else {}
		}
	}
}

fn require_target(mut r ValidationReport, label string, key string, value string) {
	if value == '' {
		r.fail('${label}.${key} must not be empty')
		return
	}
	if value.contains('\${') {
		r.warn('${label}.${key} still contains an unresolved env placeholder')
		return
	}
	if !valid_url(value) && key == 'webhook_url' {
		r.fail('${label}.${key} must be an http(s) URL')
	}
}

fn (cfg &Config) validate_tui(mut r ValidationReport) {
	if cfg.tui.theme !in themes {
		r.fail('tui.theme "${cfg.tui.theme}" must be one of ${themes}')
	}
	if cfg.tui.refresh_ms < 100 {
		r.fail('tui.refresh_ms must be >= 100')
	}
	if cfg.tui.max_rows < 1 {
		r.fail('tui.max_rows must be >= 1')
	}
	if cfg.logging.level !in log_levels {
		r.fail('logging.level "${cfg.logging.level}" must be one of ${log_levels}')
	}
}

// ---------------------------------------------------------------- helpers

pub fn valid_url(u string) bool {
	if u.len < 8 {
		return false
	}
	return u.starts_with('https://') || u.starts_with('http://')
}

pub fn valid_severity(s string) bool {
	return s.to_lower() in ['info', 'low', 'medium', 'high', 'critical', 'crit', 'warn', 'warning',
		'error', 'fatal']
}
