// The ingestion pipeline: decode -> enrich -> persist -> detect -> alert.
module ingest

import internal.alert
import internal.config
import internal.enrichment
import internal.model
import internal.netx
import internal.rules
import internal.store
import os
import time

pub struct IngestStats {
pub mut:
	files      int
	lines      int
	events     int
	matched    int
	alerts     int
	dispatched int
	queued     int
	skipped    int
	bytes      i64
	errors     []string
	elapsed_ms i64
	formats    map[string]int
}

fn (mut stats IngestStats) merge(other IngestStats) {
	stats.files += other.files
	stats.lines += other.lines
	stats.events += other.events
	stats.matched += other.matched
	stats.alerts += other.alerts
	stats.dispatched += other.dispatched
	stats.queued += other.queued
	stats.skipped += other.skipped
	stats.bytes += other.bytes
	stats.elapsed_ms += other.elapsed_ms
	for e in other.errors {
		if stats.errors.len < 20 {
			stats.errors << e
		}
	}
	if stats.formats.len == 0 {
		stats.formats = map[string]int{}
	}
	for k, v in other.formats {
		stats.formats[k] = (stats.formats[k] or { 0 }) + v
	}
}

pub struct Pipeline {
pub mut:
	cfg        config.Config
	store      store.Store
	enricher   enrichment.Enricher
	dataset    rules.Dataset
	dispatcher alert.Dispatcher
}

// new_pipeline wires the whole engine. It fails closed: a broken profile or an
// unopenable database stops startup instead of running half-blind.
pub fn new_pipeline(cfg config.Config) !Pipeline {
	cfg.ensure_dirs()!
	mut st := store.open(cfg.deployment.db_path)!
	ds := rules.load_active(cfg) or {
		st.close()
		return error('${err}')
	}
	mut e := enrichment.new_enricher(cfg)
	e.refresh(mut st) or {}
	return Pipeline{
		cfg:        cfg
		store:      st
		enricher:   e
		dataset:    ds
		dispatcher: alert.new_dispatcher(cfg)
	}
}

pub fn (mut p Pipeline) close() {
	p.store.close()
}

pub fn (mut p Pipeline) reload_rules() ! {
	p.dataset = rules.load_active(p.cfg)!
}

pub fn (mut p Pipeline) refresh_index() !int {
	return p.enricher.refresh(mut p.store)
}

pub fn (mut p Pipeline) set_dry_run(dry bool) {
	p.dispatcher.dry_run = dry
}

// process_batch runs one decoded batch through the pipeline. Events are enriched
// before persistence so the stored copy already carries IOC context.
pub fn (mut p Pipeline) process_batch(mut batch Batch) !IngestStats {
	mut stats := IngestStats{
		files:   batch.files
		lines:   batch.lines
		skipped: batch.skipped
		bytes:   batch.bytes
		errors:  batch.errors.clone()
		formats: map[string]int{}
	}
	if batch.events.len == 0 {
		return stats
	}
	started := time.now().unix_milli()
	stats.matched = p.enricher.enrich_batch(mut batch.events)
	p.store.insert_events(batch.events)!
	now := time.now()
	alerts := rules.alerts_for(p.dataset, batch.events,
		model.severity_from(p.cfg.detection.min_severity),
		p.cfg.detection.default_cooldown_s, mut p.store, now)
	stats.alerts = alerts.len
	for a in alerts {
		id := p.store.insert_alert(a) or { continue }
		res := p.dispatcher.dispatch(a)
		alert.record_dispatch(mut p.store, id, res)
		stats.dispatched += res.sent.len
		stats.queued += res.queued
	}
	p.enricher.flush_hits(mut p.store) or {}
	stats.events = batch.events.len
	stats.formats[batch.format] = batch.events.len
	stats.elapsed_ms = time.now().unix_milli() - started
	return stats
}

// profile_for picks the profile for a source URI: explicit override wins, then the
// matching configured source, then a sane default.
pub fn (p &Pipeline) profile_for(uri string, override string) string {
	if override != '' {
		return override
	}
	for src in p.cfg.ingest.sources {
		if src.uri == uri || uri.contains(src.name) {
			return if src.profile != '' { src.profile } else { 'intl/events' }
		}
	}
	return 'intl/events'
}

pub fn (p &Pipeline) declared_format_for(uri string) string {
	for src in p.cfg.ingest.sources {
		if src.uri == uri || uri.contains(src.name) {
			return src.format
		}
	}
	return 'auto'
}

// ingest_local reads dir:// or file:// sources.
pub fn (mut p Pipeline) ingest_local(uri string, profile_override string) !IngestStats {
	files := expand_local_uri(uri)!
	mut total := IngestStats{
		formats: map[string]int{}
	}
	profile := p.profile_for(uri, profile_override)
	declared := p.declared_format_for(uri)
	for path in files {
		data := read_local_file(path) or {
			total.errors << '${path}: ${err}'
			continue
		}
		source_name := 'file://${path}'
		file_profile := if profile_override != '' { profile } else { infer_profile(profile, path) }
		mut batch := decode_object(data, file_profile, source_name, declared,
			p.cfg.ingest.max_line_bytes)
		stats := p.process_batch(mut batch)!
		total.merge(stats)
	}
	return total
}

// infer_profile maps a log file name to a telemetry profile. Vendors already use
// these names in their exports, and it keeps a directory drop self-configuring.
fn infer_profile(base string, path string) string {
	region := if base.contains('/') { base.all_before('/') } else { 'intl' }
	name := os.file_name(path).to_lower()
	domain := if name.contains('dns') {
		'dns_proxy'
	} else if name.contains('cloudtrail') || name.contains('actiontrail') || name.contains('audit') {
		'cloudtrail'
	} else if name.contains('agent') || name.contains('edr') || name.contains('sysmon') {
		'agent_telemetry'
	} else if name.contains('auth') || name.contains('login') || name.contains('sso') {
		'auth'
	} else {
		''
	}
	if domain == '' {
		return base
	}
	return '${region}/${domain}'
}

// ingest_s3 lists the extra bucket and processes every object under the prefix.
pub fn (mut p Pipeline) ingest_s3(profile_override string) !IngestStats {
	mut total := IngestStats{
		formats: map[string]int{}
	}
	if !p.cfg.ingest.s3.enabled {
		total.errors << 'ingest.s3.enabled is false'
		return total
	}
	objects := list_s3_objects(p.cfg, p.cfg.ingest.s3.max_objects)!
	for obj in objects {
		data := fetch_s3_object(p.cfg, obj.key) or {
			total.errors << '${obj.key}: ${err}'
			continue
		}
		source_name := 's3://${p.cfg.ingest.s3.bucket}/${obj.key}'
		profile := p.profile_for(source_name, profile_override)
		mut batch := decode_object(data, profile, source_name, 'auto',
			p.cfg.ingest.max_line_bytes)
		stats := p.process_batch(mut batch)!
		total.merge(stats)
	}
	return total
}

// ingest_sqs_once polls SQS once, resolves the referenced S3 objects and
// acknowledges only after they were processed.
pub fn (mut p Pipeline) ingest_sqs_once(profile_override string) !IngestStats {
	mut total := IngestStats{
		formats: map[string]int{}
	}
	if !p.cfg.ingest.sqs.enabled {
		total.errors << 'ingest.sqs.enabled is false'
		return total
	}
	messages := receive_messages(p.cfg, p.cfg.ingest.sqs.max_messages)!
	for msg in messages {
		refs := extract_s3_refs(msg.body)
		if refs.len == 0 {
			total.errors << 'SQS message with no S3 reference'
			continue
		}
		for r in refs {
			data := fetch_s3_object(p.cfg, r.key) or {
				total.errors << '${r.key}: ${err}'
				continue
			}
			source_name := 's3://${r.bucket}/${r.key}'
			profile := p.profile_for(source_name, profile_override)
			mut batch := decode_object(data, profile, source_name, 'auto',
				p.cfg.ingest.max_line_bytes)
			stats := p.process_batch(mut batch)!
			total.merge(stats)
		}
		if p.cfg.ingest.sqs.delete_after_process {
			delete_message(p.cfg, msg.receipt) or {
				total.errors << 'delete message failed: ${err}'
			}
		}
	}
	return total
}

// sync_feeds refreshes passive intelligence and rebuilds the hot index.
pub fn (mut p Pipeline) sync_feeds() []enrichment.FeedOutcome {
	client := netx.new_http_client(p.cfg.enrichment.providers.timeout_ms,
		p.cfg.enrichment.providers.user_agent, p.cfg.enrichment.providers.max_retries)
	outcomes := p.enricher.sync_feeds(&client, mut p.store)
	return outcomes
}

// purge enforces retention windows.
pub fn (mut p Pipeline) purge() !int {
	cutoff := time.now().add_days(-p.cfg.deployment.event_retention_days)
	return p.store.purge_events(cutoff)
}

// stats returns the durable counters for the TUI/status screen.
pub fn (mut p Pipeline) stats() model.Stats {
	return p.store.stats()
}
