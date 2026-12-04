// Enrichment orchestration.
//
// The enricher sits between normalization and rule evaluation: it decorates each
// event with IOC matches and cluster context, keeps the hot index warm, syncs
// passive feeds, and performs on-demand dual-region lookups for the CLI.
module enrichment

import internal.config
import internal.model
import internal.netx
import internal.store
import os
import time

pub struct Enricher {
pub mut:
	cfg       config.Config
	index     Index
	region    netx.Region
	providers []Provider
mut:
	pending_hits map[string]i64
	last_refresh time.Time
	feeds_ok     int
}

pub fn new_enricher(cfg config.Config) Enricher {
	region := netx.region_from(cfg.deployment.region_preference)
	return Enricher{
		cfg:          cfg
		index:        new_index()
		region:       region
		providers:    build_providers(region, cfg.enrichment.providers)
		pending_hits: map[string]i64{}
	}
}

pub fn (mut e Enricher) index_size() int {
	return e.index.size()
}

pub fn (e &Enricher) region_label() string {
	return e.region.label()
}

// refresh rebuilds the in-memory index from SQLite. Called at startup and after
// feed syncs; cheap because it is one ordered query.
pub fn (mut e Enricher) refresh(mut st store.Store) !int {
	n := e.index.rebuild(mut st, 0)!
	e.last_refresh = time.now()
	return n
}

// enrich decorates one event. Returns true when an IOC or cluster matched.
//
// Match precedence is most-specific-first: exact URL, exact IP, exact domain,
// then derived domain from the URL. Falling through to cluster heuristics is what
// catches brand-new attacker infrastructure that shares known-bad parentage.
pub fn (mut e Enricher) enrich(mut ev model.Event) bool {
	if !e.cfg.enrichment.enabled {
		return false
	}
	now := time.now()
	root_hits := e.index.root_domain_hits(ev.root_domain)
	subnet_hits := e.index.subnet_hits(ev.subnet_24)
	path_hits := e.index.url_path_hits(ev.url_path)
	ev.ioc_root_domain_hits = root_hits
	ev.ioc_subnet_24_hits = subnet_hits

	mut chosen := model.Ioc{}
	mut hit := false
	if ev.url != '' {
		if ioc := e.index.lookup_url(ev.url) {
			chosen = ioc
			hit = true
		}
	}
	if !hit && ev.src_ip != '' {
		if ioc := e.index.lookup_ip(ev.src_ip) {
			chosen = ioc
			hit = true
		}
	}
	if !hit && ev.domain != '' {
		if ioc := e.index.lookup_domain(ev.domain) {
			chosen = ioc
			hit = true
		}
	}
	if !hit && ev.url != '' {
		host := model.url_host(ev.url)
		if host != '' {
			if ioc := e.index.lookup_domain(host) {
				chosen = ioc
				hit = true
			}
		}
	}
	if hit {
		ev.ioc_matched = true
		ev.ioc_type = chosen.ioc_type
		ev.ioc_value = chosen.value
		ev.ioc_verdict = chosen.verdict
		ev.ioc_risk = chosen.risk
		ev.ioc_source_count = chosen.source_count
		key := '${int(chosen.ioc_type)}|${chosen.value}'
		e.pending_hits[key] = (e.pending_hits[key] or { i64(0) }) + 1
		return true
	}
	// pattern recognition: rotating infrastructure under known-bad parentage
	if root_hits >= 2 && ev.root_domain != '' {
		risk := score_risk(RiskInput{
			verdict:      .suspicious
			source_count: root_hits
		}, e.cfg.enrichment.risk, now)
		ev.ioc_matched = true
		ev.ioc_type = .domain
		ev.ioc_value = ev.root_domain
		ev.ioc_verdict = .suspicious
		ev.ioc_risk = risk
		ev.ioc_source_count = root_hits
		ev.extra['ioc.pattern'] = 'root_domain_cluster'
		return true
	}
	if subnet_hits >= 2 && ev.subnet_24 != '' {
		risk := score_risk(RiskInput{
			verdict:      .suspicious
			source_count: subnet_hits
		}, e.cfg.enrichment.risk, now)
		ev.ioc_matched = true
		ev.ioc_type = .ipv4
		ev.ioc_value = ev.subnet_24
		ev.ioc_verdict = .suspicious
		ev.ioc_risk = risk
		ev.ioc_source_count = subnet_hits
		ev.extra['ioc.pattern'] = 'subnet_cluster'
		return true
	}
	if path_hits >= 2 && ev.url_path != '' && ev.url_path != '/' {
		risk := score_risk(RiskInput{
			verdict:      .suspicious
			source_count: path_hits
		}, e.cfg.enrichment.risk, now)
		ev.ioc_matched = true
		ev.ioc_type = .url
		ev.ioc_value = ev.url_path
		ev.ioc_verdict = .suspicious
		ev.ioc_risk = risk
		ev.ioc_source_count = path_hits
		ev.extra['ioc.pattern'] = 'url_path_cluster'
		return true
	}
	return false
}

// enrich_batch returns the number of events that matched.
pub fn (mut e Enricher) enrich_batch(mut events []model.Event) int {
	mut matched := 0
	for i in 0 .. events.len {
		mut ev := events[i]
		if e.enrich(mut ev) {
			matched++
		}
		events[i] = ev
	}
	return matched
}

// flush_hits writes buffered observation counts to SQLite in one pass. Called at
// the end of a batch so an ingest loop never does a write per event.
pub fn (mut e Enricher) flush_hits(mut st store.Store) !int {
	if e.pending_hits.len == 0 {
		return 0
	}
	now := time.now()
	mut written := 0
	for key, count in e.pending_hits {
		sep := key.index('|') or { continue }
		t := model.ioc_type_of(key[..sep].int())
		value := key[sep + 1..]
		st.record_hits(t, value, count, now)!
		written++
	}
	e.pending_hits.clear()
	return written
}

// rescore recomputes risk for stored indicators using current corroboration and
// hit counters. Run after a feed sync so a second source actually raises risk.
pub fn (mut e Enricher) rescore(mut st store.Store, limit int) !int {
	now := time.now()
	iocs := st.find_iocs(model.IocFilter{
		limit:    limit
		order_by: 'risk'
	})
	mut updated := 0
	for ioc in iocs {
		mut it := ioc
		fresh := score_risk(RiskInput{
			verdict:       it.verdict
			source_count:  it.source_count
			first_seen:    it.first_seen
			last_seen:     it.last_seen
			observed_hits: it.hit_count
		}, e.cfg.enrichment.risk, now)
		if fresh > it.risk + 0.01 {
			it.risk = fresh
			st.upsert_ioc(it, '')!
			updated++
		}
	}
	return updated
}

// sync_feeds pulls every enabled passive feed, stores it and records provenance.
// Feed errors are reported per feed, never fatal for the whole sync.
pub fn (mut e Enricher) sync_feeds(t netx.Transport, mut st store.Store) []FeedOutcome {
	mut outs := []FeedOutcome{}
	if !e.cfg.enrichment.enabled || !e.cfg.enrichment.sync_feeds {
		return outs
	}
	now := time.now()
	for feed in e.cfg.enrichment.feeds {
		if !feed.enabled || feed.url == '' {
			continue
		}
		mut outcome := fetch_feed(t, feed, now)
		if outcome.imported == 0 {
			status := if outcome.errors.len > 0 { 'error' } else { 'empty' }
			detail := outcome.errors.join('; ')
			st.record_source(feed.name, 'feed', feed.region, 0, status, detail) or {
				outcome.errors << 'source state not recorded: ${err}'
			}
			outs << outcome
			continue
		}
		mut scored := []model.Ioc{cap: outcome.iocs.len}
		for ioc in outcome.iocs {
			mut it := ioc
			it.risk = score_risk(RiskInput{
				verdict:      it.verdict
				source_count: 1
				first_seen:   it.first_seen
				last_seen:    it.last_seen
			}, e.cfg.enrichment.risk, now)
			if it.confidence == 0 {
				it.confidence = 0.5
			}
			scored << it
		}
		st.upsert_iocs(scored, feed.name) or {
			outcome.errors << 'store rejected feed: ${err}'
			st.record_source(feed.name, 'feed', feed.region, 0, 'error', err.msg()) or {}
			outs << outcome
			continue
		}
		st.record_source(feed.name, 'feed', feed.region, outcome.imported, 'ok', '') or {
			outcome.errors << 'source state not recorded: ${err}'
		}
		e.feeds_ok++
		outs << outcome
	}
	e.refresh(mut st) or {}
	e.rescore(mut st, 5000) or {}
	return outs
}

// ---------------------------------------------------------------- live lookup

pub struct LiveResult {
pub mut:
	target         model.Ioc
	signals        []ProviderSignal
	merged_verdict model.Verdict = .unknown
	confidence     f64
	tags           []string
	risk           f64
	api_signals    int
	errors         []string
}

// live_lookup fans out to every provider for the configured region(s), merges the
// signals and scores the result. This backs `vsiem ioc lookup <indicator>`.
pub fn (e &Enricher) live_lookup(t netx.Transport, target model.Ioc) LiveResult {
	mut res := LiveResult{
		target: target
	}
	if !e.cfg.enrichment.enabled || e.cfg.enrichment.offline_mode {
		res.errors << 'live enrichment disabled (offline_mode or enrichment.enabled=false)'
		return res
	}
	env := provider_env(e.cfg)
	for p in e.providers {
		sig := p.lookup(t, ProviderContext{
			target: target
			env:    env
		}) or {
			res.errors << err.msg()
			continue
		}
		if sig.skipped {
			res.signals << sig
			continue
		}
		if sig.failed {
			res.errors << '${sig.provider}: ${sig.error_text}'
			res.signals << sig
			continue
		}
		if int(sig.verdict) > int(res.merged_verdict) {
			res.merged_verdict = sig.verdict
		}
		if sig.confidence > res.confidence {
			res.confidence = sig.confidence
		}
		if sig.verdict != .unknown {
			res.api_signals++
		}
		for tag in sig.tags {
			if tag != '' && tag !in res.tags {
				res.tags << tag
			}
		}
		res.signals << sig
	}
	res.risk = score_risk(RiskInput{
		verdict:       res.merged_verdict
		source_count:  target.source_count
		first_seen:    target.first_seen
		last_seen:     target.last_seen
		observed_hits: target.hit_count
		api_signals:   res.api_signals
	}, e.cfg.enrichment.risk, time.now())
	if res.risk < target.risk {
		res.risk = target.risk
	}
	return res
}

// provider_env collects only the environment variables the configured providers
// reference, so no unrelated secret is ever copied into a context.
fn provider_env(cfg config.Config) map[string]string {
	mut names := []string{}
	p := cfg.enrichment.providers
	names << p.intl.virustotal_key_env
	names << p.intl.urlscan_key_env
	names << p.intl.otx_key_env
	names << p.intl.abuseipdb_key_env
	names << p.cn.threatbook_key_env
	names << p.cn.fofa_key_env
	names << p.cn.fofa_email_env
	names << p.cn.quake_key_env
	mut env := map[string]string{}
	for name in names {
		if name == '' {
			continue
		}
		value := os.getenv(name)
		if value != '' {
			env[name] = value
		}
	}
	return env
}

// redact_signals strips anything that could echo a credential before display.
pub fn redact_signals(signals []ProviderSignal) []ProviderSignal {
	mut out := []ProviderSignal{cap: signals.len}
	for s in signals {
		mut redacted := s
		if redacted.summary.contains('apikey=') || redacted.summary.contains('key=') {
			redacted.summary = 'redacted summary'
		}
		if redacted.skip_reason.contains('apikey=') {
			redacted.skip_reason = 'missing or invalid credential'
		}
		if redacted.error_text.contains('apikey=') {
			redacted.error_text = 'provider error (details redacted)'
		}
		out << redacted
	}
	return out
}
