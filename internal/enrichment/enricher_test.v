module enrichment

import internal.config
import internal.model
import internal.netx
import internal.store
import time

const t0 = 1767225600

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

fn base_cfg() config.Config {
	mut cfg := config.defaults()
	cfg.deployment.region_preference = 'intl'
	cfg.enrichment.sync_feeds = false
	return cfg
}

fn mk_store() store.Store {
	return store.open_memory() or { panic(err) }
}

fn seed_domains(mut st store.Store) {
	(st.upsert_iocs([
		model.Ioc{
			ioc_type: .domain
			value:    'a.evil.com'
			verdict:  .malicious
			risk:     90.0
		},
		model.Ioc{
			ioc_type: .domain
			value:    'b.evil.com'
			verdict:  .malicious
			risk:     80.0
		},
		model.Ioc{
			ioc_type: .ipv4
			value:    '203.0.113.9'
			verdict:  .malicious
			risk:     85.0
		},
	], 'test') or { panic(err) })
}

fn test_exact_matches() {
	mut st := mk_store()
	defer { st.close() }
	seed_domains(mut st)
	mut e := new_enricher(base_cfg())
	(e.refresh(mut st) or { panic(err) })
	assert e.index_size() == 3

	mut ev := model.Event{
		src_ip: '203.0.113.9'
		extra:  {}
	}.canonical()
	assert e.enrich(mut ev)
	assert ev.ioc_matched
	assert ev.ioc_verdict == .malicious
	assert ev.ioc_risk == 85.0
	assert ev.ioc_type == .ipv4

	mut ev2 := model.Event{
		domain: 'a.evil.com'
		extra:  {}
	}.canonical()
	assert e.enrich(mut ev2)
	assert ev2.ioc_value == 'a.evil.com'
	assert ev2.ioc_root_domain_hits == 2
}

fn test_url_derives_domain_match() {
	mut st := mk_store()
	defer { st.close() }
	seed_domains(mut st)
	mut e := new_enricher(base_cfg())
	(e.refresh(mut st) or { panic(err) })
	mut ev := model.Event{
		url:   'https://b.evil.com/payload/x.bin'
		extra: {}
	}.canonical()
	assert e.enrich(mut ev)
	assert ev.ioc_value == 'b.evil.com'
	assert ev.root_domain == 'evil.com'
}

fn test_cluster_heuristics() {
	mut st := mk_store()
	defer { st.close() }
	seed_domains(mut st)
	mut e := new_enricher(base_cfg())
	(e.refresh(mut st) or { panic(err) })
	// unknown subdomain under a known-bad root: caught by cluster, not exact match
	mut ev := model.Event{
		domain: 'brand-new.evil.com'
		extra:  {}
	}.canonical()
	assert e.enrich(mut ev)
	assert ev.ioc_matched
	assert ev.ioc_verdict == .suspicious
	assert ev.extra['ioc.pattern'] == 'root_domain_cluster'
	assert ev.ioc_value == 'evil.com'
	assert ev.ioc_risk > 40.0

	// unrelated domain stays clean
	mut clean := model.Event{
		domain: 'good.example.org'
		extra:  {}
	}.canonical()
	assert !e.enrich(mut clean)
	assert clean.ioc_root_domain_hits == 0
}

fn test_flush_hits_and_rescore() {
	mut st := mk_store()
	defer { st.close() }
	seed_domains(mut st)
	mut e := new_enricher(base_cfg())
	(e.refresh(mut st) or { panic(err) })
	mut ev := model.Event{
		domain: 'a.evil.com'
		extra:  {}
	}.canonical()
	assert e.enrich(mut ev)
	written := e.flush_hits(mut st) or { panic(err) }
	assert written == 1
	got := st.get_ioc(.domain, 'a.evil.com') or { panic('missing') }
	assert got.hit_count == 1

	(e.rescore(mut st, 100) or { panic(err) })
	after := st.get_ioc(.domain, 'a.evil.com') or { panic('missing') }
	assert after.risk >= got.risk
}

fn test_enrichment_disabled() {
	mut cfg := base_cfg()
	cfg.enrichment.enabled = false
	mut st := mk_store()
	defer { st.close() }
	seed_domains(mut st)
	mut e := new_enricher(cfg)
	(e.refresh(mut st) or { panic(err) })
	mut ev := model.Event{
		domain: 'a.evil.com'
		extra:  {}
	}.canonical()
	assert !e.enrich(mut ev)
	assert !ev.ioc_matched
}

fn test_sync_feeds_from_fake_transport() {
	mut cfg := base_cfg()
	cfg.enrichment.sync_feeds = true
	cfg.enrichment.feeds = [
		config.Feed{
			name:    'urlhaus'
			url:     'https://feeds.example/urlhaus.csv'
			format:  'csv'
			region:  'intl'
			enabled: true
			verdict: 'malicious'
			tags:    ['urlhaus']
		},
		config.Feed{
			name:    'broken'
			url:     'https://feeds.example/broken.txt'
			format:  'txt'
			region:  'intl'
			enabled: true
			verdict: 'suspicious'
		},
	]
	fake := FakeTransport{
		routes: {
			'https://feeds.example/urlhaus.csv': FakeRoute{
				status: 200
				body:   'id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n1,2026-01-01 00:00:00,http://evil.example.com/a.bin,online,2026-01-01 00:00:00,malware_download,mozi,,x\n'
			}
			'https://feeds.example/broken.txt':  FakeRoute{
				status: 503
				body:   ''
			}
		}
	}
	mut st := mk_store()
	defer { st.close() }
	mut e := new_enricher(cfg)
	outs := e.sync_feeds(fake, mut st)
	assert outs.len == 2
	assert outs[0].imported == 1
	assert outs[1].errors.len > 0
	assert st.count_iocs() == 1
	ioc := st.get_ioc(.url, 'http://evil.example.com/a.bin') or { panic('missing') }
	assert ioc.verdict == .malicious
	assert ioc.risk > 60.0
	assert ioc.source_count == 1
	states := st.source_states()
	assert states.len == 2
	assert e.index_size() == 1

	// second sync with the same feed must not duplicate nor inflate corroboration
	outs2 := e.sync_feeds(fake, mut st)
	assert outs2[0].imported == 1
	assert st.count_iocs() == 1
	again := st.get_ioc(.url, 'http://evil.example.com/a.bin') or { panic('missing') }
	assert again.source_count == 1
}

fn test_live_lookup_merges_signals_and_skips_missing_keys() {
	mut cfg := base_cfg()
	cfg.enrichment.offline_mode = false
	// only a keyless provider plus one keyless-adjacent keyed provider, so the
	// fake transport only has to answer for what is enabled
	mut intl := config.RegionProviders{}
	intl.enabled = true
	intl.shodan_internetdb = true
	intl.virustotal = true
	intl.virustotal_key_env = 'VT_API_KEY'
	intl.urlscan = false
	intl.otx = false
	intl.abuseipdb = false
	intl.crt_sh = false
	intl.rdap = false
	cfg.enrichment.providers.intl = intl
	mut cn := config.RegionProviders{}
	cn.enabled = false
	cfg.enrichment.providers.cn = cn
	mut st := mk_store()
	defer { st.close() }
	mut e := new_enricher(cfg)
	fake := FakeTransport{
		routes: {
			'https://internetdb.shodan.io/203.0.113.9': FakeRoute{
				status: 200
				body:   '{"ports":[22],"vulns":["CVE-2026-1"],"hostnames":[],"tags":[]}'
			}
		}
	}
	res := e.live_lookup(fake, model.Ioc{
		ioc_type: .ipv4
		value:    '203.0.113.9'
	})
	assert res.merged_verdict == .suspicious
	assert res.api_signals >= 1
	assert res.risk > 40.0
	mut skipped := 0
	mut succeeded := 0
	for s in res.signals {
		if s.skipped {
			skipped++
		} else {
			succeeded++
		}
	}
	assert succeeded >= 1
	assert skipped >= 1
	assert res.errors.len == 0
}

fn test_live_lookup_offline_mode() {
	mut cfg := base_cfg()
	cfg.enrichment.offline_mode = true
	mut st := mk_store()
	defer { st.close() }
	mut e := new_enricher(cfg)
	res := e.live_lookup(FakeTransport{}, model.Ioc{
		ioc_type: .domain
		value:    'x.com'
	})
	assert res.errors.len > 0
	assert res.signals.len == 0
}

fn test_redact_signals() {
	signals := [
		ProviderSignal{
			provider: 'x'
			summary:  'called https://api.example/v3?apikey=SECRET'
		},
	]
	red := redact_signals(signals)
	assert red[0].summary == 'redacted summary'
	_ = time.now()
}
