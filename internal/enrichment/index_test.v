module enrichment

import internal.model
import internal.store
import time

fn test_index_clusters_and_lookups() {
	mut idx := new_index()
	idx.add(model.Ioc{
		ioc_type:    .domain
		value:       'a.evil.com'
		root_domain: 'evil.com'
		verdict:     .malicious
		risk:        90.0
	})
	idx.add(model.Ioc{
		ioc_type:    .domain
		value:       'b.evil.com'
		root_domain: 'evil.com'
		verdict:     .malicious
		risk:        70.0
	})
	idx.add(model.Ioc{
		ioc_type:  .ipv4
		value:     '203.0.113.9'
		subnet_24: '203.0.113.0/24'
		verdict:   .malicious
		risk:      85.0
	})
	idx.add(model.Ioc{
		ioc_type: .url
		value:    'https://evil.com/payload/a.bin'
		url_path: '/payload/a.bin'
		verdict:  .malicious
		risk:     88.0
	})
	assert idx.size() == 4
	// re-adding must not double count
	idx.add(model.Ioc{
		ioc_type: .domain
		value:    'a.evil.com'
		risk:     90.0
	})
	assert idx.size() == 4
	assert (idx.lookup_domain('A.Evil.COM.') or { panic('missing') }).risk == 90.0
	assert (idx.lookup_ip('203.0.113.9:443') or { panic('missing') }).risk == 85.0
	assert (idx.lookup_url('https://EVIL.com/payload/a.bin') or { panic('missing') }).value.contains('payload')
	assert idx.lookup_domain('nope.com') == none
	assert idx.root_domain_hits('evil.com') == 2
	assert idx.subnet_hits('203.0.113.0/24') == 1
	assert idx.url_path_hits('/payload/a.bin') == 1
	top := idx.top_root_domains(5)
	assert top.len >= 1
	assert top[0].key == 'evil.com'
	assert top[0].hits == 2
}

fn test_index_rebuild_from_store() {
	mut st := store.open_memory() or { panic(err) }
	defer { st.close() }
	(st.upsert_iocs([
		model.Ioc{
			ioc_type: .domain
			value:    'x.bad.com'
			risk:     95.0
			verdict:  .malicious
		},
		model.Ioc{
			ioc_type: .ipv4
			value:    '198.51.100.7'
			risk:     61.0
			verdict:  .suspicious
		},
	], 'test') or { panic(err) })
	mut idx := new_index()
	loaded := idx.rebuild(mut st, 100) or { panic(err) }
	assert loaded == 2
	assert (idx.lookup_domain('x.bad.com') or { panic('missing') }).risk == 95.0
	assert (idx.lookup_ip('198.51.100.7') or { panic('missing') }).verdict == .suspicious
	assert idx.root_domain_hits('bad.com') == 1
	_ = time.now()
}
