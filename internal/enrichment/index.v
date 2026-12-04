// The in-memory IOC index.
//
// SQLite is the source of truth, but the ingest hot path cannot afford a query
// per event. At startup (and on `reload`) the highest-risk indicators are loaded
// into these maps; enrichment is then pure hash lookups. The auxiliary counters
// (root domain / /24 / URI path) are what let a brand-new C2 hostname be caught
// through a cluster it shares with known-bad infrastructure.
module enrichment

import internal.model
import internal.store

pub struct Index {
mut:
	ips           map[string]model.Ioc
	domains       map[string]model.Ioc
	urls          map[string]model.Ioc
	hashes        map[string]model.Ioc
	root_counts   map[string]int
	subnet_counts map[string]int
	path_counts   map[string]int
	loaded        int
}

pub fn new_index() Index {
	return Index{
		ips:           map[string]model.Ioc{}
		domains:       map[string]model.Ioc{}
		urls:          map[string]model.Ioc{}
		hashes:        map[string]model.Ioc{}
		root_counts:   map[string]int{}
		subnet_counts: map[string]int{}
		path_counts:   map[string]int{}
	}
}

pub fn (mut idx Index) clear() {
	idx.ips = map[string]model.Ioc{}
	idx.domains = map[string]model.Ioc{}
	idx.urls = map[string]model.Ioc{}
	idx.hashes = map[string]model.Ioc{}
	idx.root_counts = map[string]int{}
	idx.subnet_counts = map[string]int{}
	idx.path_counts = map[string]int{}
	idx.loaded = 0
}

// add inserts one indicator and maintains the cluster counters. Re-adding the
// same value is a no-op (important: feeds re-sync hourly).
pub fn (mut idx Index) add(ioc model.Ioc) {
	if ioc.value == '' {
		return
	}
	match ioc.ioc_type {
		.ipv4, .ipv6 {
			if ioc.value in idx.ips {
				return
			}
			idx.ips[ioc.value] = ioc
		}
		.domain {
			if ioc.value in idx.domains {
				return
			}
			idx.domains[ioc.value] = ioc
		}
		.url {
			if ioc.value in idx.urls {
				return
			}
			idx.urls[ioc.value] = ioc
		}
		.md5, .sha1, .sha256 {
			if ioc.value in idx.hashes {
				return
			}
			idx.hashes[ioc.value] = ioc
		}
		else {
			return
		}
	}
	idx.loaded++
	rd := if ioc.root_domain != '' {
		ioc.root_domain
	} else {
		if ioc.ioc_type == .domain { model.root_domain(ioc.value) } else { '' }
	}
	if rd != '' {
		idx.root_counts[rd] = (idx.root_counts[rd] or { 0 }) + 1
	}
	if ioc.ioc_type == .ipv4 {
		sn := if ioc.subnet_24 != '' { ioc.subnet_24 } else { model.subnet24(ioc.value) }
		if sn != '' {
			idx.subnet_counts[sn] = (idx.subnet_counts[sn] or { 0 }) + 1
		}
	}
	if ioc.ioc_type == .url {
		path := if ioc.url_path != '' { ioc.url_path } else { model.url_path(ioc.value) }
		if path != '' && path != '/' {
			idx.path_counts[path] = (idx.path_counts[path] or { 0 }) + 1
		}
	}
}

// rebuild loads the index from SQLite, highest risk first.
pub fn (mut idx Index) rebuild(mut st store.Store, limit int) !int {
	idx.clear()
	iocs := st.find_iocs(model.IocFilter{
		limit:    limit
		order_by: 'risk'
	})
	for ioc in iocs {
		idx.add(ioc)
	}
	return idx.loaded
}

pub fn (idx &Index) size() int {
	return idx.loaded
}

pub fn (idx &Index) lookup_ip(ip string) ?model.Ioc {
	v := model.normalize_ip(ip)
	if v == '' {
		return none
	}
	if ioc := idx.ips[v] {
		return ioc
	}
	return none
}

pub fn (idx &Index) lookup_domain(domain string) ?model.Ioc {
	d := model.normalize_domain(domain)
	if d == '' {
		return none
	}
	if ioc := idx.domains[d] {
		return ioc
	}
	return none
}

pub fn (idx &Index) lookup_url(url string) ?model.Ioc {
	u := model.normalize_url(url)
	if u == '' {
		return none
	}
	if ioc := idx.urls[u] {
		return ioc
	}
	return none
}

pub fn (idx &Index) lookup_hash(hash string) ?model.Ioc {
	h := hash.trim_space().to_lower()
	if h == '' {
		return none
	}
	if ioc := idx.hashes[h] {
		return ioc
	}
	return none
}

pub fn (idx &Index) root_domain_hits(rd string) int {
	return idx.root_counts[rd] or { 0 }
}

pub fn (idx &Index) subnet_hits(subnet string) int {
	return idx.subnet_counts[subnet] or { 0 }
}

pub fn (idx &Index) url_path_hits(path string) int {
	return idx.path_counts[path] or { 0 }
}

// top_root_domains exposes the cluster map for the TUI (sorted, bounded).
pub fn (idx &Index) top_root_domains(limit int) []ClusterCount {
	mut out := []ClusterCount{cap: idx.root_counts.len}
	for k, v in idx.root_counts {
		out << ClusterCount{
			key:  k
			hits: v
		}
	}
	// insertion sort: bounded cluster lists, no allocation, no comparator closures
	for i in 1 .. out.len {
		cur := out[i]
		mut j := i - 1
		for j >= 0 && out[j].hits < cur.hits {
			out[j + 1] = out[j]
			j--
		}
		out[j + 1] = cur
	}
	if limit > 0 && out.len > limit {
		return out[..limit]
	}
	return out
}

pub struct ClusterCount {
pub:
	key  string
	hits int
}
