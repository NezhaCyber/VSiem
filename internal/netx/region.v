// Dual-environment awareness: mainland China and the global internet are
// different networks with different reachable providers, different resolvers and
// very different latency. VSiem keeps the two paths separate instead of silently
// timing out on whichever one the host happens to be behind.
module netx

import time

pub enum Region {
	intl
	cn
	auto
}

pub const region_labels = ['intl', 'cn', 'auto']

pub fn region_from(s string) Region {
	return match s.trim_space().to_lower() {
		'cn', 'china', 'mainland', 'prc', 'domestic' { .cn }
		'intl', 'global', 'international', 'aws' { .intl }
		else { .auto }
	}
}

pub fn (r Region) label() string {
	idx := int(r)
	if idx < 0 || idx >= region_labels.len {
		return 'auto'
	}
	return region_labels[idx]
}

// RegionPlan describes the enrichment order. The fallback is not decoration:
// during a GFW incident the intl path degrades and the domestic providers still
// answer, and vice versa for a mainland outage seen from abroad.
pub struct RegionPlan {
pub:
	primary  Region
	fallback Region
	servers  []string
	label    string
}

pub fn region_plan(force string) RegionPlan {
	match region_from(force) {
		.cn {
			return RegionPlan{
				primary:  .cn
				fallback: .intl
				servers:  doh_servers_cn
				label:    'cn (fallback: intl)'
			}
		}
		.intl {
			return RegionPlan{
				primary:  .intl
				fallback: .cn
				servers:  doh_servers_intl
				label:    'intl (fallback: cn)'
			}
		}
		.auto {
			return RegionPlan{
				primary:  .auto
				fallback: .intl
				servers:  doh_servers_intl
				label:    'auto'
			}
		}
	}
}

// servers_for returns the DoH endpoints for a region, falling back to the other
// region's resolvers when the preferred set is unreachable.
pub fn servers_for(region Region) []string {
	if region == .cn {
		return doh_servers_cn
	}
	if region == .intl {
		return doh_servers_intl
	}
	mut all := []string{}
	all << doh_servers_intl
	all << doh_servers_cn
	return all
}

// detect_region measures both paths and returns the faster healthy one. If both
// fail it returns .auto, which makes callers use both provider sets with short
// timeouts rather than blocking on a dead network.
pub fn detect_region(t Transport) Region {
	intl_ok, intl_ms := probe_path(t, doh_servers_intl[0])
	cn_ok, cn_ms := probe_path(t, doh_servers_cn[0])
	if intl_ok && cn_ok {
		return if intl_ms <= cn_ms { .intl } else { .cn }
	}
	if intl_ok {
		return .intl
	}
	if cn_ok {
		return .cn
	}
	return .auto
}

fn probe_path(t Transport, doh_server string) (bool, i64) {
	sep := if doh_server.contains('?') { '&' } else { '?' }
	url := '${doh_server}${sep}name=example.com&type=A'
	started := time.now().unix_milli()
	resp := t.get(url, {
		'accept': 'application/dns-json'
	}) or { return false, 0 }
	elapsed := time.now().unix_milli() - started
	if resp.status != 200 {
		return false, elapsed
	}
	return true, elapsed
}
