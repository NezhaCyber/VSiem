// DNS-over-HTTPS (RFC 8484 JSON API). Used for two things:
//   1. region-aware resolution (intl resolvers vs mainland resolvers),
//   2. reachability probes behind `vsiem netcheck`.
module netx

import json2

pub struct DohRecord {
	name string @[json: 'name']
	typ  int    @[json: 'type']
	ttl  int    @[json: 'TTL']
	data string @[json: 'data']
}

pub struct DohResponse {
	status int         @[json: 'Status']
	answer []DohRecord @[json: 'Answer']
}

pub struct DohResult {
pub:
	name       string
	addresses  []string
	cnames     []string
	status     int
	server     string
	elapsed_ms i64
}

pub const doh_servers_intl = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve']
pub const doh_servers_cn = ['https://223.5.5.5/resolve', 'https://doh.pub/dns-query']

// resolve_doh tries each server in order and returns the first usable answer.
// A CNAME-only answer is followed one hop, which covers the CDN/phishing-service
// pattern where only the canonical name resolves.
pub fn resolve_doh(t Transport, name string, servers []string) !DohResult {
	clean := name.trim_space()
	if clean == '' {
		return error('cannot resolve an empty name')
	}
	mut failures := []string{}
	for server in servers {
		sep := if server.contains('?') { '&' } else { '?' }
		url := '${server}${sep}name=${percent_encode(clean)}&type=A'
		resp := t.get(url, {
			'accept': 'application/dns-json'
		}) or {
			failures << '${server}: ${err.msg()}'
			continue
		}
		if resp.status != 200 {
			failures << '${server}: HTTP ${resp.status}'
			continue
		}
		doc := json2.decode[DohResponse](resp.body) or {
			failures << '${server}: unparseable response'
			continue
		}
		mut addrs := []string{}
		mut cnames := []string{}
		for rec in doc.answer {
			match rec.typ {
				1 {
					if rec.data != '' && rec.data !in addrs {
						addrs << rec.data
					}
				}
				5 {
					cn := rec.data.trim_right('.')
					if cn != '' && cn !in cnames {
						cnames << cn
					}
				}
				else {}
			}
		}
		if addrs.len > 0 {
			return DohResult{
				name:       clean
				addresses:  addrs
				cnames:     cnames
				status:     doc.status
				server:     server
				elapsed_ms: resp.elapsed_ms
			}
		}
		if cnames.len > 0 {
			second := resolve_doh(t, cnames[0], servers) or {
				failures << '${server}: CNAME ${cnames[0]} did not resolve'
				continue
			}
			return DohResult{
				name:       clean
				addresses:  second.addresses
				cnames:     cnames
				status:     second.status
				server:     server
				elapsed_ms: resp.elapsed_ms + second.elapsed_ms
			}
		}
		failures << '${server}: no A records (status ${doc.status})'
	}
	return error('DoH resolution failed for ${clean}: ${failures.join('; ')}')
}
