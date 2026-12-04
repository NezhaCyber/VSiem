module enrichment

import internal.config
import internal.model
import time

const feed_now = 1767225600

fn urlhaus_feed() config.Feed {
	return config.Feed{
		name:     'urlhaus'
		url:      'https://urlhaus.abuse.ch/downloads/csv_recent/'
		format:   'csv'
		region:   'intl'
		verdict:  'malicious'
		ioc_type: 'url'
		tags:     ['urlhaus', 'abuse.ch']
	}
}

fn feodo_feed() config.Feed {
	return config.Feed{
		name:    'feodo'
		format:  'csv'
		verdict: 'malicious'
		tags:    ['feodo', 'c2']
	}
}

fn test_urlhaus_csv() {
	body := '# comment line\n# another\nid,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n1,2026-01-01 10:00:00,http://evil.example.com/payload/a.bin,online,2026-01-01 12:00:00,malware_download,"elf,mozi",https://urlhaus.abuse.ch/url/1/,reporter\n2,2026-01-01 11:00:00,http://bad.example.net/x,offline,2026-01-01 11:30:00,malware_download,,https://urlhaus.abuse.ch/url/2/,\n'
	out := parse_feed(urlhaus_feed(), body, time.unix(feed_now))
	assert out.errors.len == 0, out.errors.join('; ')
	assert out.records == 2
	assert out.imported == 2
	assert out.iocs.len == 2
	ioc := out.iocs[0]
	assert ioc.ioc_type == .url
	assert ioc.value.starts_with('http://evil.example.com/payload/a.bin')
	assert ioc.url_path == '/payload/a.bin'
	assert ioc.root_domain == 'example.com'
	assert ioc.verdict == .malicious
	assert 'urlhaus' in ioc.tags
	assert 'elf' in ioc.tags
	assert ioc.note.contains('malware_download')
	assert ioc.first_seen.unix() > 0
}

fn test_feodo_csv_with_header() {
	body := 'first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n2026-01-01 00:00:00,203.0.113.9,443,online,2026-01-02 00:00:00,emotet\n2026-01-01 01:00:00,198.51.100.4,8080,offline,2026-01-01 02:00:00,dridex\n'
	out := parse_feed(feodo_feed(), body, time.unix(feed_now))
	assert out.records == 2
	assert out.iocs[0].ioc_type == .ipv4
	assert out.iocs[0].value == '203.0.113.9'
	assert out.iocs[0].subnet_24 == '203.0.113.0/24'
	assert out.iocs[0].note.contains('203.0.113.9:443')
	assert 'emotet' in out.iocs[0].tags
}

fn test_feodo_csv_headerless() {
	body := '2026-01-01 00:00:00,203.0.113.9,443,online,2026-01-02 00:00:00,emotet\n'
	out := parse_feed(feodo_feed(), body, time.unix(feed_now))
	assert out.records == 1
	assert out.iocs[0].value == '203.0.113.9'
}

fn test_openphish_txt() {
	body := '# OpenPhish feed\nhttp://phish.example.com/login/verify\nhttp://evil.example.net/a?b=c\n'
	feed := config.Feed{
		name:     'openphish'
		format:   'txt'
		verdict:  'malicious'
		ioc_type: 'url'
		tags:     ['openphish']
	}
	out := parse_feed(feed, body, time.unix(feed_now))
	assert out.records == 2
	assert out.iocs[0].ioc_type == .url
	assert out.iocs[0].root_domain == 'example.com'
}

fn test_blocklist_txt_ips() {
	body := '# blocklist.de\n203.0.113.9\n198.51.100.4\nnot-an-ip\n'
	feed := config.Feed{
		name:     'blocklist_de'
		format:   'txt'
		verdict:  'suspicious'
		ioc_type: 'ipv4'
		tags:     ['blocklist.de']
	}
	out := parse_feed(feed, body, time.unix(feed_now))
	assert out.records == 3
	assert out.imported == 2
	assert out.skipped == 1
	assert out.errors.len >= 1
	assert out.iocs[0].verdict == .suspicious
}

fn test_threatfox_json() {
	body := '{"query_status":"ok","data":[{"ioc":"evil.example.com","ioc_type":"domain","threat_type":"botnet_cc","malware":"win.cobalt_strike","confidence_level":90,"first_seen":"2026-01-01 00:00:00","last_seen":"2026-01-02 00:00:00","tags":["c2","cobalt"]}]}'
	feed := config.Feed{
		name:    'threatfox'
		format:  'json'
		verdict: 'malicious'
		tags:    ['threatfox']
	}
	out := parse_feed(feed, body, time.unix(feed_now))
	assert out.records == 1, out.errors.join('; ')
	ioc := out.iocs[0]
	assert ioc.ioc_type == .domain
	assert ioc.value == 'evil.example.com'
	assert ioc.root_domain == 'example.com'
	assert ioc.verdict == .malicious
	assert ioc.confidence > 0.8
	assert 'botnet_cc' in ioc.tags
	assert 'cobalt' in ioc.tags
}

fn test_threatfox_id_keyed_export() {
	body := '{"12345":{"ioc":"http://evil.example.com/a","ioc_type":"url","threat_type":"payload_delivery","malware":"mozi","confidence_level":75,"first_seen":"2026-01-01 00:00:00"},"12346":{"ioc":"203.0.113.9","ioc_type":"ipv4","threat_type":"botnet_cc","confidence_level":100,"first_seen":"2026-01-01 00:00:00"}}'
	feed := config.Feed{
		name:    'threatfox'
		format:  'json'
		verdict: 'malicious'
	}
	out := parse_feed(feed, body, time.unix(feed_now))
	assert out.records == 2, out.errors.join('; ')
}

fn test_cisa_kev_json() {
	body := '{"count":2,"vulnerabilities":[{"cveID":"CVE-2026-1111","vendorProject":"Acme","product":"Gateway","vulnerabilityName":"Auth bypass","dateAdded":"2026-01-01","knownRansomwareCampaignUse":"Known","shortDescription":"x"},{"cveID":"CVE-2026-2222","vendorProject":"Globex","product":"Proxy","vulnerabilityName":"RCE","dateAdded":"2026-01-02","knownRansomwareCampaignUse":"Unknown"}]}'
	feed := config.Feed{
		name:    'cisa_kev'
		format:  'kev'
		verdict: 'suspicious'
		tags:    ['kev', 'cisa']
	}
	out := parse_feed(feed, body, time.unix(feed_now))
	assert out.records == 2, out.errors.join('; ')
	assert out.iocs[0].ioc_type == .cve
	assert out.iocs[0].value == 'CVE-2026-1111'
	assert out.iocs[0].verdict == .malicious
	assert 'ransomware' in out.iocs[0].tags
	assert out.iocs[1].verdict == .suspicious
}

fn test_auto_format_detection() {
	feed := config.Feed{
		name:    'auto-test'
		format:  'auto'
		verdict: 'malicious'
	}
	csv_out := parse_feed(feed, 'value,type,verdict\n203.0.113.9,ipv4,malicious\n', time.unix(feed_now))
	assert csv_out.records == 1
	txt_out := parse_feed(feed, 'http://evil.example.com/a\n', time.unix(feed_now))
	assert txt_out.records == 1
}

fn test_bad_rows_do_not_kill_feed() {
	feed := config.Feed{
		name:    'blocklist_de'
		format:  'txt'
		verdict: 'suspicious'
	}
	out := parse_feed(feed, 'garbage line 1\ngarbage line 2\n203.0.113.9\n', time.unix(feed_now))
	assert out.records == 3
	assert out.imported == 1
	assert out.skipped == 2
	assert out.errors.len >= 2
}

fn test_empty_body() {
	out := parse_feed(urlhaus_feed(), '   ', time.unix(feed_now))
	assert out.records == 0
	assert out.errors.len == 1
}

fn test_dedupe_within_batch() {
	body := 'value,type,verdict\n203.0.113.9,ipv4,malicious\n203.0.113.9,ipv4,suspicious\n'
	feed := config.Feed{
		name:   'generic'
		format: 'csv'
	}
	out := parse_feed(feed, body, time.unix(feed_now))
	assert out.records == 2
	assert out.imported == 1
	assert out.iocs[0].verdict == .malicious
	_ = model.Verdict.unknown
}
