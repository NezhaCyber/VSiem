// Passive feed ingestion.
//
// Every parser returns the same normalised indicators, so adding a feed is a
// config change, not a code change, for the generic csv/json/txt shapes. The
// named formats below are the ones with vendor-specific quirks (comment lines,
// nested JSON, KEV's schema).
//
// Parsers never throw away a whole feed because of one bad row: they count the
// attempt, record why it failed, and keep going -- a partially-usable blocklist
// still blocks.
module enrichment

import encoding.csv
import internal.config
import internal.model
import internal.netx
import json2
import time

pub struct FeedParse {
pub mut:
	items     []model.Ioc
	attempted int
	errors    []string
}

pub struct FeedOutcome {
pub mut:
	feed       string
	region     string
	format     string
	records    int
	imported   int
	skipped    int
	errors     []string
	iocs       []model.Ioc
	elapsed_ms i64
}

// parse_feed is pure: give it the body and it returns indicators. This is what
// makes feed coverage testable without touching the network.
pub fn parse_feed(feed config.Feed, body string, now time.Time) FeedOutcome {
	mut out := FeedOutcome{
		feed:   feed.name
		region: feed.region
		format: feed.format
	}
	if body.trim_space() == '' {
		out.errors << 'empty feed body'
		return out
	}
	format := resolve_format(feed, body)
	parsed := match format {
		'csv_urlhaus' { parse_urlhaus_csv(body, feed) }
		'csv_feodo' { parse_feodo_csv(body, feed) }
		'csv_generic' { parse_generic_csv(body, feed) }
		'json' { parse_json_entries(body, feed) }
		'kev' { parse_kev(body, feed) }
		else { parse_txt(body, feed) }
	}
	out.records = parsed.attempted
	for e in parsed.errors {
		if out.errors.len < 10 {
			out.errors << e
		}
	}
	// de-duplicate within the batch, keeping the most severe verdict
	mut by_key := map[string]int{}
	mut deduped := []model.Ioc{}
	for item in parsed.items {
		key := '${int(item.ioc_type)}|${item.value}'
		if existing := by_key[key] {
			mut prior := deduped[existing]
			if int(item.verdict) > int(prior.verdict) {
				prior.verdict = item.verdict
			}
			deduped[existing] = prior
			continue
		}
		by_key[key] = deduped.len
		deduped << item
	}
	out.imported = deduped.len
	out.skipped = if out.records >= deduped.len { out.records - deduped.len } else { 0 }
	if deduped.len == 0 && out.errors.len == 0 {
		out.errors << 'no indicators recognised (check the feed format)'
	}
	out.iocs = deduped
	_ = now
	return out
}

// fetch_feed downloads and parses. A non-200 is reported, never retried in a
// loop here: the daemon schedules the next cadence attempt.
pub fn fetch_feed(t netx.Transport, feed config.Feed, now time.Time) FeedOutcome {
	started := time.now().unix_milli()
	resp := t.get(feed.url, {
		'user-agent': 'vsiem-feed/0.1 (+https://github.com/ctkqiang/VSiem)'
	}) or {
		mut failed := FeedOutcome{
			feed:   feed.name
			region: feed.region
			format: feed.format
		}
		failed.errors << 'fetch failed: ${err.msg()}'
		return failed
	}
	if resp.status != 200 {
		mut failed := FeedOutcome{
			feed:   feed.name
			region: feed.region
			format: feed.format
		}
		failed.errors << 'HTTP ${resp.status} from ${netx.redact_url(feed.url)}'
		return failed
	}
	mut out := parse_feed(feed, resp.body, now)
	out.elapsed_ms = time.now().unix_milli() - started
	return out
}

// resolve_format sniffs the body so a feed that changes its wire format (or a
// mirror that serves JSON instead of CSV) still imports.
fn resolve_format(feed config.Feed, body string) string {
	trimmed := body.trim_space()
	given := feed.format.to_lower()
	name := feed.name.to_lower()
	if given == 'kev' {
		return 'kev'
	}
	if given == 'txt' {
		return 'txt'
	}
	is_json := trimmed.starts_with('{') || trimmed.starts_with('[')
	if given == 'json' {
		if trimmed.contains('"vulnerabilities"') {
			return 'kev'
		}
		return 'json'
	}
	header := first_data_line(trimmed).to_lower()
	looks_feodo := header.contains('dst_ip') || header.contains('dst_port')
		|| header.starts_with('first_seen') || (header.starts_with('202') && header.contains(','))
		|| name.contains('feodo')
	if given == 'csv' {
		if header.contains('urlhaus') || header.starts_with('id,dateadded,url') {
			return 'csv_urlhaus'
		}
		if looks_feodo {
			return 'csv_feodo'
		}
		return 'csv_generic'
	}
	// auto
	if is_json {
		if trimmed.contains('"vulnerabilities"') {
			return 'kev'
		}
		return 'json'
	}
	if header.contains(',') {
		if header.contains('urlhaus') {
			return 'csv_urlhaus'
		}
		if looks_feodo {
			return 'csv_feodo'
		}
		if header.contains('url') || header.contains('value') || header.contains('ip') {
			return 'csv_generic'
		}
	}
	return 'txt'
}

fn first_data_line(body string) string {
	for line in body.split_into_lines() {
		t := line.trim_space()
		if t == '' || t.starts_with('#') || t.starts_with('//') {
			continue
		}
		return t
	}
	return ''
}

fn strip_comments(body string) []string {
	mut out := []string{}
	for line in body.split_into_lines() {
		t := line.trim_space()
		if t == '' || t.starts_with('#') || t.starts_with('//') {
			continue
		}
		out << line
	}
	return out
}

fn feed_tags(feed config.Feed, extra []string) []string {
	mut tags := feed.tags.clone()
	for t in extra {
		if t != '' && t !in tags {
			tags << t
		}
	}
	return tags
}

fn base_verdict(feed config.Feed) model.Verdict {
	v := model.verdict_from(feed.verdict)
	if v == .unknown {
		return .malicious
	}
	return v
}

fn build_ioc(_ config.Feed, ioc_type model.IocType, raw_value string, verdict model.Verdict,
	tags []string, note string, first time.Time, last time.Time) ?model.Ioc {
	value := model.normalize_ioc_value(ioc_type, raw_value)
	if value == '' {
		return none
	}
	mut root := ''
	if ioc_type == .domain {
		root = model.root_domain(value)
	} else if ioc_type == .url {
		root = model.root_domain(model.url_host(value))
	}
	return model.Ioc{
		ioc_type:    ioc_type
		value:       value
		defanged:    model.defang(value)
		root_domain: root
		subnet_24:   if ioc_type == .ipv4 { model.subnet24(value) } else { '' }
		url_path:    if ioc_type == .url { model.url_path(value) } else { '' }
		verdict:     verdict
		confidence:  if verdict == .malicious { 0.9 } else { 0.6 }
		first_seen:  first
		last_seen:   if last.is_zero() { first } else { last }
		tags:        tags
		note:        note
	}
}

// ---------------------------------------------------------------- parsers

fn parse_urlhaus_csv(body string, feed config.Feed) FeedParse {
	mut parsed := FeedParse{}
	lines := strip_comments(body)
	if lines.len < 2 {
		parsed.errors << 'csv feed has no data rows'
		return parsed
	}
	mut reader := csv.new_reader(lines.join('\n'))
	header := reader.read() or {
		parsed.errors << 'csv header unreadable'
		return parsed
	}
	idx := column_index(header)
	for {
		row := reader.read() or { break }
		parsed.attempted++
		if row.len < 4 {
			parsed.errors << 'short csv row (${row.len} columns)'
			continue
		}
		url := cell(row, idx, 'url')
		threat := cell(row, idx, 'threat')
		status := cell(row, idx, 'url_status')
		first := model.parse_ts(cell(row, idx, 'dateadded')) or { time.unix(0) }
		last := model.parse_ts(cell(row, idx, 'last_online')) or { first }
		mut note := 'urlhaus'
		if threat != '' {
			note += ': ${threat}'
		}
		if status != '' {
			note += ' (${status})'
		}
		mut tags := ['urlhaus']
		if threat != '' {
			tags << threat.replace(' ', '_')
		}
		// URLhaus separates tags with spaces in the wild and commas in some
		// mirrors; accept both.
		for group in cell(row, idx, 'tags').split(',') {
			for t in group.trim_space().split(' ') {
				if t != '' && t !in tags {
					tags << t
				}
			}
		}
		if ioc := build_ioc(feed, .url, url, base_verdict(feed), feed_tags(feed, tags), note,
			first, last) {
			parsed.items << ioc
		} else {
			parsed.errors << 'unusable url row'
		}
	}
	return parsed
}

fn parse_feodo_csv(body string, feed config.Feed) FeedParse {
	mut parsed := FeedParse{}
	lines := strip_comments(body)
	if lines.len == 0 {
		parsed.errors << 'empty csv feed'
		return parsed
	}
	mut reader := csv.new_reader(lines.join('\n'))
	first_row := reader.read() or {
		parsed.errors << 'csv unreadable'
		return parsed
	}
	headerless := !first_row.join(',').to_lower().contains('dst_ip')
	idx := column_index(first_row)
	if headerless {
		parsed.attempted++
		add_feodo_row(first_row, feed, mut parsed)
	}
	for {
		row := reader.read() or { break }
		parsed.attempted++
		if headerless {
			add_feodo_row(row, feed, mut parsed)
			continue
		}
		ip := cell(row, idx, 'dst_ip')
		port := cell(row, idx, 'dst_port')
		malware := cell(row, idx, 'malware')
		status := cell(row, idx, 'c2_status')
		first := model.parse_ts(cell(row, idx, 'first_seen_utc')) or { time.unix(0) }
		last := model.parse_ts(cell(row, idx, 'last_online')) or { first }
		mut note := 'c2 ${ip}:${port}'
		if malware != '' {
			note += ' (${malware})'
		}
		if status != '' {
			note += ' ${status}'
		}
		mut tags := ['feodo', 'c2']
		if malware != '' {
			tags << malware.to_lower()
		}
		if ioc := build_ioc(feed, .ipv4, ip, base_verdict(feed), feed_tags(feed, tags), note,
			first, last) {
			parsed.items << ioc
		} else {
			parsed.errors << 'unusable ip row'
		}
	}
	return parsed
}

fn add_feodo_row(row []string, feed config.Feed, mut parsed FeedParse) {
	if row.len < 2 {
		parsed.errors << 'short feodo row'
		return
	}
	first := model.parse_ts(row[0]) or { time.unix(0) }
	mut last := first
	if row.len >= 5 {
		last = model.parse_ts(row[4]) or { first }
	}
	mut tags := ['feodo', 'c2']
	if row.len >= 6 && row[5] != '' {
		tags << row[5].to_lower()
	}
	mut note := 'c2 from feodo tracker'
	if row.len >= 3 {
		note = 'c2 ${row[1]}:${row[2]}'
	}
	if ioc := build_ioc(feed, .ipv4, row[1], base_verdict(feed), feed_tags(feed, tags), note,
		first, last) {
		parsed.items << ioc
	} else {
		parsed.errors << 'unusable feodo ip'
	}
}

// column_index tolerates header permutations and reordered vendor columns.
fn column_index(header []string) map[string]int {
	mut idx := map[string]int{}
	for i, h in header {
		idx[h.trim_space().to_lower()] = i
	}
	alias := {
		'ioc':           'value'
		'ioc_type':      'type'
		'last_seen_utc': 'last_seen'
		'first_seen':    'last_seen'
	}
	for k, v in alias {
		if k in idx {
			idx[v] = idx[k]
		}
	}
	return idx
}

fn parse_generic_csv(body string, feed config.Feed) FeedParse {
	mut parsed := FeedParse{}
	lines := strip_comments(body)
	if lines.len == 0 {
		parsed.errors << 'empty csv feed'
		return parsed
	}
	mut reader := csv.new_reader(lines.join('\n'))
	header := reader.read() or {
		parsed.errors << 'csv header unreadable'
		return parsed
	}
	idx := column_index(header)
	for {
		row := reader.read() or { break }
		parsed.attempted++
		value := cell(row, idx, 'value')
		if value == '' {
			parsed.errors << 'csv row without a value column'
			continue
		}
		mut t := model.ioc_type_from(cell(row, idx, 'type'))
		if t == .unknown && feed.ioc_type != '' {
			t = model.ioc_type_from(feed.ioc_type)
		}
		if t == .unknown {
			t = model.guess_ioc_type(value)
		}
		mut verdict := base_verdict(feed)
		raw_verdict := cell(row, idx, 'verdict')
		if raw_verdict != '' {
			verdict = model.verdict_from(raw_verdict)
		}
		seen := model.parse_ts(cell(row, idx, 'last_seen')) or { time.unix(0) }
		if ioc := build_ioc(feed, t, value, verdict, feed_tags(feed, []),
			'imported from ${feed.name}', seen, seen) {
			parsed.items << ioc
		} else {
			parsed.errors << 'unusable csv value "${value}"'
		}
	}
	return parsed
}

fn cell(row []string, idx map[string]int, key string) string {
	i := idx[key] or { -1 }
	if i < 0 || i >= row.len {
		return ''
	}
	return row[i].trim_space()
}

fn parse_txt(body string, feed config.Feed) FeedParse {
	mut parsed := FeedParse{}
	for line in strip_comments(body) {
		parsed.attempted++
		value := line.trim_space().split(' ')[0].trim_space()
		if value == '' {
			parsed.errors << 'blank text line'
			continue
		}
		ioc_type := if feed.ioc_type != '' {
			model.ioc_type_from(feed.ioc_type)
		} else {
			model.guess_ioc_type(value)
		}
		if ioc_type == .unknown {
			parsed.errors << 'unrecognised indicator "${value}"'
			continue
		}
		if ioc := build_ioc(feed, ioc_type, value, base_verdict(feed), feed_tags(feed, []),
			'imported from ${feed.name}', time.unix(0), time.unix(0)) {
			parsed.items << ioc
		} else {
			parsed.errors << 'unusable indicator "${value}"'
		}
	}
	return parsed
}

fn parse_kev(body string, feed config.Feed) FeedParse {
	mut parsed := FeedParse{}
	doc := json2.decode[map[string]json2.Any](body) or {
		parsed.errors << 'kev feed is not a JSON object'
		return parsed
	}
	vulns := any_list(doc['vulnerabilities'] or { json2.Any('') })
	for v in vulns {
		parsed.attempted++
		entry := any_map(v) or {
			parsed.errors << 'kev entry is not an object'
			continue
		}
		cve := any_str(entry['cveID'] or { json2.Any('') })
		if cve == '' {
			parsed.errors << 'kev entry without cveID'
			continue
		}
		vendor := any_str(entry['vendorProject'] or { json2.Any('') })
		product := any_str(entry['product'] or { json2.Any('') })
		name := any_str(entry['vulnerabilityName'] or { json2.Any('') })
		ransomware := any_str(entry['knownRansomwareCampaignUse'] or { json2.Any('') })
		added := model.parse_ts(any_str(entry['dateAdded'] or { json2.Any('') })) or {
			time.unix(0)
		}
		verdict := if ransomware.to_lower() == 'known' {
			model.Verdict.malicious
		} else {
			base_verdict(feed)
		}
		mut tags := ['kev', 'cisa']
		if ransomware.to_lower() == 'known' {
			tags << 'ransomware'
		}
		if vendor != '' {
			tags << vendor.to_lower().replace(' ', '_')
		}
		note := '${vendor} ${product}: ${name}'.trim_space()
		if ioc := build_ioc(feed, .cve, cve, verdict, feed_tags(feed, tags), note, added, added) {
			parsed.items << ioc
		}
	}
	return parsed
}

// parse_json_entries handles ThreatFox, ThreatBook-style payloads and any feed
// that is "an array of objects, or an object containing one".
fn parse_json_entries(body string, feed config.Feed) FeedParse {
	mut parsed := FeedParse{}
	doc := json2.decode[json2.Any](body) or {
		parsed.errors << 'feed is not valid JSON'
		return parsed
	}
	entries := extract_entries(doc, 0)
	for entry in entries {
		parsed.attempted++
		mut value := any_str(entry['ioc'] or { json2.Any('') })
		if value == '' {
			value = any_str(entry['value'] or { json2.Any('') })
		}
		if value == '' {
			value = any_str(entry['indicator'] or { json2.Any('') })
		}
		if value == '' {
			parsed.errors << 'json entry without ioc/value field'
			continue
		}
		mut ioc_type := model.ioc_type_from(any_str(entry['ioc_type'] or { json2.Any('') }))
		if ioc_type == .unknown {
			ioc_type = model.ioc_type_from(any_str(entry['type'] or { json2.Any('') }))
		}
		if ioc_type == .unknown && feed.ioc_type != '' {
			ioc_type = model.ioc_type_from(feed.ioc_type)
		}
		if ioc_type == .unknown {
			ioc_type = model.guess_ioc_type(value)
		}
		threat_type := any_str(entry['threat_type'] or { json2.Any('') })
		malware := any_str(entry['malware'] or { json2.Any('') })
		mut verdict := base_verdict(feed)
		if threat_type.to_lower().contains('botnet') || threat_type.to_lower().contains('payload')
			|| malware != '' {
			verdict = .malicious
		}
		confidence := any_f64(entry['confidence_level'] or { json2.Any(f64(0)) })
		mut first := model.parse_ts(any_str(entry['first_seen'] or { json2.Any('') })) or {
			time.unix(0)
		}
		if first.is_zero() {
			first = model.parse_ts(any_str(entry['first_seen_utc'] or { json2.Any('') })) or {
				time.unix(0)
			}
		}
		last := model.parse_ts(any_str(entry['last_seen'] or { json2.Any('') })) or { first }
		mut tags := []string{}
		if threat_type != '' {
			tags << threat_type
		}
		if malware != '' {
			tags << malware.to_lower()
		}
		tags << any_tags(entry['tags'] or { json2.Any('') })
		mut note := '${feed.name}'
		if threat_type != '' {
			note += ': ${threat_type}'
		}
		if malware != '' {
			note += ' (${malware})'
		}
		mut ioc := build_ioc(feed, ioc_type, value, verdict, feed_tags(feed, tags), note, first,
			last) or {
			parsed.errors << 'unusable json ioc "${value}"'
			continue
		}
		if confidence > 0 {
			ioc.confidence = confidence / 100.0
		}
		parsed.items << ioc
	}
	return parsed
}

// extract_entries walks common wrapper shapes: array, {"data":[...]},
// {"vulnerabilities":[...]}, or an id-keyed object of entries.
fn extract_entries(doc json2.Any, depth int) []map[string]json2.Any {
	if depth > 3 {
		return []
	}
	arr := any_list(doc)
	if arr.len > 0 {
		mut out := []map[string]json2.Any{}
		for item in arr {
			if m := any_map(item) {
				out << m
			}
		}
		return out
	}
	obj := any_map(doc) or { return [] }
	if obj.len == 0 {
		return []
	}
	for _, key in ['data', 'results', 'items', 'indicators'] {
		if inner := obj[key] {
			sub := extract_entries(inner, depth + 1)
			if sub.len > 0 {
				return sub
			}
		}
	}
	// id-keyed object of entries (ThreatFox export style)
	mut nested := []map[string]json2.Any{}
	for _, v in obj {
		m := any_map(v) or { continue }
		if 'ioc' in m.keys() || 'value' in m.keys() || 'indicator' in m.keys() {
			nested << m
		}
	}
	if nested.len > 0 {
		return nested
	}
	return [obj]
}

fn any_list(v json2.Any) []json2.Any {
	match v {
		[]json2.Any {
			return v
		}
		else {
			return []
		}
	}
}

fn any_map(v json2.Any) ?map[string]json2.Any {
	match v {
		map[string]json2.Any {
			return v
		}
		else {
			return none
		}
	}
}

fn any_str(v json2.Any) string {
	match v {
		string {
			return v
		}
		bool {
			return if v { 'true' } else { 'false' }
		}
		f64 {
			return trim_num(v)
		}
		f32 {
			return trim_num(f64(v))
		}
		i64 {
			return '${v}'
		}
		int {
			return '${v}'
		}
		else {
			return ''
		}
	}
}

fn any_f64(v json2.Any) f64 {
	match v {
		f64 {
			return v
		}
		f32 {
			return f64(v)
		}
		i64 {
			return f64(v)
		}
		int {
			return f64(v)
		}
		string {
			return v.f64()
		}
		else {
			return f64(0)
		}
	}
}

fn trim_num(v f64) string {
	s := '${v}'
	if s.ends_with('.0') {
		return s[..s.len - 2]
	}
	return s
}

fn any_tags(v json2.Any) []string {
	mut tags := []string{}
	match v {
		string {
			for part in v.split(',') {
				t := part.trim_space()
				if t != '' {
					tags << t
				}
			}
		}
		[]json2.Any {
			for item in v {
				t := any_str(item).trim_space()
				if t != '' {
					tags << t
				}
			}
		}
		else {}
	}
	return tags
}
