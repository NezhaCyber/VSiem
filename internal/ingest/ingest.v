// Ingestion: object decoding, local/S3 readers and SQS polling.
//
// The S3 bucket is the "extra" log drop: EventBridge -> SQS notifies the daemon,
// the daemon lists/reads the referenced object, decodes it into canonical events
// and hands them to the pipeline.
//
// Everything here is bounded: max object size, max line size, max errors kept.
// A hostile or corrupt object degrades to a counted error, never an OOM.
module ingest

import compress.gzip
import encoding.csv
import internal.config
import internal.model
import internal.netx
import json2
import net.s3
import os
import time

pub const gzip_magic = [u8(0x1f), u8(0x8b)]
pub const max_object_bytes = 256 * 1024 * 1024

pub struct Batch {
pub mut:
	events  []model.Event
	lines   int
	skipped int
	errors  []string
	files   int
	bytes   i64
	format  string
	source  string
}

fn push_error(mut batch Batch, msg string) {
	if batch.errors.len < 20 {
		batch.errors << msg
	}
}

// decode_object turns raw bytes (optionally gzipped) into events.
pub fn decode_object(data []u8, profile string, source_name string, declared_format string,
	max_line_bytes int) Batch {
	mut batch := Batch{
		source: source_name
		bytes:  i64(data.len)
		files:  1
	}
	payload := if data.len >= 2 && data[0] == gzip_magic[0] && data[1] == gzip_magic[1] {
		gzip.decompress(data) or {
			push_error(mut batch, 'gzip decode failed: ${err}')
			return batch
		}
	} else {
		data
	}
	if payload.len > max_object_bytes {
		push_error(mut batch, 'object larger than ${max_object_bytes} bytes, refusing to parse')
		return batch
	}
	text := payload.bytestr()
	format := resolve_format(text, source_name, declared_format)
	batch.format = format
	hints := model.Hints{
		profile: profile
		source:  source_name
		format:  format
	}
	match format {
		'json' { decode_json(text, hints, mut batch) }
		'csv' { decode_csv(text, hints, mut batch, max_line_bytes) }
		else { decode_lines(text, hints, mut batch, max_line_bytes) }
	}
	return batch
}

fn resolve_format(text string, source_name string, declared string) string {
	d := declared.trim_space().to_lower()
	if d in ['json', 'jsonl', 'csv', 'text'] {
		return d
	}
	lower := source_name.to_lower()
	if lower.ends_with('.jsonl') || lower.ends_with('.ndjson') {
		return 'jsonl'
	}
	if lower.ends_with('.json') {
		return 'json'
	}
	if lower.ends_with('.csv') {
		return 'csv'
	}
	trimmed := text.trim_space()
	if trimmed.starts_with('{') && !trimmed.contains('\n') {
		return 'json'
	}
	if trimmed.starts_with('{') {
		return 'jsonl'
	}
	first := trimmed.split_into_lines()[0]
	if first.contains(',') {
		return 'csv'
	}
	return 'text'
}

fn decode_lines(text string, hints model.Hints, mut batch Batch, max_line_bytes int) {
	for line in text.split_into_lines() {
		t := line.trim_space()
		if t == '' {
			continue
		}
		batch.lines++
		if max_line_bytes > 0 && line.len > max_line_bytes {
			batch.skipped++
			push_error(mut batch, 'line of ${line.len} bytes exceeds max_line_bytes')
			continue
		}
		batch.events << model.normalize_line(line, hints)
	}
}

fn decode_json(text string, hints model.Hints, mut batch Batch) {
	doc := json2.decode[json2.Any](text) or {
		push_error(mut batch, 'json decode failed: ${err}')
		return
	}
	items := match doc {
		[]json2.Any { doc }
		else { []json2.Any{} }
	}
	if items.len > 0 {
		for item in items {
			batch.lines++
			obj := match item {
				map[string]json2.Any { item }
				else { continue }
			}
			encoded := json2.encode(obj)
			batch.events << model.normalize_line(encoded, hints)
		}
		return
	}
	batch.lines++
	batch.events << model.normalize_line(text, hints)
}

fn decode_csv(text string, hints model.Hints, mut batch Batch, max_line_bytes int) {
	mut reader := csv.new_reader(text)
	header := reader.read() or {
		push_error(mut batch, 'csv header unreadable')
		return
	}
	mut cols := []string{cap: header.len}
	for h in header {
		cols << h.trim_space().to_lower()
	}
	for {
		row := reader.read() or { break }
		batch.lines++
		if max_line_bytes > 0 && row.join(',').len > max_line_bytes {
			batch.skipped++
			continue
		}
		mut fields := map[string]string{}
		for i, value in row {
			if i < cols.len && cols[i] != '' {
				fields[cols[i]] = value
			}
		}
		batch.events << model.event_from_map(fields, hints)
	}
}

// ---------------------------------------------------------------- local

// expand_local_uri resolves dir:// and file:// URIs into file paths.
pub fn expand_local_uri(uri string) ![]string {
	path := uri.replace('dir://', '').replace('file://', '')
	if !os.exists(path) {
		return error('source path does not exist: ${path}')
	}
	if os.is_file(path) {
		return [path]
	}
	mut files := []string{}
	walk_dir(path, mut files) or { return error('cannot walk ${path}: ${err}') }
	files.sort()
	return files
}

fn walk_dir(dir string, mut files []string) ! {
	for entry in os.ls(dir) or { return err } {
		full := os.join_path(dir, entry)
		if os.is_dir(full) {
			walk_dir(full, mut files) or { continue }
			continue
		}
		if should_read_file(entry) {
			files << full
		}
	}
}

fn should_read_file(name string) bool {
	lower := name.to_lower()
	for suffix in ['.json', '.jsonl', '.ndjson', '.gz', '.csv', '.log', '.txt'] {
		if lower.ends_with(suffix) {
			return true
		}
	}
	return false
}

// read_local_file honours the gzip extension by letting decode_object sniff it.
pub fn read_local_file(path string) ![]u8 {
	return os.read_bytes(path)!
}

// ---------------------------------------------------------------- S3

pub fn s3_client(cfg config.Config) !s3.Client {
	creds := s3.Credentials{
		access_key_id:     config.secret(cfg.ingest.s3.access_key_env)
		secret_access_key: config.secret(cfg.ingest.s3.secret_key_env)
		session_token:     config.secret(cfg.ingest.s3.session_env)
		region:            cfg.ingest.s3.region
		bucket:            cfg.ingest.s3.bucket
		endpoint:          cfg.ingest.s3.endpoint
	}
	if creds.access_key_id == '' || creds.secret_access_key == '' {
		return error('no S3 credentials in ${cfg.ingest.s3.access_key_env}/${cfg.ingest.s3.secret_key_env}')
	}
	return s3.new_client(creds)
}

// list_s3_objects pages ListObjectsV2 up to max objects.
pub fn list_s3_objects(cfg config.Config, max int) ![]s3.ObjectInfo {
	client := s3_client(cfg)!
	mut objects := []s3.ObjectInfo{}
	mut token := ''
	for {
		result := client.list(s3.ListOptions{
			prefix:             cfg.ingest.s3.prefix
			continuation_token: token
			max_keys:           1000
		})!
		for obj in result.objects {
			if obj.key.ends_with('/') {
				continue
			}
			objects << obj
			if objects.len >= max {
				return objects
			}
		}
		if !result.is_truncated || result.next_continuation_token == '' {
			break
		}
		token = result.next_continuation_token
	}
	return objects
}

pub fn fetch_s3_object(cfg config.Config, key string) ![]u8 {
	client := s3_client(cfg)!
	return client.get(key)!
}

// ---------------------------------------------------------------- SQS

pub struct SqsMessage {
pub:
	body    string
	receipt string
}

pub struct S3Ref {
pub:
	bucket string
	key    string
}

fn sqs_credentials(cfg config.Config) netx.AwsCredentials {
	return netx.AwsCredentials{
		access_key_id:     config.secret(cfg.ingest.sqs.access_key_env)
		secret_access_key: config.secret(cfg.ingest.sqs.secret_key_env)
		region:            cfg.ingest.sqs.region
	}
}

fn sqs_post(cfg config.Config, form map[string]string) !string {
	url := cfg.ingest.sqs.queue_url
	if url == '' {
		return error('ingest.sqs.queue_url is empty')
	}
	parsed := netx.parse_url(url)!
	mut body := ''
	mut keys := form.keys()
	keys.sort()
	for i, k in keys {
		if i > 0 {
			body += '&'
		}
		body += '${netx.percent_encode(k)}=${netx.percent_encode(form[k])}'
	}
	signed := netx.sign_aws_v4(sqs_credentials(cfg), netx.SignInput{
		method:  'POST'
		host:    parsed.host
		path:    parsed.path
		query:   parsed.query
		payload: body
		service: 'sqs'
		headers: {
			'content-type': 'application/x-www-form-urlencoded'
		}
	})!
	mut client := netx.HttpClient{
		timeout_ms: 30000
		user_agent: 'vsiem-ingest/0.1'
		retries:    0
	}
	// net.http sets Host from the URL, so drop the signed copy to avoid a
	// duplicate, mismatched header.
	resp := client.post(url, body, without_key(signed, 'host'))!
	return resp.body
}

fn without_key(m map[string]string, key string) map[string]string {
	mut out := map[string]string{}
	for k, v in m {
		if k != key {
			out[k] = v
		}
	}
	return out
}

pub fn receive_messages(cfg config.Config, max int) ![]SqsMessage {
	count := if max <= 0 || max > 10 { 10 } else { max }
	body := sqs_post(cfg, {
		'Action':              'ReceiveMessage'
		'Version':             '2012-11-05'
		'MaxNumberOfMessages': '${count}'
		'WaitTimeSeconds':     '${cfg.ingest.sqs.wait_seconds}'
		'VisibilityTimeout':   '${cfg.ingest.sqs.visibility_timeout}'
	})!
	mut out := []SqsMessage{}
	bodies := xml_values(body, 'Body')
	receipts := xml_values(body, 'ReceiptHandle')
	for i, b in bodies {
		receipt := if i < receipts.len { receipts[i] } else { '' }
		out << SqsMessage{
			body:    xml_unescape(b)
			receipt: xml_unescape(receipt)
		}
	}
	return out
}

pub fn delete_message(cfg config.Config, receipt string) ! {
	if receipt == '' {
		return
	}
	sqs_post(cfg, {
		'Action':        'DeleteMessage'
		'Version':       '2012-11-05'
		'ReceiptHandle': receipt
	})!
}

// extract_s3_refs pulls bucket/key pairs out of SQS message bodies: raw
// EventBridge S3 notifications, SNS-wrapped notifications, or plain JSON.
pub fn extract_s3_refs(body string) []S3Ref {
	mut out := []S3Ref{}
	doc := json2.decode[json2.Any](body) or { return out }
	collect_s3_refs(doc, mut out, 0)
	if out.len == 0 {
		// SNS envelope: the real payload is a JSON string inside Message
		if inner := find_str(doc, 'Message', 0) {
			if decoded := json2.decode[json2.Any](inner) {
				collect_s3_refs(decoded, mut out, 0)
			}
		}
	}
	return out
}

fn as_map(v json2.Any) ?map[string]json2.Any {
	match v {
		map[string]json2.Any {
			return v
		}
		else {
			return none
		}
	}
}

fn as_list(v json2.Any) []json2.Any {
	match v {
		[]json2.Any {
			return v
		}
		else {
			return []
		}
	}
}

fn collect_s3_refs(v json2.Any, mut out []S3Ref, depth int) {
	if depth > 6 {
		return
	}
	obj := as_map(v) or { return }
	if s3_value := obj['s3'] {
		s3map := as_map(s3_value) or { map[string]json2.Any{} }
		mut bucket := ''
		mut key := ''
		if b := s3map['bucket'] {
			bm := as_map(b) or { map[string]json2.Any{} }
			bucket = any_to_str(bm['name'] or { json2.Any('') })
		}
		if o := s3map['object'] {
			om := as_map(o) or { map[string]json2.Any{} }
			key = any_to_str(om['key'] or { json2.Any('') })
		}
		if bucket != '' && key != '' {
			out << S3Ref{
				bucket: bucket
				key:    key
			}
		}
		return
	}
	if records := obj['Records'] {
		for r in as_list(records) {
			collect_s3_refs(r, mut out, depth + 1)
		}
		return
	}
	for _, sub in obj {
		collect_s3_refs(sub, mut out, depth + 1)
	}
}

fn any_to_str(v json2.Any) string {
	match v {
		string {
			return v
		}
		else {
			return ''
		}
	}
}

fn find_str(v json2.Any, key string, depth int) ?string {
	if depth > 4 {
		return none
	}
	match v {
		map[string]json2.Any {
			if found := v[key] {
				return any_to_str(found)
			}
			for _, sub in v {
				if hit := find_str(sub, key, depth + 1) {
					return hit
				}
			}
		}
		else {}
	}
	return none
}

// ---------------------------------------------------------------- XML

// xml_values extracts the text of every <tag>...</tag> pair. SQS uses a rigid
// schema; a scanner is smaller and more predictable than a full XML parser.
pub fn xml_values(body string, tag string) []string {
	mut out := []string{}
	open := '<${tag}>'
	close := '</${tag}>'
	mut rest := body
	for {
		start := rest.index(open) or { break }
		inner_start := start + open.len
		end := rest.index_after(close, inner_start) or { break }
		out << rest[inner_start..end]
		rest = rest[end + close.len..]
	}
	return out
}

pub fn xml_unescape(s string) string {
	return s.replace('&lt;', '<').replace('&gt;', '>').replace('&quot;', '"')
		.replace('&apos;', "'").replace('&amp;', '&')
}
