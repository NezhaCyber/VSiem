module ingest

import internal.config
import internal.model
import internal.store
import os
import time

fn repo_root() string {
	return os.dir(os.dir(os.dir(os.abs_path(@FILE))))
}

fn logs_dir() string {
	return os.join_path(repo_root(), 'testdata', 'logs')
}

fn test_decode_jsonl_normalizes() {
	data := os.read_bytes(os.join_path(logs_dir(), 'auth.jsonl')) or { panic(err) }
	batch := decode_object(data, 'intl/auth', 'auth.jsonl', 'auto', 65536)
	assert batch.errors.len == 0, batch.errors.join('; ')
	assert batch.lines == 7
	assert batch.events.len == 7
	assert batch.format == 'jsonl'
	ev := batch.events[0]
	assert ev.src_ip == '203.0.113.9'
	assert ev.user == 'alice'
	assert ev.action == 'failed_login'
	assert ev.profile == 'intl/auth'
	assert ev.timestamp.unix() > 0
}

fn test_decode_gzip_and_csv() {
	gz := os.read_bytes(os.join_path(logs_dir(), 'auth.jsonl.gz')) or { panic(err) }
	gz_batch := decode_object(gz, 'intl/auth', 'auth.jsonl.gz', 'auto', 65536)
	assert gz_batch.errors.len == 0
	assert gz_batch.events.len == 7

	csv_data := os.read_bytes(os.join_path(logs_dir(), 'sample.csv')) or { panic(err) }
	csv_batch := decode_object(csv_data, 'intl/auth', 'sample.csv', 'auto', 65536)
	assert csv_batch.format == 'csv'
	assert csv_batch.events.len == 6
	assert csv_batch.events[0].src_ip == '203.0.113.55'
	assert csv_batch.events[0].user == 'bob'
	assert csv_batch.events[0].severity == .high
}

fn test_decode_json_array() {
	data := os.read_bytes(os.join_path(logs_dir(), 'sample.json')) or { panic(err) }
	batch := decode_object(data, 'intl/cloudtrail', 'sample.json', 'auto', 65536)
	assert batch.format == 'json'
	assert batch.events.len == 1
	ev := batch.events[0]
	assert ev.src_ip == '203.0.113.77'
	assert ev.action == 'ConsoleLogin'
	assert ev.user.contains('root')
}

fn test_line_size_guard() {
	data := ('{"a":"' + 'x'.repeat(2000) + '"}').bytes()
	batch := decode_object(data, 'intl/auth', 'big.jsonl', 'auto', 100)
	assert batch.events.len == 0
	assert batch.skipped == 1
	assert batch.errors.len == 1
}

fn test_expand_local_uri() {
	files := expand_local_uri('dir://${logs_dir()}') or { panic(err) }
	assert files.len >= 4
	for f in files {
		assert os.is_file(f)
	}
	if _ := expand_local_uri('dir:///nonexistent/vsiem') {
		assert false, 'expected error'
	} else {
		assert err.msg().contains('does not exist')
	}
}

fn test_sqs_eventbridge_refs() {
	body := '{"Records":[{"eventSource":"aws:s3","s3":{"bucket":{"name":"vsiem-extra-logs"},"object":{"key":"logs/2026/01/01/auth.jsonl.gz"}}}]}'
	refs := extract_s3_refs(body)
	assert refs.len == 1
	assert refs[0].bucket == 'vsiem-extra-logs'
	assert refs[0].key == 'logs/2026/01/01/auth.jsonl.gz'
}

fn test_sqs_sns_wrapped_refs() {
	inner := '{"Records":[{"s3":{"bucket":{"name":"extra"},"object":{"key":"logs/x.jsonl"}}}]}'
	body := '{"Type":"Notification","Message":${json_quote(inner)}}'
	refs := extract_s3_refs(body)
	assert refs.len == 1
	assert refs[0].key == 'logs/x.jsonl'
}

fn json_quote(s string) string {
	mut out := '"'
	for c in s {
		if c == `"` {
			out += '\\"'
		} else {
			out += c.ascii_str()
		}
	}
	return out + '"'
}

fn test_sqs_body_without_refs() {
	assert extract_s3_refs('{"hello":"world"}').len == 0
	assert extract_s3_refs('not json').len == 0
}

fn test_xml_values_and_unescape() {
	body := '<ReceiveMessageResponse><ReceiveMessageResult><Message><Body>{"a":&quot;1&quot;}</Body><ReceiptHandle>abc==</ReceiptHandle></Message></ReceiveMessageResult></ReceiveMessageResponse>'
	bodies := xml_values(body, 'Body')
	assert bodies.len == 1
	assert xml_unescape(bodies[0]) == '{"a":"1"}'
	receipts := xml_values(body, 'ReceiptHandle')
	assert receipts.len == 1
	assert receipts[0] == 'abc=='
	assert xml_values(body, 'Nope').len == 0
}

// ---------------------------------------------------------------- pipeline

fn pipeline_cfg(dir string) config.Config {
	mut cfg := config.defaults()
	cfg.deployment.data_dir = dir
	cfg.deployment.db_path = os.join_path(dir, 'vsiem.db')
	cfg.alerts.outbox_dir = os.join_path(dir, 'outbox')
	cfg.alerts.offline_queue = false
	cfg.alerts.channels = []
	cfg.enrichment.enabled = true
	cfg.enrichment.sync_feeds = false
	cfg.enrichment.providers.intl = config.RegionProviders{
		enabled: false
	}
	cfg.enrichment.providers.cn = config.RegionProviders{
		enabled: false
	}
	cfg.detection.profiles_dir = os.join_path(repo_root(), 'config', 'profiles')
	cfg.detection.active_profiles = ['intl/auth', 'intl/dns_proxy']
	cfg.detection.min_severity = 'low'
	return cfg
}

fn test_pipeline_end_to_end() {
	dir := os.join_path(os.temp_dir(), 'vsiem_pipe_${time.now().unix_micro()}')
	os.mkdir_all(dir) or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	cfg := pipeline_cfg(dir)
	mut p := new_pipeline(cfg) or { panic(err) }
	defer { p.close() }
	// seed IOC database so enrichment has something to match
	(p.store.upsert_iocs([
		model.Ioc{
			ioc_type: .domain
			value:    'evil.example.com'
			verdict:  .malicious
			risk:     88.0
		},
		model.Ioc{
			ioc_type: .domain
			value:    'x.evil.com'
			verdict:  .malicious
			risk:     80.0
		},
		model.Ioc{
			ioc_type: .domain
			value:    'y.evil.com'
			verdict:  .malicious
			risk:     75.0
		},
	], 'test') or { panic(err) })
	(p.refresh_index() or { panic(err) })

	stats := p.ingest_local('dir://${logs_dir()}', '') or { panic(err) }
	assert stats.errors.len == 0, stats.errors.join('; ')
	assert stats.files >= 4
	assert stats.events >= 19
	assert stats.matched >= 1
	assert stats.alerts >= 1
	assert stats.lines >= stats.events

	assert p.store.count_events(model.EventFilter{}) >= 19
	assert p.store.count_alerts() >= 1

	// IOC hits were flushed
	ioc := p.store.get_ioc(.domain, 'evil.example.com') or { panic('ioc missing') }
	assert ioc.hit_count >= 1

	// stored events carry enrichment
	matched := p.store.query_events(model.EventFilter{
		ioc_only: true
		limit:    50
	})
	assert matched.len >= 1

	// zero alarm channels configured: alerts are still detected and stored,
	// nothing is dispatched, nothing is queued and no outbox dir is created
	assert stats.dispatched == 0
	assert stats.queued == 0
	outbox := os.join_path(dir, 'outbox')
	if os.exists(outbox) {
		assert (os.ls(outbox) or { [] }).len == 0
	}

	// second identical run: events accumulate, alerts are suppressed by cooldown
	before_alerts := p.store.count_alerts()
	stats2 := p.ingest_local('dir://${logs_dir()}', '') or { panic(err) }
	assert stats2.events >= 19
	assert p.store.count_alerts() == before_alerts, 'cooldown should suppress duplicate alerts'
}

fn test_pipeline_rejects_bad_config() {
	mut cfg := config.defaults()
	cfg.deployment.db_path = os.join_path(os.temp_dir(), 'vsiem_bad.db')
	cfg.detection.active_profiles = ['intl/does_not_exist']
	if _ := new_pipeline(cfg) {
		assert false, 'expected profile load failure'
	} else {
		assert err.msg().contains('does_not_exist') || err.msg().contains('profile not found')
	}
}
