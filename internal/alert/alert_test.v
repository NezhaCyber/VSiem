module alert

import internal.config
import internal.model
import internal.netx
import os
import time

fn sample_alert() model.Alert {
	return model.Alert{
		timestamp: time.unix(1767225600)
		rule_id:   'AUTH-001'
		rule_name: 'Brute force against a single account'
		profile:   'intl/auth'
		region:    'intl'
		severity:  .critical
		kql:       'AuthLogs | where action == "failed_login"'
		src_ip:    '203.0.113.9'
		domain:    'evil.example.com'
		hit_count: 6
		summary:   'Brute force: 6 rows from 203.0.113.9'
		iocs:      [
			model.IocSummary{
				ioc_type: .domain
				value:    'evil.example.com'
				defanged: 'evil[.]example[.]com'
				verdict:  .malicious
				risk:     88.0
				hits:     3
			},
		]
	}
}

fn base_cfg() config.Config {
	return config.defaults()
}

fn test_slack_payload() {
	ch := config.Channel{
		name:        'soc-slack'
		kind:        'slack'
		webhook_url: 'https://hooks.slack.com/services/x'
	}
	r := render_channel(ch, sample_alert(), base_cfg()) or { panic('render failed') }
	assert r.url == ch.webhook_url
	assert r.headers['content-type'] == 'application/json'
	assert r.body.contains('Brute force')
	assert r.body.contains('evil[.]example[.]com')
	assert r.body.contains('CRITICAL')
}

fn test_discord_payload_has_embed_and_defanged_iocs() {
	ch := config.Channel{
		name:        'p0-discord'
		kind:        'discord'
		webhook_url: 'https://discord.com/api/webhooks/x'
	}
	r := render_channel(ch, sample_alert(), base_cfg()) or { panic('render failed') }
	assert r.body.contains('embeds')
	assert r.body.contains('AUTH-001')
	assert r.body.contains('evil[.]example[.]com')
	assert r.body.contains('15158332')
}

fn test_telegram_requires_token() {
	ch := config.Channel{
		name:          'tg'
		kind:          'telegram'
		bot_token_env: 'VSIEM_TEST_TG_TOKEN'
		chat_id:       '123'
	}
	assert render_channel(ch, sample_alert(), base_cfg()) == none
}

fn test_telegram_payload_with_token() {
	// token is read through the env channel and never stored in config
	os.setenv('VSIEM_TEST_TG_TOKEN', '123:abc', true)
	ch := config.Channel{
		name:          'tg'
		kind:          'telegram'
		bot_token_env: 'VSIEM_TEST_TG_TOKEN'
		chat_id:       '-100123'
	}
	r := render_channel(ch, sample_alert(), base_cfg()) or { panic('render failed') }
	assert r.url.contains('api.telegram.org/bot123:abc/sendMessage')
	assert r.body.contains('parse_mode')
	assert r.body.contains('-100123')
	os.unsetenv('VSIEM_TEST_TG_TOKEN')
}

fn test_tiktok_payload() {
	ch := config.Channel{
		name:         'tiktok-ops'
		kind:         'tiktok'
		webhook_url:  'https://events.example.com/tiktok'
		event_source: 'vsiem_alert'
	}
	r := render_channel(ch, sample_alert(), base_cfg()) or { panic('render failed') }
	assert r.url == ch.webhook_url
	assert r.body.contains('vsiem_alert')
	assert r.body.contains('AUTH-001')
}

fn test_email_payload() {
	ch := config.Channel{
		name:           'ir-mailbox'
		kind:           'email'
		smtp_host:      'smtp.example.cn'
		smtp_port:      587
		from:           'vsiem@example.cn'
		to:             ['ir@example.cn']
		subject_prefix: '[VSiem P0]'
	}
	r := render_channel(ch, sample_alert(), base_cfg()) or { panic('render failed') }
	assert r.is_email
	assert r.subject.contains('[VSiem P0]')
	assert r.subject.contains('AUTH-001')
	assert r.text.contains('evil[.]example[.]com')
}

fn test_webhook_signature_requires_secret_env() {
	ch := config.Channel{
		name:        'soar'
		kind:        'webhook'
		webhook_url: 'https://soar.example/hook'
		secret_env:  'SOAR_HMAC_SECRET'
	}
	r := render_channel(ch, sample_alert(), base_cfg()) or { panic('render failed') }
	assert r.headers['content-type'] == 'application/json'
	// no secret configured -> no signature header, but delivery is still attempted
	assert !('x-vsiem-signature' in r.headers.keys())
	assert r.body.contains('rule_id')
}

fn test_applies_routing() {
	a := sample_alert()
	crit := config.Channel{
		name:         'p0'
		kind:         'discord'
		enabled:      true
		min_severity: 'critical'
		webhook_url:  'https://x'
	}
	assert applies(crit, a)
	high := crit
	mut h := high
	h.min_severity = 'high'
	assert applies(h, a)
	low := crit
	mut l := low
	l.min_severity = 'low'
	assert applies(l, a)

	// disabled channel
	mut off := crit
	off.enabled = false
	assert !applies(off, a)

	// profile filter
	mut prof := crit
	prof.profiles = ['cn/auth']
	assert !applies(prof, a)

	// region filter: a cn-only sink must not receive intl alerts
	mut cn := crit
	cn.region = 'cn'
	assert !applies(cn, a)
}

struct FakeTransport {
	routes map[string]int
}

fn (f &FakeTransport) get(url string, headers map[string]string) !netx.HttpResponse {
	_ = headers
	return netx.HttpResponse{
		status: 200
		body:   'ok'
	}
}

fn (f &FakeTransport) post(url string, body string, headers map[string]string) !netx.HttpResponse {
	_ = body
	_ = headers
	status := f.routes[url] or { 0 }
	if status == 0 {
		return error('connection refused')
	}
	return netx.HttpResponse{
		status: status
		body:   'ok'
	}
}

fn test_placeholder_channel_is_skipped_not_failed() {
	mut cfg := base_cfg()
	cfg.alerts.channels = [
		config.Channel{
			name:         'slack'
			kind:         'slack'
			webhook_url:  '\${SLACK_WEBHOOK_URL}'
			min_severity: 'low'
		},
		config.Channel{
			name:         'discord'
			kind:         'discord'
			webhook_url:  '\${DISCORD_WEBHOOK_URL}'
			min_severity: 'low'
		},
	]
	mut d := new_dispatcher(cfg)
	res := d.dispatch(sample_alert())
	// the sinks are unconfigured: they must be reported skipped, not failed, and
	// must not fill the offline outbox with garbage
	assert res.sent.len == 0
	assert res.failed.len == 0
	assert res.skipped.len == 2
	assert res.queued == 0
	for detail in res.details {
		assert detail.skipped
		assert !detail.ok
	}
}

fn test_dispatcher_dry_run_sends_nothing() {
	mut cfg := base_cfg()
	cfg.alerts.channels = [
		config.Channel{
			name:        'slack'
			kind:        'slack'
			webhook_url: 'https://hooks.example/x'
		},
	]
	mut d := new_dispatcher(cfg)
	d.dry_run = true
	res := d.dispatch(sample_alert())
	assert res.sent == ['slack']
	assert res.failed.len == 0
	assert res.details[0].detail.contains('dry-run')
}
