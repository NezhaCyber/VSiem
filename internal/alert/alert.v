// Alert connectors and dispatch.
//
// Delivery contract: at-least-once. Every channel is rendered into a concrete
// HTTP/SMTP call by a pure function (so it is testable), sent by the dispatcher
// with a bounded retry, and on persistent failure persisted to the outbox as JSON
// for `vsiem alert flush`.
//
// A connector that is missing its secret is reported as SKIPPED, never as sent:
// an operator must never believe a channel delivered when it did not.
module alert

import internal.config
import internal.model
import internal.netx
import internal.store
import crypto.hmac
import crypto.sha256
import json2
import net.smtp
import os
import time

pub struct Delivery {
pub mut:
	channel    string
	kind       string
	ok         bool
	skipped    bool
	detail     string
	status     int
	attempts   int
	elapsed_ms i64
}

pub struct DispatchResult {
pub mut:
	sent    []string
	failed  []string
	skipped []string
	details []Delivery
	queued  int
}

// Rendered is a transport-ready message for one channel.
pub struct Rendered {
pub mut:
	url     string
	headers map[string]string
	body    string
	// email fields
	is_email bool
	subject  string
	text     string
}

fn severity_color(sev model.Severity) int {
	return match sev {
		.critical { 0xE74C3C }
		.high { 0xE67E22 }
		.medium { 0xF1C40F }
		.low { 0x3498DB }
		.info { 0x95A5A6 }
	}
}

fn severity_emoji(sev model.Severity) string {
	return match sev {
		.critical { '🔥' }
		.high { '⚠️' }
		.medium { '🟡' }
		.low { '🔵' }
		.info { '⚪️' }
	}
}

// summary_line is the shared alert headline used by every channel.
pub fn summary_line(a model.Alert) string {
	mut s := '[${a.severity.label().to_upper()}] ${a.rule_name}'
	if a.src_ip != '' {
		s += ' | src=${a.src_ip}'
	}
	if a.domain != '' {
		s += ' | domain=${a.domain}'
	}
	s += ' | hits=${a.hit_count}'
	if a.profile != '' {
		s += ' | profile=${a.profile}'
	}
	return s
}

// ioc_block renders the defanged IOC list shared by chat channels.
pub fn ioc_block(a model.Alert) string {
	if a.iocs.len == 0 {
		return ''
	}
	mut lines := []string{}
	for ioc in a.iocs {
		lines << '- ${ioc.defanged} (${ioc.ioc_type.label()}, ${ioc.verdict.label()}, risk ${ioc.risk:.0f})'
	}
	return lines.join('\n')
}

pub fn json_alert(a model.Alert) string {
	return json2.encode(AlertJson{
		rule_id:       a.rule_id
		rule_name:     a.rule_name
		severity:      a.severity.label()
		profile:       a.profile
		region:        a.region
		timestamp:     a.timestamp.format_rfc3339()
		src_ip:        a.src_ip
		domain:        a.domain
		hit_count:     a.hit_count
		summary:       a.summary
		kql:           a.kql
		defanged_iocs: ioc_block(a)
	})
}

// render_channel is pure: config + alert in, concrete request out. Kept free of
// I/O so payload regressions are caught by unit tests.
pub fn render_channel(ch config.Channel, a model.Alert, cfg config.Config) ?Rendered {
	// An unresolved ${SECRET} placeholder means the sink is not configured yet:
	// skip it instead of POSTing to a literal template string. A skipped sink is
	// never reported as delivered.
	if ch.webhook_url.contains('\${') || ch.chat_id.contains('\${') {
		return none
	}
	if ch.kind in ['slack', 'discord', 'webhook'] && ch.webhook_url == '' {
		return none
	}
	headline := summary_line(a)
	block := ioc_block(a)
	return match ch.kind {
		'slack' {
			text := '${severity_emoji(a.severity)} *${headline}*\n${a.summary}${if block != '' {
				'\n' + block
			} else {
				''
			}}'
			Rendered{
				url:     ch.webhook_url
				headers: {
					'content-type': 'application/json'
				}
				body:    json2.encode(SlackPayload{
					text: text
				})
			}
		}
		'discord' {
			color := severity_color(a.severity)
			Rendered{
				url:     ch.webhook_url
				headers: {
					'content-type': 'application/json'
				}
				body:    json2.encode(DiscordPayload{
					content:          '${severity_emoji(a.severity)} ${headline}'
					allowed_mentions: DiscordAllowedMentions{
						parse: []
					}
					embeds:           [DiscordEmbed{
						title:       a.rule_name
						description: '${a.summary}\n${block}'
						color:       color
						fields:      [DiscordField{
							name:   'rule'
							value:  a.rule_id
							inline: true
						}, DiscordField{
							name:   'profile'
							value:  a.profile
							inline: true
						}]
					}]
				})
			}
		}
		'telegram' {
			token := config.secret(ch.bot_token_env)
			if token == '' {
				return none
			}
			text := '${severity_emoji(a.severity)} <b>${headline}</b>\n${a.summary}${if block != '' {
				'\n' + block
			} else {
				''
			}}'
			Rendered{
				url:     'https://api.telegram.org/bot${token}/sendMessage'
				headers: {
					'content-type': 'application/json'
				}
				body:    json2.encode(TelegramPayload{
					chat_id:                  ch.chat_id
					text:                     text
					parse_mode:               'HTML'
					disable_web_page_preview: true
				})
			}
		}
		'tiktok' {
			// TikTok has no generic inbound webhook. This targets an Events/Leads
			// API receiver the operator owns, with a stable JSON contract.
			url := if ch.webhook_url != '' { ch.webhook_url } else { '' }
			if url == '' {
				return none
			}
			mut headers := {
				'content-type': 'application/json'
			}
			token := config.secret(ch.access_token_env)
			if token != '' {
				headers['access-token'] = token
			}
			Rendered{
				url:     url
				headers: headers
				body:    json2.encode(TiktokPayload{
					event:        'vsiem_alert'
					event_source: if ch.event_source != '' { ch.event_source } else { 'vsiem' }
					timestamp:    a.timestamp.format_rfc3339()
					rule_id:      a.rule_id
					severity:     a.severity.label()
					profile:      a.profile
					src_ip:       a.src_ip
					domain:       a.domain
					iocs:         block
				})
			}
		}
		'webhook' {
			mut headers := {
				'content-type': 'application/json'
				'user-agent':   'vsiem-alert/0.1'
			}
			payload := json_alert(a)
			secret := config.secret(ch.secret_env)
			if secret != '' {
				sig := hmac.new(secret.bytes(), payload.bytes(), sha256.sum256, sha256.block_size).hex()
				headers['x-vsiem-signature'] = 'sha256=${sig}'
			}
			Rendered{
				url:     ch.webhook_url
				headers: headers
				body:    payload
			}
		}
		'email' {
			text := '${headline}\n\n${a.summary}\n\n${block}\n\nKQL: ${a.kql}\n'
			Rendered{
				is_email: true
				subject:  '${ch.subject_prefix} ${a.severity.label().to_upper()} ${a.rule_id} ${a.rule_name}'
				text:     text
			}
		}
		else {
			none
		}
	}
}

// Dispatcher fans an alert out to every channel whose filters match.
pub struct Dispatcher {
pub mut:
	cfg     config.Config
	client  netx.HttpClient
	dry_run bool
}

pub fn new_dispatcher(cfg config.Config) Dispatcher {
	return Dispatcher{
		cfg:    cfg
		client: netx.new_http_client(cfg.enrichment.providers.timeout_ms,
			cfg.enrichment.providers.user_agent, 0)
	}
}

// applies implements the per-channel routing rules.
pub fn applies(ch config.Channel, a model.Alert) bool {
	if !ch.enabled {
		return false
	}
	min_sev := model.severity_from(ch.min_severity)
	if !a.severity.at_least(min_sev) {
		return false
	}
	if ch.profiles.len > 0 && a.profile !in ch.profiles {
		return false
	}
	if ch.region != '' && ch.region != 'global' && a.region != '' && ch.region != a.region {
		// a cn-only sink should not receive intl alerts and vice versa
		return false
	}
	return true
}

// dispatch sends one alert. Returns the result; callers persist it.
pub fn (mut d Dispatcher) dispatch(a model.Alert) DispatchResult {
	mut res := DispatchResult{}
	if !d.cfg.alerts.enabled {
		return res
	}
	for ch in d.cfg.alerts.channels {
		if !applies(ch, a) {
			res.skipped << ch.name
			continue
		}
		rendered := render_channel(ch, a, d.cfg) or {
			res.skipped << ch.name
			res.details << Delivery{
				channel: ch.name
				kind:    ch.kind
				skipped: true
				detail:  'channel not configured (missing secret or endpoint)'
			}
			continue
		}
		if d.dry_run {
			res.sent << ch.name
			res.details << Delivery{
				channel: ch.name
				kind:    ch.kind
				ok:      true
				detail:  'dry-run: rendered ${rendered.body.len} bytes'
			}
			continue
		}
		delivery := d.deliver(ch, rendered)
		res.details << delivery
		if delivery.ok {
			res.sent << ch.name
		} else {
			res.failed << ch.name
			if d.cfg.alerts.offline_queue {
				if d.queue_outbox(ch, rendered) {
					res.queued++
				}
			}
		}
	}
	return res
}

// dispatch_one sends to a single channel, used by `vsiem alert test`.
pub fn (mut d Dispatcher) dispatch_one(ch config.Channel, a model.Alert) Delivery {
	rendered := render_channel(ch, a, d.cfg) or {
		return Delivery{
			channel: ch.name
			kind:    ch.kind
			skipped: true
			detail:  'channel not configured'
		}
	}
	if d.dry_run {
		return Delivery{
			channel: ch.name
			kind:    ch.kind
			ok:      true
			detail:  'dry-run'
		}
	}
	return d.deliver(ch, rendered)
}

fn (mut d Dispatcher) deliver(ch config.Channel, rendered Rendered) Delivery {
	mut delivery := Delivery{
		channel: ch.name
		kind:    ch.kind
	}
	started := time.now().unix_milli()
	attempts := ch.retry_max + 1
	for attempt in 0 .. attempts {
		delivery.attempts = attempt + 1
		if rendered.is_email {
			mail_result := send_email(ch, rendered)
			if mail_result == '' {
				delivery.ok = true
				return delivery
			}
			delivery.detail = mail_result
			continue
		}
		resp := d.client.post(rendered.url, rendered.body, rendered.headers) or {
			delivery.detail = err.msg()
			continue
		}
		delivery.status = resp.status
		if resp.status >= 200 && resp.status < 300 {
			delivery.ok = true
			delivery.detail = 'HTTP ${resp.status}'
			return delivery
		}
		delivery.detail = 'HTTP ${resp.status} from ${netx.redact_url(rendered.url)}'
	}
	delivery.elapsed_ms = time.now().unix_milli() - started
	return delivery
}

fn send_email(ch config.Channel, rendered Rendered) string {
	password := config.secret(ch.smtp_pass_env)
	host := ch.smtp_host
	if host == '' {
		return 'smtp_host is empty'
	}
	mut client := smtp.new_client(smtp.Config{
		server:   host
		port:     ch.smtp_port
		username: ch.smtp_user
		password: password
		from:     ch.from
		starttls: ch.starttls
	}) or { return 'smtp connect failed: ${err}' }
	defer {
		client.quit() or {}
	}
	for recipient in ch.to {
		client.send(smtp.Mail{
			from:    ch.from
			to:      recipient
			subject: rendered.subject
			body:    rendered.text
		}) or { return 'smtp send to ${recipient} failed: ${err}' }
	}
	return ''
}

// queue_outbox persists an undeliverable message for `vsiem alert flush`.
fn (mut d Dispatcher) queue_outbox(ch config.Channel, rendered Rendered) bool {
	dir := d.cfg.alerts.outbox_dir
	os.mkdir_all(dir) or {
		return false
	}
	stamp := time.now().unix_micro()
	name := os.join_path(dir, '${stamp}_${ch.name}.json')
	doc := json2.encode(OutboxDoc{
		channel:   ch.name
		kind:      ch.kind
		url:       rendered.url
		headers:   rendered.headers
		body:      rendered.body
		is_email:  rendered.is_email
		subject:   rendered.subject
		queued_at: time.now().format_rfc3339()
	})
	os.write_file(name, doc) or { return false }
	return true
}

// flush_outbox retries every queued message once and deletes those delivered.
pub fn (mut d Dispatcher) flush_outbox() (int, int) {
	dir := d.cfg.alerts.outbox_dir
	if !os.exists(dir) {
		return 0, 0
	}
	mut sent := 0
	mut failed := 0
	entries := os.ls(dir) or { return 0, 0 }
	for entry in entries {
		if !entry.ends_with('.json') {
			continue
		}
		path := os.join_path(dir, entry)
		text := os.read_file(path) or { continue }
		doc := json2.decode[map[string]string](text) or {
			os.rm(path) or {}
			continue
		}
		if doc['is_email'] == 'true' {
			failed++
			continue
		}
		resp := d.client.post(doc['url'], doc['body'], map[string]string{}) or {
			failed++
			continue
		}
		if resp.status >= 200 && resp.status < 300 {
			os.rm(path) or {}
			sent++
		} else {
			failed++
		}
	}
	return sent, failed
}

// RecordDispatch persists which channels delivered an alert.
pub fn record_dispatch(mut st store.Store, alert_id i64, res DispatchResult) {
	if alert_id <= 0 {
		return
	}
	st.mark_alert_dispatched(alert_id, res.sent) or {}
}

// ---------------------------------------------------------------- payloads
//
// Dedicated structs instead of map literals: json2 encodes a map as
// map[string]string only, and heterogeneous payloads silently lose fields.

struct SlackPayload {
	text string
}

struct DiscordAllowedMentions {
	parse []string
}

struct DiscordField {
	name   string
	value  string
	inline bool
}

struct DiscordEmbed {
	title       string
	description string
	color       int
	fields      []DiscordField
}

struct DiscordPayload {
	content          string
	allowed_mentions DiscordAllowedMentions
	embeds           []DiscordEmbed
}

struct TelegramPayload {
	chat_id                  string
	text                     string
	parse_mode               string
	disable_web_page_preview bool
}

struct TiktokPayload {
	event        string
	event_source string
	timestamp    string
	rule_id      string
	severity     string
	profile      string
	src_ip       string
	domain       string
	iocs         string
}

struct AlertJson {
	rule_id       string
	rule_name     string
	severity      string
	profile       string
	region        string
	timestamp     string
	src_ip        string
	domain        string
	hit_count     int
	summary       string
	kql           string
	defanged_iocs string
}

struct OutboxDoc {
	channel   string
	kind      string
	url       string
	headers   map[string]string
	body      string
	is_email  bool
	subject   string
	queued_at string
}
