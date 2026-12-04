// The terminal UI: a pure renderer plus a thin term.ui shell.
//
// The renderer is intentionally pure -- ViewModel + width/height in, styled lines
// out -- because that is what makes the interface testable and screenshot-able in
// CI (`vsiem tui --dump`). The term.ui shell only translates keys into model
// changes and paints the lines.
module tui

import internal.model
import internal.rules
import internal.store
import strings
import time

pub enum Style {
	plain
	dim
	title
	accent
	ok
	warn
	crit
	info
	selected
	chip
}

pub struct Span {
pub:
	text  string
	style Style
}

pub struct Line {
pub mut:
	spans []Span
}

pub fn plain(text string) Line {
	return Line{
		spans: [Span{
			text:  text
			style: .plain
		}]
	}
}

pub fn text(text string, style Style) Line {
	return Line{
		spans: [Span{
			text:  text
			style: style
		}]
	}
}

fn sev_style(sev model.Severity) Style {
	return match sev {
		.critical { .crit }
		.high { .warn }
		.medium { .info }
		.low { .ok }
		.info { .dim }
	}
}

fn risk_style(risk f64) Style {
	if risk >= 80 {
		return .crit
	}
	if risk >= 60 {
		return .warn
	}
	if risk >= 40 {
		return .info
	}
	return .dim
}

pub enum Tab {
	alerts
	explorer
	rules
	clusters
}

pub struct TabDef {
pub:
	label string
	title string
	tab   Tab
}

pub struct ExplorerState {
pub mut:
	query   string
	columns []string
	rows    [][]string
	message string
	scanned int
}

pub struct ViewModel {
pub mut:
	project         string
	region          string
	tab             Tab = .alerts
	alerts          []model.Alert
	iocs            []model.Ioc
	clusters_root   []model.Cluster
	clusters_subnet []model.Cluster
	clusters_path   []model.Cluster
	profiles        []rules.Profile
	stats           model.Stats
	explorer        ExplorerState
	selection       int
	alert_scroll    int
	status          string
	status_style    Style = .dim
	clock           time.Time
	keys_enabled    bool = true
	export_hint     string
}

// visible_rows is how many table rows fit after chrome.
fn visible_rows(height int) int {
	rows := height - 9
	return if rows < 3 { 3 } else { rows }
}

// pad/truncate helpers: the UI must never overflow the terminal width.
fn fit(s string, width int) string {
	if width <= 0 {
		return ''
	}
	runes := s.runes()
	if runes.len <= width {
		mut out := strings.new_builder(width)
		out.write_string(s)
		for _ in runes.len .. width {
			out.write_u8(` `)
		}
		return out.str()
	}
	if width <= 1 {
		return '…'
	}
	return runes[..width - 1].string() + '…'
}

fn truncate(s string, width int) string {
	if width <= 0 {
		return ''
	}
	runes := s.runes()
	if runes.len <= width {
		return s
	}
	if width == 1 {
		return '…'
	}
	return runes[..width - 1].string() + '…'
}

// render_frame produces the whole screen. It is deterministic for a given model
// and size, which is what the snapshot test asserts.
pub fn render_frame(vm &ViewModel, width int, height int) []Line {
	mut lines := []Line{}
	lines << header_line(vm, width)
	lines << tabs_line(vm, width)
	lines << text('─'.repeat(imax(0, width)), .dim)
	match vm.tab {
		.alerts { lines << alerts_body(vm, width, height) }
		.explorer { lines << explorer_body(vm, width, height) }
		.rules { lines << rules_body(vm, width, height) }
		.clusters { lines << clusters_body(vm, width, height) }
	}
	lines << status_line(vm, width)
	lines << footer_line(vm, width)
	// pad to height so the term.ui painter clears cleanly
	for lines.len < height {
		lines << plain('')
	}
	if lines.len > height {
		lines = lines[..height]
	}
	// every line is clipped and padded exactly to the terminal width: partial
	// terminal writes are how TUIs end up with wrapped garbage.
	for i in 0 .. lines.len {
		lines[i] = fit_line(lines[i], width)
	}
	return lines
}

fn fit_line(line Line, width int) Line {
	if width <= 0 {
		return Line{}
	}
	mut spans := []Span{}
	mut used := 0
	for span in line.spans {
		if used >= width {
			break
		}
		runes := span.text.runes()
		remaining := width - used
		if runes.len <= remaining {
			spans << span
			used += runes.len
			continue
		}
		spans << Span{
			text:  runes[..remaining].string()
			style: span.style
		}
		used = width
	}
	if used < width {
		spans << Span{
			text:  ' '.repeat(width - used)
			style: .plain
		}
	}
	return Line{
		spans: spans
	}
}

fn header_line(vm &ViewModel, width int) Line {
	mut spans := []Span{}
	spans << Span{
		text:  ' VSIEM '
		style: .chip
	}
	spans << Span{
		text:  ' defender-first SIEM '
		style: .dim
	}
	spans << Span{
		text:  '│ '
		style: .dim
	}
	spans << Span{
		text:  '${vm.region.to_upper()} '
		style: .accent
	}
	spans << Span{
		text:  '│ ${vm.stats.events} events  ${vm.stats.iocs} IOCs  ${vm.stats.alerts} alerts '
		style: .plain
	}
	spans << Span{
		text:  '│ crit ${vm.stats.risk_critical} high ${vm.stats.risk_high} '
		style: .warn
	}
	clock := if vm.clock.is_zero() { time.now() } else { vm.clock }
	spans << Span{
		text:  '│ ${model.fmt_utc(clock)}'
		style: .dim
	}
	return Line{
		spans: spans
	}
}

fn tabs_line(vm &ViewModel, width int) Line {
	tabs := [
		TabDef{
			label: '1'
			title: 'Live Alerts'
			tab:   .alerts
		},
		TabDef{
			label: '2'
			title: 'KQL Explorer'
			tab:   .explorer
		},
		TabDef{
			label: '3'
			title: 'Profiles & Rules'
			tab:   .rules
		},
		TabDef{
			label: '4'
			title: 'IOC Clusters'
			tab:   .clusters
		},
	]
	mut spans := []Span{}
	spans << Span{
		text:  ' '
		style: .plain
	}
	for def in tabs {
		if def.tab == vm.tab {
			spans << Span{
				text:  ' ${def.label} ${def.title} '
				style: .selected
			}
		} else {
			spans << Span{
				text:  ' ${def.label} ${def.title} '
				style: .dim
			}
		}
		spans << Span{
			text:  ' '
			style: .plain
		}
	}
	return Line{
		spans: spans
	}
}

fn alerts_body(vm &ViewModel, width int, height int) []Line {
	mut lines := []Line{}
	header := '  TIME (UTC)          SEV       RULE                 SRC IP           DOMAIN                 HITS  RISK'
	lines << text(truncate(header, width), .title)
	if vm.alerts.len == 0 {
		lines << text('  No alerts yet. Ingest some telemetry or press R to reload.', .dim)
		return lines
	}
	max_rows := visible_rows(height)
	start := if vm.alert_scroll < vm.alerts.len { vm.alert_scroll } else { 0 }
	end := imin(vm.alerts.len, start + max_rows)
	for i in start .. end {
		a := vm.alerts[i]
		prefix := if i == vm.selection { '▶' } else { ' ' }
		mut row := strings.new_builder(width)
		row.write_string('${prefix} ${a.timestamp.custom_format('YYYY-MM-DD HH:mm:ss')}  ')
		row.write_string(pad_right(a.severity.label().to_upper(), 9))
		row.write_string(pad_right(a.rule_id, 19))
		row.write_string(pad_right(short(a.src_ip, 15), 16))
		row.write_string(pad_right(short(a.domain, 21), 23))
		row.write_string(pad_right('${a.hit_count}', 5))
		mut max_risk := f64(0)
		for ioc in a.iocs {
			if ioc.risk > max_risk {
				max_risk = ioc.risk
			}
		}
		row.write_string('${max_risk:.0f}')
		style := if i == vm.selection {
			Style.selected
		} else {
			sev_style(a.severity)
		}
		lines << text(truncate(row.str(), width), style)
	}
	if vm.export_hint != '' {
		lines << text('  ${vm.export_hint}', .ok)
	}
	return lines
}

fn short(s string, n int) string {
	if s == '' {
		return '-'
	}
	return truncate(s, n)
}

fn explorer_body(vm &ViewModel, width int, height int) []Line {
	mut lines := []Line{}
	prompt := if vm.explorer.query == '' {
		'Events | where severity_rank >= 3 | summarize count() by src_ip'
	} else {
		vm.explorer.query
	}
	lines << text('  KQL ▸ ${truncate(prompt, imax(10, width - 10))}', .accent)
	if vm.explorer.columns.len == 0 {
		lines << text('  Type a query and press Enter. Results are read-only; use 1/3/4 to switch views.', .dim)
		lines << text('  Supported: where, project, summarize, sort by, take; contains/has/matches regex/in', .dim)
		lines << text('  Example: DnsLogs | where ioc.matched == true | summarize count() by domain', .dim)
		return lines
	}
	mut header := '  '
	for col in vm.explorer.columns {
		header += pad_right(col, 18) + ' '
	}
	lines << text(truncate(header, width), .title)
	max_rows := visible_rows(height)
	for i in 0 .. imin(vm.explorer.rows.len, max_rows) {
		mut row := '  '
		for cell in vm.explorer.rows[i] {
			row += pad_right(truncate(cell, 17), 18) + ' '
		}
		lines << text(truncate(row, width), .plain)
	}
	lines << text('  ${vm.explorer.rows.len} row(s) over ${vm.explorer.scanned} event(s) • ${vm.explorer.message}', .dim)
	return lines
}

fn rules_body(vm &ViewModel, width int, height int) []Line {
	mut lines := []Line{}
	lines << text('  PROFILE                        REGION   RULES', .title)
	for p in vm.profiles {
		enabled := p.rules.filter(it.enabled).len
		lines << text('  ${pad_right(p.profile, 30)} ${pad_right(p.region, 8)} ${enabled}/${p.rules.len}', .plain)
	}
	lines << plain('')
	lines << text('  Press r to hot-reload profiles from disk, t to send a test alert to the first channel.', .dim)
	lines << text('  Validation runs on every reload: a broken rule blocks the reload, not the daemon.', .dim)
	return lines
}

fn clusters_body(vm &ViewModel, width int, height int) []Line {
	mut lines := []Line{}
	max_rows := imax(3, (height - 10) / 3)
	lines << text('  ROOT DOMAINS (rotating infra)        HITS  IOCs  MAX RISK', .title)
	if vm.clusters_root.len == 0 {
		lines << text('  no clusters yet', .dim)
	}
	for i, c in vm.clusters_root {
		if i >= max_rows {
			break
		}
		lines << text('  ${pad_right(c.key, 36)} ${pad_right('${c.hits}', 5)} ${pad_right('${c.ioc_count}', 5)} ${c.max_risk:.0f}', risk_style(c.max_risk))
	}
	lines << plain('')
	lines << text('  /24 SUBNETS                           HITS  IOCs  MAX RISK', .title)
	if vm.clusters_subnet.len == 0 {
		lines << text('  no subnet clusters yet', .dim)
	}
	for i, c in vm.clusters_subnet {
		if i >= max_rows {
			break
		}
		lines << text('  ${pad_right(c.key, 36)} ${pad_right('${c.hits}', 5)} ${pad_right('${c.ioc_count}', 5)} ${c.max_risk:.0f}', risk_style(c.max_risk))
	}
	lines << plain('')
	lines << text('  URI PATHS                             HITS  IOCs  MAX RISK', .title)
	if vm.clusters_path.len == 0 {
		lines << text('  no path clusters yet', .dim)
	}
	for i, c in vm.clusters_path {
		if i >= max_rows {
			break
		}
		lines << text('  ${pad_right(c.key, 36)} ${pad_right('${c.hits}', 5)} ${pad_right('${c.ioc_count}', 5)} ${c.max_risk:.0f}', risk_style(c.max_risk))
	}
	return lines
}

fn status_line(vm &ViewModel, width int) Line {
	if vm.status == '' {
		return plain('')
	}
	return text('  ${truncate(vm.status, imax(10, width - 4))}', vm.status_style)
}

fn footer_line(vm &ViewModel, width int) Line {
	keys := match vm.tab {
		.alerts {
			'1-4 tabs  ↑/↓ select  e export selected IOC  E export 24h  r reload  q quit'
		}
		.explorer { '1-4 tabs  type query  Enter run  Esc clear  q quit' }
		.rules { '1-4 tabs  r reload profiles  t test webhook  q quit' }
		.clusters { '1-4 tabs  c copy defanged list  q quit' }
	}
	return text(' ${keys}', .dim)
}

// dump renders the frame with ANSI escapes, for non-tty use, screenshots and the
// `tui --dump` smoke test.
pub fn dump_frame(vm &ViewModel, width int, height int) string {
	mut sb := strings.new_builder(width * height * 2)
	for line in render_frame(vm, width, height) {
		for span in line.spans {
			sb.write_string(ansi(span.style))
			sb.write_string(span.text)
			sb.write_string('\x1b[0m')
		}
		sb.write_string('\n')
	}
	return sb.str()
}

pub fn ansi(style Style) string {
	return match style {
		.plain { '\x1b[0m' }
		.dim { '\x1b[2m' }
		.title { '\x1b[1;36m' }
		.accent { '\x1b[1;95m' }
		.ok { '\x1b[32m' }
		.warn { '\x1b[33m' }
		.crit { '\x1b[1;31m' }
		.info { '\x1b[36m' }
		.selected { '\x1b[7m' }
		.chip { '\x1b[1;30;46m' }
	}
}

pub struct Rgb {
pub:
	r u8
	g u8
	b u8
}

// rgb maps styles for term.ui painting.
pub fn rgb(style Style) Rgb {
	return match style {
		.plain {
			Rgb{
				r: 0xE6
				g: 0xE6
				b: 0xE6
			}
		}
		.dim {
			Rgb{
				r: 0x80
				g: 0x80
				b: 0x80
			}
		}
		.title {
			Rgb{
				r: 0x5B
				g: 0xC8
				b: 0xE8
			}
		}
		.accent {
			Rgb{
				r: 0xD7
				g: 0x8B
				b: 0xE8
			}
		}
		.ok {
			Rgb{
				r: 0x5F
				g: 0xD7
				b: 0x8B
			}
		}
		.warn {
			Rgb{
				r: 0xE8
				g: 0xC0
				b: 0x5B
			}
		}
		.crit {
			Rgb{
				r: 0xE8
				g: 0x5B
				b: 0x5B
			}
		}
		.info {
			Rgb{
				r: 0x5B
				g: 0xD7
				b: 0xD7
			}
		}
		.selected {
			Rgb{
				r: 0x10
				g: 0x10
				b: 0x10
			}
		}
		.chip {
			Rgb{
				r: 0x10
				g: 0x10
				b: 0x10
			}
		}
	}
}

pub fn selected_bg() Rgb {
	return Rgb{
		r: 0x25
		g: 0x3A
		b: 0x4A
	}
}

fn imin(a int, b int) int {
	return if a < b { a } else { b }
}

fn imax(a int, b int) int {
	return if a > b { a } else { b }
}

fn pad_right(s string, width int) string {
	if s.len >= width {
		return s
	}
	return s + ' '.repeat(width - s.len)
}
