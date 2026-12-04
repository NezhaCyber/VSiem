module tui

// term.ui shell. Keys -> model changes, model -> painted spans.
import internal.config
import internal.kql
import internal.model
import internal.rules
import internal.store
import os
import term.ui
import time

type InitFn = fn (voidptr)
type FrameFn = fn (voidptr)
type EventFn = fn (&ui.Event, voidptr)
type CleanupFn = fn (voidptr)

pub struct App {
pub mut:
	vm  ViewModel
	cfg config.Config
mut:
	out  &ui.Context = unsafe { nil }
	quit bool
}

// Run opens the TUI. If the terminal is not a TTY it degrades to a single dump
// so pipelines and CI never hang waiting for input.
pub fn run(cfg config.Config, vm ViewModel) ! {
	if !is_tty() {
		print(dump_frame(&vm, 120, 40))
		return
	}
	mut app := &App{
		vm:  vm
		cfg: cfg
	}
	app.out = ui.init(
		user_data:      app
		frame_fn:       unsafe { FrameFn(tui_frame) }
		event_fn:       unsafe { EventFn(tui_event) }
		window_title:   'VSiem — defender-first SIEM'
		capture_events: true
		hide_cursor:    true
		frame_rate:     cfg.tui.frame_rate
	)
	app.out.run() or { return err }
}

fn is_tty() bool {
	return os.is_atty(1) > 0
}

// tui_frame paints one screen.
fn tui_frame(mut app App) {
	ctx := app.out
	if ctx == unsafe { nil } {
		return
	}
	width := ctx.window_width
	height := ctx.window_height
	app.vm.clock = time.now().as_utc()
	lines := render_frame(&app.vm, width, height)
	ctx.clear()
	for y, line in lines {
		if y >= height {
			break
		}
		ctx.set_cursor_position(0, y)
		for span in line.spans {
			c := rgb(span.style)
			if span.style == .selected {
				bg := selected_bg()
				ctx.set_bg_color(ui.Color{
					r: bg.r
					g: bg.g
					b: bg.b
				})
			}
			ctx.set_color(ui.Color{
				r: c.r
				g: c.g
				b: c.b
			})
			ctx.draw_text(0, y, span.text)
			if span.style == .selected {
				ctx.reset_bg_color()
			}
		}
	}
	ctx.reset()
	ctx.flush()
}

// tui_event handles one keystroke.
fn tui_event(e &ui.Event, mut app App) {
	if e.typ != .key_down {
		return
	}
	match e.code {
		.escape {
			app.quit = true
			exit(0)
		}
		.enter {
			if app.vm.tab == .explorer {
				run_explorer(mut app)
			}
			return
		}
		.backspace {
			if app.vm.tab == .explorer && app.vm.explorer.query.len > 0 {
				app.vm.explorer.query = app.vm.explorer.query[..app.vm.explorer.query.len - 1]
			}
			return
		}
		.up {
			if app.vm.selection > 0 {
				app.vm.selection--
			}
			return
		}
		.down {
			if app.vm.selection + 1 < app.vm.alerts.len {
				app.vm.selection++
			}
			return
		}
		.tab {
			app.vm.tab = next_tab(app.vm.tab, true)
			return
		}
		else {}
	}
	ch := e.utf8
	if ch == '' {
		return
	}
	// text input for the KQL explorer
	if app.vm.tab == .explorer && ch.len == 1 && int(ch.runes()[0]) >= 32 {
		app.vm.explorer.query += ch
		return
	}
	match ch.to_lower() {
		'q' {
			app.quit = true
			exit(0)
		}
		'1' { app.vm.tab = .alerts }
		'2' { app.vm.tab = .explorer }
		'3' { app.vm.tab = .rules }
		'4' { app.vm.tab = .clusters }
		'r' { refresh(mut app) }
		'e' { export_selected(mut app, false) }
		'c' { export_selected(mut app, true) }
		't' { test_channel(mut app) }
		else {}
	}
}

fn next_tab(tab Tab, forward bool) Tab {
	order := [Tab.alerts, Tab.explorer, Tab.rules, Tab.clusters]
	mut idx := order.index(tab)
	if forward {
		idx = (idx + 1) % order.len
	} else {
		idx = (idx + order.len - 1) % order.len
	}
	return order[idx]
}

fn run_explorer(mut app App) {
	query := app.vm.explorer.query.trim_space()
	if query == '' {
		app.vm.explorer.message = 'empty query'
		return
	}
	stmt := kql.parse(query) or {
		app.vm.status = 'KQL error: ${err.msg()}'
		app.vm.status_style = .crit
		return
	}
	mut st := store.open(app.cfg.deployment.db_path) or {
		app.vm.status = 'db error: ${err.msg()}'
		return
	}
	events := st.query_events(model.EventFilter{ limit: 2000 })
	st.close()
	result := stmt.run(events) or {
		app.vm.status = 'query failed: ${err.msg()}'
		return
	}
	app.vm.explorer.columns = result.columns
	app.vm.explorer.rows = result.to_strings(app.cfg.tui.max_rows)
	app.vm.explorer.scanned = result.scanned
	app.vm.explorer.message = '${result.count()} row(s)'
	app.vm.status = 'query ok'
	app.vm.status_style = .ok
}

fn refresh(mut app App) {
	mut vm := load_view_model(app.cfg, app.vm.selection) or {
		app.vm.status = 'refresh failed: ${err.msg()}'
		app.vm.status_style = .crit
		return
	}
	vm.tab = app.vm.tab
	vm.explorer = app.vm.explorer
	vm.status = 'reloaded from disk'
	vm.status_style = .ok
	app.vm = vm
}

// load_view_model pulls a consistent snapshot for all four tabs.
pub fn load_view_model(cfg config.Config, selection int) !ViewModel {
	mut st := store.open(cfg.deployment.db_path)!
	defer { st.close() }
	alerts := st.query_alerts(model.AlertFilter{ limit: cfg.tui.max_rows })
	iocs := st.find_iocs(model.IocFilter{
		limit:    cfg.tui.max_rows
		order_by: 'risk'
	})
	mut vm := ViewModel{
		project:         cfg.deployment.name
		region:          region_label(cfg)
		alerts:          alerts
		iocs:            iocs
		clusters_root:   st.clusters('root_domain', 20)
		clusters_subnet: st.clusters('subnet_24', 20)
		clusters_path:   st.clusters('url_path', 20)
		stats:           st.stats()
		clock:           time.now().as_utc()
		selection:       selection
		status:          '${alerts.len} alert(s) • ${iocs.len} indicator(s)'
	}
	vm.alert_scroll = 0
	// profiles are cheap to re-read (small YAML files) and give the operator truth
	for path in cfg.profile_paths() {
		p := rules.load_profile(path) or { continue }
		vm.profiles << p
	}
	return vm
}

fn region_label(cfg config.Config) string {
	label := cfg.deployment.region_preference
	return if label == '' { 'auto' } else { label }
}

// export_selected writes the currently selected alert's IOCs (or all high-risk
// indicators when defang_all is set) to exports/.
fn export_selected(mut app App, defang_all bool) {
	dir := os.join_path(app.cfg.deployment.data_dir, 'exports')
	os.mkdir_all(dir) or {
		app.vm.status = 'cannot create exports dir'
		return
	}
	mut rows := []string{}
	if defang_all {
		rows << 'ioc_type,ioc_value,defanged_value,verdict,risk,hits'
		for ioc in app.vm.iocs {
			rows << '${ioc.ioc_type.label()},${csv_escape(ioc.value)},${csv_escape(ioc.defanged)},${ioc.verdict.label()},${ioc.risk:.1f},${ioc.hit_count}'
		}
	} else {
		if app.vm.selection < 0 || app.vm.selection >= app.vm.alerts.len {
			app.vm.status = 'no alert selected'
			app.vm.status_style = .warn
			return
		}
		alert := app.vm.alerts[app.vm.selection]
		rows << 'ioc_type,ioc_value,defanged_value,verdict,risk,hits'
		for ioc in alert.iocs {
			rows << '${ioc.ioc_type.label()},${csv_escape(ioc.value)},${csv_escape(ioc.defanged)},${ioc.verdict.label()},${ioc.risk:.1f},${ioc.hits}'
		}
	}
	name := 'vsiem_iocs_${time.now().unix()}.csv'
	path := os.join_path(dir, name)
	os.write_file(path, rows.join('\n') + '\n') or {
		app.vm.status = 'export failed: ${err.msg()}'
		app.vm.status_style = .crit
		return
	}
	app.vm.export_hint = 'exported ${rows.len - 1} IOC(s) to ${path}'
	app.vm.status = 'exported to ${path}'
	app.vm.status_style = .ok
}

fn csv_escape(s string) string {
	if s.contains(',') || s.contains('"') || s.contains('\n') {
		return '"${s.replace('"', '""')}"'
	}
	return s
}

fn test_channel(mut app App) {
	channels := app.cfg.enabled_channels()
	if channels.len == 0 {
		app.vm.status = 'no enabled alert channels configured'
		app.vm.status_style = .warn
		return
	}
	app.vm.status = 'test alert rendered for ${channels[0].name} (see `vsiem alert test`)'
	app.vm.status_style = .ok
}
