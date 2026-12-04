module tui

import internal.model
import internal.rules
import time

fn sample_vm() ViewModel {
	return ViewModel{
		project:         'vsiem'
		region:          'intl'
		clock:           time.unix(1767225600)
		stats:           model.Stats{
			events:        120
			iocs:          34
			alerts:        3
			risk_critical: 5
			risk_high:     9
		}
		alerts:          [
			model.Alert{
				timestamp: time.unix(1767225600)
				rule_id:   'AUTH-001'
				rule_name: 'Brute force'
				profile:   'intl/auth'
				region:    'intl'
				severity:  .critical
				src_ip:    '203.0.113.9'
				domain:    'evil.example.com'
				hit_count: 6
				summary:   'Brute force: 6 rows'
			},
			model.Alert{
				timestamp: time.unix(1767225660)
				rule_id:   'DNS-002'
				rule_name: 'Rotating infra'
				profile:   'intl/dns_proxy'
				region:    'intl'
				severity:  .high
				src_ip:    '198.51.100.4'
				domain:    'brand-new.evil.com'
				hit_count: 2
			},
		]
		clusters_root:   [
			model.Cluster{
				kind:      'root_domain'
				key:       'evil.com'
				hits:      2
				ioc_count: 2
				max_risk:  90.0
			},
		]
		clusters_subnet: [
			model.Cluster{
				kind:      'subnet_24'
				key:       '203.0.113.0/24'
				hits:      1
				ioc_count: 1
				max_risk:  85.0
			},
		]
		profiles:        [
			rules.Profile{
				profile: 'intl/auth'
				region:  'intl'
				rules:   [
					rules.Rule{
						id:      'AUTH-001'
						name:    'Brute force'
						enabled: true
					},
				]
			},
		]
		explorer:        ExplorerState{
			query:   'DnsLogs | where ioc.matched == true'
			columns: ['timestamp', 'domain', 'ioc.risk']
			rows:    [['2026-01-01 00:00:00', 'evil.example.com', '88']]
			scanned: 42
		}
	}
}

struct Size {
	w int
	h int
}

fn test_render_all_tabs_at_sizes() {
	sizes := [Size{
		w: 80
		h: 24
	}, Size{
		w: 120
		h: 40
	}, Size{
		w: 200
		h: 60
	}]
	for s in sizes {
		w := s.w
		h := s.h
		for tab in [Tab.alerts, Tab.explorer, Tab.rules, Tab.clusters] {
			mut vm := sample_vm()
			vm.tab = tab
			lines := render_frame(vm, w, h)
			assert lines.len == h, 'tab ${tab} ${w}x${h}: got ${lines.len} lines'
			for line in lines {
				mut visible := ''
				for span in line.spans {
					visible += span.text
				}
				// nothing may exceed the terminal width
				assert visible.runes().len <= w, 'line too wide (${visible.runes().len} > ${w}): ${visible}'
			}
		}
	}
}

fn test_alerts_tab_contains_key_facts() {
	vm := sample_vm()
	mut out := ''
	for line in render_frame(vm, 140, 30) {
		for span in line.spans {
			out += span.text
		}
		out += '\n'
	}
	assert out.contains('AUTH-001')
	assert out.contains('203.0.113.9')
	assert out.contains('CRITICAL')
	assert out.contains('VSIEM')
	assert out.contains('Live Alerts')
	assert out.contains('KQL Explorer')
	assert out.contains('2026-01-01 00:00:00')
}

fn test_dump_is_ansi_and_stable() {
	vm := sample_vm()
	d := dump_frame(vm, 100, 30)
	assert d.contains('\x1b[')
	assert d.split_into_lines().len >= 30
	assert d.contains('AUTH-001')
}

fn test_empty_state_renders_help() {
	mut vm := ViewModel{
		region: 'cn'
		clock:  time.unix(1767225600)
	}
	vm.tab = .alerts
	lines := render_frame(vm, 100, 24)
	mut out := ''
	for line in lines {
		mut s := ''
		for span in line.spans {
			s += span.text
		}
		out += s + '\n'
	}
	assert out.contains('No alerts yet')
}
