// Argument parsing for the VSiem CLI. Kept deliberately hand-rolled: the surface
// is small, and explicit flags beat a parser library for debuggability.
module main

import strings

pub struct Options {
pub mut:
	config_path string = 'config/config.yaml'
	db_path     string
	json        bool
	quiet       bool
	plain       bool
}

pub struct Args {
pub mut:
	command string
	rest    []string
	flags   map[string]string
	bools   map[string]bool
}

fn parse_args(argv []string) Args {
	mut out := Args{
		flags: map[string]string{}
		bools: map[string]bool{}
	}
	mut i := 0
	for i < argv.len {
		arg := argv[i]
		if arg.starts_with('--') {
			key := arg[2..]
			if key.contains('=') {
				out.flags[key.all_before('=')] = key.all_after('=')
				i++
				continue
			}
			if i + 1 < argv.len && !argv[i + 1].starts_with('-') && !is_bool_flag(key) {
				out.flags[key] = argv[i + 1]
				i += 2
				continue
			}
			out.bools[key] = true
			i++
			continue
		}
		if arg.starts_with('-') && arg.len == 2 {
			out.bools[arg[1..]] = true
			i++
			continue
		}
		if out.command == '' {
			out.command = arg
		} else {
			out.rest << arg
		}
		i++
	}
	return out
}

fn is_bool_flag(key string) bool {
	return key in ['json', 'quiet', 'plain', 'force', 'dry-run', 'local', 'once', 'help', 'dump',
		'offline', 'no-feeds', 'no-color', 'verbose', 'defang', 'raw']
}

fn (a &Args) get(key string, fallback string) string {
	return a.flags[key] or { fallback }
}

fn (a &Args) has(key string) bool {
	return a.bools[key] or { false } || key in a.flags
}

fn (a &Args) int_flag(key string, fallback int) int {
	raw := a.flags[key] or { return fallback }
	return raw.int()
}

fn (a &Args) f64_flag(key string, fallback f64) f64 {
	raw := a.flags[key] or { return fallback }
	return raw.f64()
}

// duration parses 30s/5m/2h/7d into seconds.
pub fn parse_duration(raw string) !i64 {
	s := raw.trim_space().to_lower()
	if s == '' {
		return error('empty duration')
	}
	unit := s[s.len - 1]
	mult := match unit {
		`s` { i64(1) }
		`m` { i64(60) }
		`h` { i64(3600) }
		`d` { i64(86400) }
		`w` { i64(604800) }
		else { i64(0) }
	}
	if mult == 0 {
		return s.i64()
	}
	return s[..s.len - 1].i64() * mult
}

// table renders rows with a header and no external dependency.
pub fn render_table(headers []string, rows [][]string) string {
	mut widths := []int{len: headers.len, init: 0}
	for i, h in headers {
		widths[i] = h.len
	}
	for row in rows {
		for i, cell in row {
			if i < widths.len && cell.len > widths[i] {
				widths[i] = cell.len
			}
		}
	}
	mut sb := strings.new_builder(1024)
	write_row := fn (mut sb strings.Builder, cells []string, widths []int) {
		for i, cell in cells {
			w := if i < widths.len { widths[i] } else { cell.len }
			sb.write_string(cell)
			for _ in cell.len .. w {
				sb.write_u8(` `)
			}
			sb.write_string('  ')
		}
		sb.write_u8(`\n`)
	}
	write_row(mut sb, headers, widths)
	mut sep := []string{cap: headers.len}
	for i, w in widths {
		sep << '─'.repeat(w)
		_ = i
	}
	write_row(mut sb, sep, widths)
	for row in rows {
		write_row(mut sb, row, widths)
	}
	return sb.str()
}

pub fn truncate_str(s string, n int) string {
	if s.len <= n {
		return s
	}
	if n <= 1 {
		return '…'
	}
	return s[..n - 1] + '…'
}

pub fn human_bytes(n i64) string {
	if n < 1024 {
		return '${n} B'
	}
	if n < 1024 * 1024 {
		return '${n / 1024} KiB'
	}
	if n < 1024 * 1024 * 1024 {
		return '${n / (1024 * 1024)} MiB'
	}
	return '${n / (1024 * 1024 * 1024)} GiB'
}
