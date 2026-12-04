// KQL evaluation: stream selection, row materialisation, pipe execution,
// aggregation and result rendering.
module kql

import internal.model
import time

pub struct Row {
pub mut:
	cells map[string]Value
}

pub struct Result {
pub mut:
	stream  string
	columns []string
	rows    []Row
	scanned int
}

pub fn (r &Result) is_empty() bool {
	return r.rows.len == 0
}

pub fn (r &Result) count() int {
	return r.rows.len
}

// to_strings renders rows for the CLI/TUI. Values are stringified exactly the
// way an operator expects to read them (UTC timestamps, no millis).
pub fn (r &Result) to_strings(limit int) [][]string {
	max_rows := if limit > 0 && limit < r.rows.len { limit } else { r.rows.len }
	mut out := [][]string{cap: max_rows}
	for i in 0 .. max_rows {
		mut line := []string{cap: r.columns.len}
		for col in r.columns {
			line << format_value(r.rows[i].cells[col] or { v_null() })
		}
		out << line
	}
	return out
}

fn format_value(v Value) string {
	if v.is_null() {
		return '-'
	}
	if v.kind == .time {
		return model.fmt_utc(v.t)
	}
	if v.kind == .bool {
		return if v.b { 'true' } else { 'false' }
	}
	if v.kind == .number {
		return trim_float(v.f)
	}
	return v.s
}

// ---------------------------------------------------------------- engine

struct Engine {
mut:
	re_cache map[string]Re
}

fn (mut eng Engine) cached_regex(pattern string) ?Re {
	if cached := eng.re_cache[pattern] {
		return cached
	}
	compiled := compile_regex(pattern) or { return none }
	eng.re_cache[pattern] = compiled
	return compiled
}

struct EvalCtx {
	row    map[string]Value
	now    time.Time
	has_ev bool
	ev     model.Event
}

// run executes the statement against events. Rows are materialised once, then
// every pipe transforms them, which is what makes post-summarize `where` work.
pub fn (st &Statement) run(events []model.Event) !Result {
	now := time.now()
	mut eng := Engine{
		re_cache: map[string]Re{}
	}
	mut res := Result{
		stream:  st.stream_label()
		scanned: events.len
	}
	mut rows := []Row{cap: events.len}
	for ev in events {
		if !stream_matches(st.stream, ev) {
			continue
		}
		rows << Row{
			cells: event_cells(ev)
		}
	}
	mut columns := default_columns()
	for pipe in st.pipes {
		match pipe.kind {
			.where {
				mut kept := []Row{cap: rows.len}
				for row in rows {
					ctx := EvalCtx{
						row: row.cells
						now: now
					}
					if pipe.expr.eval(ctx, mut eng).truthy() {
						kept << row
					}
				}
				rows = kept.clone()
			}
			.project {
				columns = pipe.fields
				mut projected := []Row{cap: rows.len}
				for row in rows {
					projected << project_row(row, pipe.fields)
				}
				rows = projected.clone()
			}
			.summarize {
				columns = summarize_columns(pipe)
				rows = summarize_rows(rows, pipe, now)
			}
			.sort {
				rows = sort_rows(rows, pipe.sorts)
			}
			.take {
				if pipe.take < rows.len {
					rows = rows[..pipe.take]
				}
			}
		}
	}
	res.columns = columns
	res.rows = rows
	return res
}

// stream_matches is the KQL stream selector. A rule on CloudTrail can never fire
// on DNS telemetry even if an operator mislabels a profile.
pub fn stream_matches(stream string, ev model.Event) bool {
	s := stream.to_lower()
	if s == '' || s == '*' || s == 'events' {
		return true
	}
	profile := ev.profile.to_lower()
	source := ev.source.to_lower()
	etype := ev.event_type.to_lower()
	action := ev.action.to_lower()
	match s {
		'authlogs', 'auth' {
			return etype in ['auth', 'authentication', 'login', 'signin']
				|| action.contains('login') || profile.contains('auth')
		}
		'cloudtrail' {
			if profile.contains('cloudtrail') || source.contains('cloudtrail') {
				return true
			}
			for k, _ in ev.extra {
				lk := k.to_lower()
				if lk == 'eventsource' || lk == 'eventname' || lk.starts_with('useridentity.') {
					return true
				}
			}
			return false
		}
		'dnslogs', 'dns' {
			return ev.domain != '' || profile.contains('dns') || etype.contains('dns')
		}
		'agentevents' {
			return profile.contains('agent') || etype in ['process', 'file', 'network', 'agent']
		}
		else {
			return true
		}
	}
}

// ---------------------------------------------------------------- rows

pub fn default_columns() []string {
	return ['timestamp', 'severity', 'src_ip', 'domain', 'action', 'ioc.verdict', 'ioc.risk']
}

fn event_cells(ev model.Event) map[string]Value {
	mut c := map[string]Value{}
	c['timestamp'] = v_time(ev.timestamp)
	c['ts_unix'] = v_num(f64(ev.timestamp.unix()))
	c['profile'] = v_str(ev.profile)
	c['source'] = v_str(ev.source)
	c['event_type'] = v_str(ev.event_type)
	c['src_ip'] = v_str(ev.src_ip)
	c['dst_ip'] = v_str(ev.dst_ip)
	c['domain'] = v_str(ev.domain)
	c['url'] = v_str(ev.url)
	c['user'] = v_str(ev.user)
	c['process'] = v_str(ev.process)
	c['action'] = v_str(ev.action)
	c['severity'] = v_str(ev.severity.label())
	c['severity_rank'] = v_num(f64(ev.severity.rank()))
	c['raw'] = v_str(ev.raw)
	c['root_domain'] = v_str(ev.root_domain)
	c['subnet_24'] = v_str(ev.subnet_24)
	c['url_path'] = v_str(ev.url_path)
	c['ioc.matched'] = v_bool(ev.ioc_matched)
	c['ioc.verdict'] = v_str(ev.ioc_verdict.label())
	c['ioc.type'] = v_str(ev.ioc_type.label())
	c['ioc.value'] = v_str(ev.ioc_value)
	c['ioc.risk'] = v_num(ev.ioc_risk)
	c['ioc.source_count'] = v_num(f64(ev.ioc_source_count))
	c['ioc.root_domain_hits'] = v_num(f64(ev.ioc_root_domain_hits))
	c['ioc.subnet_24_hits'] = v_num(f64(ev.ioc_subnet_24_hits))
	// vendor fields stay reachable both by their own name and under extra.
	for k, v in ev.extra {
		if k !in c {
			c[k] = v_str(v)
		}
		low := 'extra.${k}'.to_lower()
		if low !in c {
			c[low] = v_str(v)
		}
	}
	return c
}

fn project_row(row Row, fields []string) Row {
	mut cells := map[string]Value{}
	for f in fields {
		cells[f] = row.cells[f] or { v_null() }
	}
	return Row{
		cells: cells
	}
}

fn sort_rows(rows []Row, specs []SortSpec) []Row {
	mut out := rows.clone()
	// Stable insertion sort applied from the least significant key to the most,
	// so multi-key `sort by a desc, b asc` keeps its ordering guarantees.
	for i := specs.len - 1; i >= 0; i-- {
		spec := specs[i]
		for j := 1; j < out.len; j++ {
			key := out[j]
			if key.cells.len == 0 {
				continue
			}
			kv := key.cells[spec.field] or { v_null() }
			mut k := j - 1
			for k >= 0 {
				cmp := (out[k].cells[spec.field] or { v_null() }).compare(kv)
				stop := if spec.desc { cmp >= 0 } else { cmp <= 0 }
				if stop {
					break
				}
				out[k + 1] = out[k]
				k--
			}
			out[k + 1] = key
		}
	}
	return out
}

// ---------------------------------------------------------------- aggregates

struct Group {
mut:
	keys     map[string]Value
	counts   []i64
	sums     []f64
	distinct []map[string]bool
	uniq     [][]string
	minv     []Value
	maxv     []Value
}

fn new_group(keys map[string]Value, agg_count int) Group {
	mut g := Group{
		keys:     keys
		counts:   []i64{len: agg_count, init: 0}
		sums:     []f64{len: agg_count, init: 0.0}
		distinct: []map[string]bool{cap: agg_count}
		uniq:     [][]string{cap: agg_count}
		minv:     []Value{len: agg_count, init: v_null()}
		maxv:     []Value{len: agg_count, init: v_null()}
	}
	for _ in 0 .. agg_count {
		g.distinct << map[string]bool{}
		g.uniq << []string{}
	}
	return g
}

fn summarize_columns(pipe Pipe) []string {
	mut cols := []string{}
	for key in pipe.by {
		cols << by_label(key)
	}
	for agg in pipe.aggs {
		cols << agg.alias
	}
	return cols
}

fn by_label(key string) string {
	if key.starts_with('bin(') {
		inner := key[4..key.len - 1]
		field := inner.all_before(',')
		return '${field}_bin'
	}
	return key
}

fn summarize_rows(rows []Row, pipe Pipe, now time.Time) []Row {
	mut groups := map[string]int{}
	mut order := []Group{}
	for row in rows {
		ctx := EvalCtx{
			row: row.cells
			now: now
		}
		mut keys := map[string]Value{}
		mut key_parts := []string{cap: pipe.by.len}
		for key in pipe.by {
			v := group_key_value(ctx, key)
			keys[by_label(key)] = v
			key_parts << v.as_string()
		}
		gk := key_parts.join('~')
		mut idx := -1
		if existing := groups[gk] {
			idx = existing
		}
		if idx < 0 {
			groups[gk] = order.len
			order << new_group(keys, pipe.aggs.len)
			idx = order.len - 1
		}
		mut g := order[idx]
		for ai, agg in pipe.aggs {
			v := agg_arg_value(ctx, agg.arg)
			match agg.func {
				'count' {
					g.counts[ai]++
				}
				'countdistinct', 'dcount' {
					if !v.is_null() {
						g.distinct[ai][v.as_string()] = true
					}
				}
				'sum' {
					g.sums[ai] += v.as_num() or { 0.0 }
				}
				'avg' {
					if n := v.as_num() {
						g.sums[ai] += n
						g.counts[ai]++
					}
				}
				'min' {
					if g.minv[ai].is_null() || v.compare(g.minv[ai]) < 0 {
						g.minv[ai] = v
					}
				}
				'max' {
					if g.maxv[ai].is_null() || v.compare(g.maxv[ai]) > 0 {
						g.maxv[ai] = v
					}
				}
				'make_set' {
					s := v.as_string()
					if s != '' && s !in g.uniq[ai] && g.uniq[ai].len < 8 {
						g.uniq[ai] << s
					}
				}
				else {}
			}
		}
		order[idx] = g
	}
	mut out := []Row{cap: order.len}
	for g in order {
		mut cells := map[string]Value{}
		for k, v in g.keys {
			cells[k] = v
		}
		for ai, agg in pipe.aggs {
			cells[agg.alias] = agg_value(g, ai, agg.func)
		}
		out << Row{
			cells: cells
		}
	}
	return out
}

// agg_arg_value resolves an aggregate argument, supporting bin(field, dur).
fn agg_arg_value(ctx EvalCtx, arg string) Value {
	if arg.starts_with('bin(') {
		return group_key_value(ctx, arg)
	}
	return resolve_field(ctx, arg)
}

fn agg_value(g Group, ai int, func string) Value {
	match func {
		'count' {
			return v_num(f64(g.counts[ai]))
		}
		'countdistinct', 'dcount' {
			return v_num(f64(g.distinct[ai].len))
		}
		'sum' {
			return v_num(g.sums[ai])
		}
		'avg' {
			if g.counts[ai] == 0 {
				return v_num(0)
			}
			return v_num(g.sums[ai] / f64(g.counts[ai]))
		}
		'min' {
			return g.minv[ai]
		}
		'max' {
			return g.maxv[ai]
		}
		'make_set' {
			return v_str(g.uniq[ai].join(', '))
		}
		else {
			return v_null()
		}
	}
}

fn group_key_value(ctx EvalCtx, key string) Value {
	if key.starts_with('bin(') {
		inner := key[4..key.len - 1]
		field := inner.all_before(',')
		mut period := inner.all_after(',').trim_right('s').i64()
		if period <= 0 {
			period = 300
		}
		raw := resolve_field(ctx, field)
		if t := raw.as_time() {
			bucket := (t.unix() / period) * period
			return v_time(time.unix(bucket))
		}
		return raw
	}
	return resolve_field(ctx, key)
}

// ---------------------------------------------------------------- expressions

fn resolve_field(ctx EvalCtx, name string) Value {
	n := name.trim_space()
	if n == '' {
		return v_null()
	}
	if v := ctx.row[n] {
		return v
	}
	for k, v in ctx.row {
		if k.to_lower() == n.to_lower() {
			return v
		}
	}
	if ctx.has_ev {
		if raw := ctx.ev.field(n) {
			return field_value(n, raw)
		}
	}
	return v_null()
}

fn field_value(name string, raw string) Value {
	low := name.to_lower()
	if low in ['timestamp', 'time', '@timestamp', 'ts', 'event_time', 'first_seen', 'last_seen'] {
		if ts := model.parse_ts(raw) {
			return v_time(ts)
		}
		return v_str(raw)
	}
	if low in ['ioc.matched', 'ioc_matched'] {
		return v_bool(raw.to_lower() == 'true')
	}
	if low.ends_with('_risk') || low.ends_with('_count') || low.ends_with('_hits')
		|| low in ['severity_rank', 'ts_unix', 'hit_count', 'risk'] {
		if is_number_text(raw) {
			return v_num(raw.f64())
		}
	}
	return v_str(raw)
}

fn is_number_text(raw string) bool {
	s := raw.trim_space()
	if s == '' {
		return false
	}
	for c in s.bytes() {
		if !((c >= `0` && c <= `9`) || c == `.` || c == `-` || c == `+`) {
			return false
		}
	}
	return true
}

fn (e &Expr) eval(ctx EvalCtx, mut eng Engine) Value {
	match e.kind {
		.literal {
			return e.lit
		}
		.field {
			return resolve_field(ctx, e.field)
		}
		.call {
			return e.eval_call(ctx, mut eng)
		}
		.unary {
			inner := e.left.eval(ctx, mut eng)
			return v_bool(!inner.truthy())
		}
		.binary {
			return e.eval_binary(ctx, mut eng)
		}
		.in_list {
			left := e.left.eval(ctx, mut eng)
			for item in e.list {
				if left.equals(item) {
					return v_bool(true)
				}
			}
			return v_bool(false)
		}
		.between {
			left := e.left.eval(ctx, mut eng)
			if e.list.len < 2 {
				return v_bool(false)
			}
			return v_bool(left.compare(e.list[0]) >= 0 && left.compare(e.list[1]) <= 0)
		}
		.matches {
			left := e.left.eval(ctx, mut eng)
			if re := eng.cached_regex(e.pattern) {
				return v_bool(re.is_match(left.as_string()))
			}
			return v_bool(false)
		}
	}
}

fn (e &Expr) eval_binary(ctx EvalCtx, mut eng Engine) Value {
	if e.op == 'and' {
		left := e.left.eval(ctx, mut eng)
		if !left.truthy() {
			return v_bool(false)
		}
		return v_bool(e.right.eval(ctx, mut eng).truthy())
	}
	if e.op == 'or' {
		left := e.left.eval(ctx, mut eng)
		if left.truthy() {
			return v_bool(true)
		}
		return v_bool(e.right.eval(ctx, mut eng).truthy())
	}
	left := e.left.eval(ctx, mut eng)
	right := e.right.eval(ctx, mut eng)
	match e.op {
		'==', '=' {
			return v_bool(left.equals(right))
		}
		'!=' {
			return v_bool(!left.equals(right))
		}
		'<' {
			return v_bool(left.compare(right) < 0)
		}
		'<=' {
			return v_bool(left.compare(right) <= 0)
		}
		'>' {
			return v_bool(left.compare(right) > 0)
		}
		'>=' {
			return v_bool(left.compare(right) >= 0)
		}
		'contains' {
			return v_bool(left.as_string().to_lower().contains(right.as_string().to_lower()))
		}
		'startswith' {
			return v_bool(left.as_string().to_lower().starts_with(right.as_string().to_lower()))
		}
		'endswith' {
			return v_bool(left.as_string().to_lower().ends_with(right.as_string().to_lower()))
		}
		'has' {
			return v_bool(has_token(left.as_string(), right.as_string()))
		}
		else {
			return v_null()
		}
	}
}

// has_token implements the KQL `has` operator as a case-insensitive token match.
fn has_token(hay string, needle string) bool {
	if needle == '' {
		return false
	}
	want := needle.to_lower()
	low := hay.to_lower()
	mut token := []u8{}
	for c in low.bytes() {
		// Kusto terms are alphanumeric runs; '_' and '-' are separators.
		alnum := (c >= `a` && c <= `z`) || (c >= `0` && c <= `9`)
		if alnum {
			token << c
			continue
		}
		if token.bytestr() == want {
			return true
		}
		token = []u8{}
	}
	return token.bytestr() == want
}

fn (e &Expr) eval_call(ctx EvalCtx, mut eng Engine) Value {
	return match e.field {
		'now' { v_time(ctx.now) }
		'ago' { eval_ago(e, ctx, mut eng) }
		'bin' { eval_bin_call(e, ctx, mut eng) }
		'tolower' { eval_str_fn(e, ctx, mut eng, true) }
		'toupper' { eval_str_fn(e, ctx, mut eng, false) }
		'len' { eval_len_fn(e, ctx, mut eng) }
		// aggregates are only meaningful inside summarize, never inside where
		else { v_null() }
	}
}

fn eval_ago(e &Expr, ctx EvalCtx, mut eng Engine) Value {
	if e.args.len != 1 {
		return v_null()
	}
	secs := e.args[0].eval(ctx, mut eng).as_num() or { 0.0 }
	return v_time(time.unix(ctx.now.unix() - i64(secs)))
}

fn eval_bin_call(e &Expr, ctx EvalCtx, mut eng Engine) Value {
	if e.args.len != 2 {
		return v_null()
	}
	raw := e.args[0].eval(ctx, mut eng)
	mut period := e.args[1].eval(ctx, mut eng).as_num() or { 300.0 }
	if period <= 0 {
		period = 300.0
	}
	if t := raw.as_time() {
		return v_time(time.unix((t.unix() / i64(period)) * i64(period)))
	}
	return raw
}

fn eval_str_fn(e &Expr, ctx EvalCtx, mut eng Engine, lower bool) Value {
	if e.args.len != 1 {
		return v_null()
	}
	s := e.args[0].eval(ctx, mut eng).as_string()
	return v_str(if lower { s.to_lower() } else { s.to_upper() })
}

fn eval_len_fn(e &Expr, ctx EvalCtx, mut eng Engine) Value {
	if e.args.len != 1 {
		return v_null()
	}
	return v_num(f64(e.args[0].eval(ctx, mut eng).as_string().len))
}
