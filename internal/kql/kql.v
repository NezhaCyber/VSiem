// VSiem KQL: a small, curated subset of Kusto Query Language.
//
// Supported shape:
//   Stream | where <expr> | project <fields> | summarize <aggs> [by <keys>] | sort by <field> [desc] | take N
//
// Expression operators: == = != < <= > >= contains startswith endswith has
// matches regex, in (...), between (a, b), and/or/not, parentheses.
// Functions: count() countdistinct(f) sum(f) avg(f) min(f) max(f) make_set(f),
//            bin(timestamp, 5m), ago(1h), now(), tolower(x), toupper(x), len(x).
//
// The grammar is deliberately closed: a rule that does not parse is a rule that
// never silently under-detects. Unsupported Kusto syntax is a compile-time error
// with a named location, surfaced by `vsiem rules validate`.
module kql

import internal.model
import time

pub enum TokenKind {
	ident
	str
	number
	duration
	op
	lparen
	rparen
	comma
	pipe
	eof
}

pub struct Token {
pub:
	kind TokenKind = .eof
	text string
	pos  int
	num  f64
}

pub enum ValueKind {
	string
	number
	bool
	time
	null
}

// Value is the evaluated form of a KQL literal/field. Coercion happens at
// comparison time so a vendor sending "404" as a string still compares to 404.
pub struct Value {
pub mut:
	kind ValueKind = .string
	s    string
	f    f64
	b    bool
	t    time.Time
}

pub fn v_str(s string) Value {
	return Value{
		kind: .string
		s:    s
	}
}

pub fn v_num(f f64) Value {
	return Value{
		kind: .number
		f:    f
	}
}

pub fn v_bool(b bool) Value {
	return Value{
		kind: .bool
		b:    b
	}
}

pub fn v_time(t time.Time) Value {
	return Value{
		kind: .time
		t:    t
	}
}

pub fn v_null() Value {
	return Value{
		kind: .null
	}
}

pub fn (v Value) is_null() bool {
	return v.kind == .null
}

pub fn (v Value) as_string() string {
	return match v.kind {
		.string { v.s }
		.number { trim_float(v.f) }
		.bool {
			if v.b { 'true' } else { 'false' }
		}
		.time { v.t.format_rfc3339() }
		.null { '' }
	}
}

fn trim_float(f f64) string {
	s := '${f}'
	if s.ends_with('.0') {
		return s[..s.len - 2]
	}
	return s
}

// as_num coerces strings/bools/times for numeric comparison.
pub fn (v Value) as_num() ?f64 {
	return match v.kind {
		.number { v.f }
		.string {
			if v.s.trim_space() == '' {
				none
			} else {
				mut ok := true
				for c in v.s.trim_space().bytes() {
					if !((c >= `0` && c <= `9`) || c == `.` || c == `-` || c == `+`) {
						ok = false
						break
					}
				}
				if ok { v.s.f64() } else { none }
			}
		}
		.bool {
			if v.b { f64(1) } else { f64(0) }
		}
		.time { f64(v.t.unix()) }
		.null { none }
	}
}

pub fn (v Value) as_time() ?time.Time {
	if v.kind == .time {
		return v.t
	}
	if v.kind == .string {
		return model.parse_ts(v.s)
	}
	if v.kind == .number {
		return time.unix(i64(v.f))
	}
	return none
}

pub fn (v Value) truthy() bool {
	return match v.kind {
		.bool { v.b }
		.number { v.f != 0.0 }
		.string { v.s != '' && v.s.to_lower() != 'false' && v.s != '0' }
		.time { !v.t.is_zero() }
		.null { false }
	}
}

// compare orders two values with numeric/time coercion, falling back to a
// case-insensitive string comparison (what operators expect from logs).
pub fn (a Value) compare(b Value) int {
	if a.is_null() && b.is_null() {
		return 0
	}
	if a.is_null() {
		return -1
	}
	if b.is_null() {
		return 1
	}
	if at := a.as_time() {
		if bt := b.as_time() {
			if a.kind == .time || b.kind == .time {
				if at.unix() < bt.unix() {
					return -1
				}
				if at.unix() > bt.unix() {
					return 1
				}
				return 0
			}
		}
	}
	if an := a.as_num() {
		if bn := b.as_num() {
			if an < bn {
				return -1
			}
			if an > bn {
				return 1
			}
			return 0
		}
	}
	astr := a.as_string().to_lower()
	bstr := b.as_string().to_lower()
	if astr < bstr {
		return -1
	}
	if astr > bstr {
		return 1
	}
	return 0
}

pub fn (a Value) equals(b Value) bool {
	return a.compare(b) == 0
}

// ---------------------------------------------------------------- AST

pub enum ExprKind {
	literal
	field
	call
	binary
	unary
	in_list
	between
	matches
}

pub struct Expr {
pub mut:
	kind  ExprKind = .literal
	op    string
	field string
	lit   Value
	// children (heap-allocated: the AST is a tree, not a sum type)
	left    &Expr = unsafe { nil }
	right   &Expr = unsafe { nil }
	args    []Expr
	list    []Value
	pattern string
	pos     int
}

fn new_expr(kind ExprKind) &Expr {
	return &Expr{
		kind: kind
	}
}

pub enum PipeKind {
	where
	project
	summarize
	sort
	take
}

pub struct SortSpec {
pub:
	field string
	desc  bool
}

pub struct Agg {
pub:
	func  string
	arg   string
	alias string
}

pub struct Pipe {
pub mut:
	kind   PipeKind = .where
	expr   &Expr    = unsafe { nil }
	fields []string
	aggs   []Agg
	by     []string
	sorts  []SortSpec
	take   int
}

pub struct Statement {
pub mut:
	text    string
	stream  string
	pipes   []Pipe
	has_agg bool
}

pub const known_streams = ['events', 'agentevents', 'cloudtrail', 'dnslogs', 'dns', 'authlogs',
	'auth', '*']

// known_functions is the closed function set. Anything else is a parse error.
pub const known_functions = ['count', 'countdistinct', 'dcount', 'sum', 'avg', 'min', 'max', 'make_set',
	'bin', 'ago', 'now', 'tolower', 'toupper', 'len']

// known_operators exist to produce good error messages.
pub const comparison_ops = ['==', '=', '!=', '<', '<=', '>', '>=']

pub fn (st &Statement) stream_label() string {
	if st.stream == '' {
		return 'Events'
	}
	return st.stream
}

// describe renders a one-line human summary used by `rules list` and the TUI.
pub fn (st &Statement) describe() string {
	mut parts := [st.stream_label()]
	for p in st.pipes {
		match p.kind {
			.where { parts << 'where' }
			.project { parts << 'project ${p.fields.join(', ')}' }
			.summarize { parts << 'summarize ${p.aggs.len} agg(s)' }
			.sort { parts << 'sort' }
			.take { parts << 'take ${p.take}' }
		}
	}
	return parts.join(' | ')
}
