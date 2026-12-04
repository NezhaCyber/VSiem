// A small, dependency-free regular-expression engine for KQL `matches regex`.
//
// Why not the stdlib: V's vlib/regex cannot match alternation at all
// (`(mimikatz|rubeus)` never matches) and anchors `matches_string` at the start
// of the input. Both are disqualifying for detection rules, where the common
// pattern is "any of these tool names" anywhere in a field.
//
// Supported syntax (RE2-flavoured subset, case-insensitive):
//   literals            abc
//   any char            .
//   classes             [a-z0-9_]  [^/]  \d \w \s \D \W \S
//   grouping            (ab|cd)    (?:ab)
//   alternation         foo|bar
//   quantifiers         *  +  ?  {3}  {2,}  {1,4}   (each may be lazy: *?)
//   anchors             ^  $
//
// Unsupported on purpose (compile error, never silent mis-match): backreferences,
// lookarounds, named groups, inline flags. Matching is case-insensitive because
// log casing is inconsistent; patterns are documented as such.
//
// Catastrophic-backtracking safety: every attempt runs under a step budget
// (`max_steps`); exhausting it aborts the match instead of hanging an ingest
// worker. Detection rules are curated, so a rule that trips this is visible in
// `vsiem rules validate` output rather than in production latency.
module kql

enum RNodeKind {
	empty
	literal
	any
	class
	concat
	alt
	repeat
	anchor_start
	anchor_end
}

struct CharRange {
	lo u8
	hi u8
}

struct RNode {
	kind     RNodeKind = .empty
	ch       u8
	ranges   []CharRange
	negated  bool
	children []RNode
	min      int
	max      int // -1 == unbounded
	greedy   bool = true
}

pub struct Re {
pub:
	pattern        string
	anchored_start bool
	anchored_end   bool
	nodes          []RNode
}

pub const regex_max_steps = 200_000
pub const regex_max_length = 256

// compile_regex parses a pattern into an AST. It is the single validation point
// for `matches regex`, so `rules validate` catches bad patterns before runtime.
pub fn compile_regex(pattern string) !Re {
	if pattern == '' {
		return error('empty regex pattern')
	}
	if pattern.len > regex_max_length {
		return error('regex pattern longer than ${regex_max_length} bytes')
	}
	mut p := RParser{
		pat: pattern
	}
	nodes := p.parse_alt()!
	if p.pos < pattern.len {
		return error('unexpected "${pattern[p.pos..]}" at byte ${p.pos} in regex pattern')
	}
	mut anchored_start := false
	mut anchored_end := false
	if nodes.len > 0 {
		if nodes[0].kind == .anchor_start {
			anchored_start = true
		}
		if nodes[nodes.len - 1].kind == .anchor_end {
			anchored_end = true
		}
	}
	return Re{
		pattern:        pattern
		anchored_start: anchored_start
		anchored_end:   anchored_end
		nodes:          nodes
	}
}

// is_match implements substring semantics (what `matches regex` means) unless
// the pattern anchors itself.
pub fn (re &Re) is_match(text string) bool {
	mut m := RMatch{
		text:  text
		limit: regex_max_steps
	}
	if re.anchored_start {
		return m.matches_at(re, 0)
	}
	for pos in 0 .. (text.len + 1) {
		if m.matches_at(re, pos) {
			return true
		}
		if m.aborted {
			return false
		}
	}
	return false
}

// ---------------------------------------------------------------- parser

struct RParser {
mut:
	pat   string
	pos   int
	depth int
}

fn (mut p RParser) peek() u8 {
	if p.pos >= p.pat.len {
		return 0
	}
	return p.pat[p.pos]
}

fn wrap_concat(nodes []RNode) RNode {
	if nodes.len == 1 {
		return nodes[0]
	}
	return RNode{
		kind:     .concat
		children: nodes
	}
}

fn (mut p RParser) parse_alt() ![]RNode {
	mut branches := []RNode{}
	branches << wrap_concat(p.parse_concat()!)
	for p.peek() == `|` {
		p.pos++
		branches << wrap_concat(p.parse_concat()!)
	}
	if branches.len == 1 {
		return [branches[0]]
	}
	return [
		RNode{
			kind:     .alt
			children: branches
		},
	]
}

fn (mut p RParser) parse_concat() ![]RNode {
	mut nodes := []RNode{}
	for p.pos < p.pat.len {
		c := p.peek()
		if c == `|` || c == `)` {
			break
		}
		node := p.parse_repeat()!
		nodes << node
	}
	if nodes.len == 1 {
		return nodes
	}
	return [
		RNode{
			kind:     if nodes.len == 0 { .empty } else { .concat }
			children: nodes
		},
	]
}

fn (mut p RParser) parse_repeat() !RNode {
	atom := p.parse_atom()!
	c := p.peek()
	mut min := 1
	mut max := 1
	mut is_repeat := true
	match c {
		`*` {
			min = 0
			max = -1
			p.pos++
		}
		`+` {
			min = 1
			max = -1
			p.pos++
		}
		`?` {
			min = 0
			max = 1
			p.pos++
		}
		`{` {
			p.pos++
			start := p.pos
			for p.peek() != `}` && p.pos < p.pat.len {
				p.pos++
			}
			if p.pos >= p.pat.len {
				return error('unterminated {m,n} quantifier at byte ${start}')
			}
			spec := p.pat[start..p.pos]
			p.pos++ // consume }
			if spec.contains(',') {
				lo := spec.all_before(',')
				hi := spec.all_after(',')
				if lo == '' {
					return error('invalid quantifier {${spec}} at byte ${start}')
				}
				min = lo.int()
				max = if hi == '' { -1 } else { hi.int() }
			} else {
				min = spec.int()
				max = min
			}
			if min < 0 || (max != -1 && max < min) {
				return error('invalid quantifier {${spec}} at byte ${start}')
			}
			if max > 1024 || min > 1024 {
				return error('quantifier bound too large at byte ${start}')
			}
		}
		else {
			is_repeat = false
		}
	}
	if !is_repeat {
		return atom
	}
	mut greedy := true
	if p.peek() == `?` {
		p.pos++
		greedy = false
	}
	return RNode{
		kind:     .repeat
		children: [atom]
		min:      min
		max:      max
		greedy:   greedy
	}
}

fn (mut p RParser) parse_atom() !RNode {
	c := p.peek()
	if c == 0 {
		return error('unexpected end of regex pattern')
	}
	match c {
		`(` {
			p.pos++
			p.depth++
			if p.depth > 12 {
				return error('regex nesting deeper than 12 groups')
			}
			if p.peek() == `?` {
				if p.pat[p.pos..].starts_with('?:') {
					p.pos += 2
				} else {
					return error('unsupported group syntax "${p.pat[p.pos..p.pos + 2]}" (lookarounds and named groups are not supported)')
				}
			}
			inner := p.parse_alt()!
			if p.peek() != `)` {
				return error('missing ")" at byte ${p.pos} in regex pattern')
			}
			p.pos++
			p.depth--
			return RNode{
				kind:     .concat
				children: inner
			}
		}
		`[` {
			return p.parse_class()!
		}
		`.` {
			p.pos++
			return RNode{
				kind: .any
			}
		}
		`^` {
			p.pos++
			return RNode{
				kind: .anchor_start
			}
		}
		`$` {
			p.pos++
			return RNode{
				kind: .anchor_end
			}
		}
		`\\` {
			return p.parse_escape()!
		}
		`*`, `+`, `?` {
			return error('quantifier "${c.ascii_str()}" with nothing to repeat at byte ${p.pos}')
		}
		`)` {
			return error('unmatched ")" at byte ${p.pos}')
		}
		else {
			p.pos++
			return RNode{
				kind: .literal
				ch:   lower_ascii(c)
			}
		}
	}
}

fn (mut p RParser) parse_escape() !RNode {
	p.pos++ // backslash
	c := p.peek()
	if c == 0 {
		return error('trailing backslash in regex pattern')
	}
	p.pos++
	match c {
		`d` {
			return RNode{
				kind:   .class
				ranges: [CharRange{ lo: `0`, hi: `9` }]
			}
		}
		`D` {
			return RNode{
				kind:    .class
				negated: true
				ranges:  [CharRange{
					lo: `0`
					hi: `9`
				}]
			}
		}
		`w` {
			return RNode{
				kind:   .class
				ranges: [CharRange{ lo: `a`, hi: `z` }, CharRange{ lo: `0`, hi: `9` },
					CharRange{ lo: `_`, hi: `_` }, CharRange{ lo: `-`, hi: `-` }]
			}
		}
		`W` {
			return RNode{
				kind:    .class
				negated: true
				ranges:  [CharRange{ lo: `a`, hi: `z` }, CharRange{ lo: `0`, hi: `9` }]
			}
		}
		`s` {
			return RNode{
				kind:   .class
				ranges: [CharRange{ lo: u8(9), hi: u8(13) }, CharRange{ lo: ` `, hi: ` ` }]
			}
		}
		`S` {
			return RNode{
				kind:    .class
				negated: true
				ranges:  [CharRange{ lo: u8(9), hi: u8(13) }, CharRange{ lo: ` `, hi: ` ` }]
			}
		}
		`n` {
			return RNode{
				kind: .literal
				ch:   u8(10)
			}
		}
		`t` {
			return RNode{
				kind: .literal
				ch:   u8(9)
			}
		}
		`b`, `B` {
			// word boundaries are not supported; failing loudly beats surprising
			return error('word boundaries are not supported')
		}
		`1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9` {
			return error('backreferences are not supported')
		}
		else {
			return RNode{
				kind: .literal
				ch:   lower_ascii(c)
			}
		}
	}
}

fn (mut p RParser) parse_class() !RNode {
	p.pos++ // [
	mut negated := false
	if p.peek() == `^` {
		negated = true
		p.pos++
	}
	mut ranges := []CharRange{}
	mut first := true
	for p.pos < p.pat.len {
		if p.peek() == `]` && !first {
			p.pos++
			if ranges.len == 0 && !negated {
				return error('empty character class "[]" at byte ${p.pos}')
			}
			return RNode{
				kind:    .class
				negated: negated
				ranges:  ranges
			}
		}
		first = false
		c := p.peek()
		if c == `\\` {
			p.pos++
			e := p.peek()
			p.pos++
			match e {
				`d` {
					ranges << CharRange{ lo: `0`, hi: `9` }
				}
				`w` {
					ranges << CharRange{ lo: `a`, hi: `z` }
					ranges << CharRange{ lo: `0`, hi: `9` }
					ranges << CharRange{ lo: `_`, hi: `_` }
				}
				`s` {
					ranges << CharRange{ lo: u8(9), hi: u8(13) }
					ranges << CharRange{ lo: ` `, hi: ` ` }
				}
				`n` {
					ranges << CharRange{ lo: u8(10), hi: u8(10) }
				}
				`t` {
					ranges << CharRange{ lo: u8(9), hi: u8(9) }
				}
				else {
					ranges << CharRange{ lo: lower_ascii(e), hi: lower_ascii(e) }
				}
			}
			continue
		}
		p.pos++
		if p.peek() == `-` && p.pos + 1 < p.pat.len && p.pat[p.pos + 1] != `]` {
			p.pos++ // -
			hi := p.peek()
			if hi == 0 {
				return error('unterminated character class')
			}
			p.pos++
			if hi < c {
				return error('invalid character range "${c.ascii_str()}-${hi.ascii_str()}"')
			}
			ranges << CharRange{ lo: lower_ascii(c), hi: lower_ascii(hi) }
			continue
		}
		ranges << CharRange{ lo: lower_ascii(c), hi: lower_ascii(c) }
	}
	return error('unterminated character class at byte ${p.pos}')
}

fn lower_ascii(c u8) u8 {
	if c >= `A` && c <= `Z` {
		return c + 32
	}
	return c
}

// ---------------------------------------------------------------- matcher

struct RMatch {
mut:
	text    string
	steps   int
	limit   int
	aborted bool
}

fn (mut m RMatch) step() bool {
	m.steps++
	if m.steps > m.limit {
		m.aborted = true
		return false
	}
	return true
}

fn (mut m RMatch) matches_at(re &Re, pos int) bool {
	ends := m.ends(re.nodes, pos)
	if m.aborted {
		return false
	}
	for e in ends {
		if !re.anchored_end || e == m.text.len {
			return true
		}
	}
	return false
}

// ends returns every position the node list can consume up to, starting at pos.
// Backtracking lives here: callers try each candidate continuation.
fn (mut m RMatch) ends(nodes []RNode, pos int) []int {
	if !m.step() {
		return []
	}
	if nodes.len == 0 {
		return [pos]
	}
	mut out := []int{}
	first := nodes[0]
	for mid in m.node_ends(first, pos) {
		if m.aborted {
			return out
		}
		if nodes.len == 1 {
			out << mid
			continue
		}
		for e in m.ends(nodes[1..], mid) {
			out << e
		}
	}
	return dedup_ints(out)
}

fn (mut m RMatch) node_ends(node RNode, pos int) []int {
	if !m.step() {
		return []
	}
	match node.kind {
		.empty {
			return [pos]
		}
		.literal {
			if pos < m.text.len && lower_ascii(m.text[pos]) == node.ch {
				return [pos + 1]
			}
			return []
		}
		.any {
			if pos < m.text.len && m.text[pos] != u8(10) {
				return [pos + 1]
			}
			return []
		}
		.class {
			if pos < m.text.len {
				c := lower_ascii(m.text[pos])
				mut hit := false
				for r in node.ranges {
					if c >= r.lo && c <= r.hi {
						hit = true
						break
					}
				}
				if hit != node.negated {
					return [pos + 1]
				}
			}
			return []
		}
		.anchor_start {
			return if pos == 0 { [pos] } else { [] }
		}
		.anchor_end {
			return if pos == m.text.len { [pos] } else { [] }
		}
		.concat {
			return m.ends(node.children, pos)
		}
		.alt {
			mut out := []int{}
			for branch in node.children {
				for e in m.ends([branch], pos) {
					out << e
				}
			}
			return dedup_ints(out)
		}
		.repeat {
			return m.repeat_ends(node, pos)
		}
	}
}

fn (mut m RMatch) repeat_ends(node RNode, pos int) []int {
	max_iter := if node.max < 0 { 64 } else { node.max }
	mut collected := []int{}
	mut frontier := [pos]
	mut count := 0
	if node.min == 0 {
		collected << pos
	}
	for count < max_iter {
		mut next := []int{}
		for p in frontier {
			for e in m.ends(node.children, p) {
				// a zero-width iteration would loop forever
				if e > p {
					next << e
				}
			}
		}
		if m.aborted || next.len == 0 {
			break
		}
		next = dedup_ints(next)
		count++
		if count >= node.min {
			for e in next {
				collected << e
			}
		}
		frontier = next.clone()
	}
	// greedy wants the longest match first, lazy the shortest
	mut out := dedup_ints(collected)
	if node.greedy {
		out.sort(a > b)
	} else {
		out.sort(a < b)
	}
	return out
}

fn dedup_ints(xs []int) []int {
	mut seen := map[int]bool{}
	mut out := []int{cap: xs.len}
	for x in xs {
		if !seen[x] {
			seen[x] = true
			out << x
		}
	}
	return out
}
