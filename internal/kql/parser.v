// Recursive-descent parser for the VSiem KQL subset.
module kql

pub struct Parser {
mut:
	toks []Token
	pos  int
	orig string
}

pub fn parse(text string) !Statement {
	toks := tokenize(text)!
	mut p := Parser{
		toks: toks
		orig: text
	}
	return p.parse_statement()
}

fn (p &Parser) peek() Token {
	if p.pos >= p.toks.len {
		return Token{}
	}
	return p.toks[p.pos]
}

fn (p &Parser) check(kind TokenKind) bool {
	return p.peek().kind == kind
}

fn (p &Parser) check_kw(word string) bool {
	t := p.peek()
	return t.kind == .ident && t.text.to_lower() == word
}

fn (mut p Parser) advance() Token {
	t := p.peek()
	if p.pos < p.toks.len {
		p.pos++
	}
	return t
}

fn (mut p Parser) expect(kind TokenKind, what string) !Token {
	if !p.check(kind) {
		return error('expected ${what} at byte ${p.peek().pos}, found ${p.describe(p.peek())}')
	}
	return p.advance()
}

fn (p &Parser) describe(t Token) string {
	return match t.kind {
		.eof { 'end of query' }
		.str { 'string "${t.text}"' }
		else { '"${t.text}"' }
	}
}

fn (mut p Parser) parse_statement() !Statement {
	mut st := Statement{
		text: p.orig.trim_space()
	}
	if p.check(.eof) {
		return error('empty query')
	}
	tok := p.expect(.ident, 'a stream name such as AuthLogs')!
	lower := tok.text.to_lower()
	if lower != '*' && lower !in known_streams {
		return error('unknown stream "${tok.text}" at byte ${tok.pos}; expected one of ${known_streams}')
	}
	st.stream = tok.text
	for p.check(.pipe) {
		p.advance()
		pipe := p.parse_pipe()!
		if pipe.kind == .summarize {
			st.has_agg = true
		}
		st.pipes << pipe
	}
	if !p.check(.eof) {
		last := p.peek()
		return error('unexpected ${p.describe(last)} after the query at byte ${last.pos}; every clause must start with "|"')
	}
	if st.pipes.len == 0 {
		return error('query has no operators at byte ${tok.pos}; append "| where ..." or "| summarize count() by src_ip"')
	}
	return st
}

fn (mut p Parser) parse_pipe() !Pipe {
	tok := p.peek()
	if tok.kind != .ident {
		return error('expected an operator name after "|" at byte ${tok.pos}, found ${p.describe(tok)}')
	}
	kw := tok.text.to_lower()
	match kw {
		'where' {
			p.advance()
			expr := p.parse_or()!
			return Pipe{
				kind: .where
				expr: expr
			}
		}
		'project' {
			p.advance()
			mut fields := []string{}
			for {
				f := p.expect(.ident, 'a field name in project')!
				fields << f.text
				if p.check(.comma) {
					p.advance()
					continue
				}
				break
			}
			if fields.len == 0 {
				return error('project needs at least one field at byte ${tok.pos}')
			}
			return Pipe{
				kind:   .project
				fields: fields
			}
		}
		'summarize' {
			p.advance()
			return p.parse_summarize(tok.pos)
		}
		'sort' {
			p.advance()
			if p.check_kw('by') {
				p.advance()
			} else {
				return error('sort must be written "sort by <field> [desc]" at byte ${tok.pos}')
			}
			mut specs := []SortSpec{}
			for {
				f := p.expect(.ident, 'a field name in sort by')!
				mut desc := false
				if p.check_kw('desc') {
					p.advance()
					desc = true
				} else if p.check_kw('asc') {
					p.advance()
				}
				specs << SortSpec{
					field: f.text
					desc:  desc
				}
				if p.check(.comma) {
					p.advance()
					continue
				}
				break
			}
			return Pipe{
				kind:  .sort
				sorts: specs
			}
		}
		'take' {
			p.advance()
			n := p.expect(.number, 'a positive integer after take')!
			count := int(n.num)
			if count <= 0 {
				return error('take needs a positive integer at byte ${n.pos}')
			}
			return Pipe{
				kind: .take
				take: count
			}
		}
		else {
			return error('unsupported operator "| ${tok.text}" at byte ${tok.pos}; supported operators: where, project, summarize, sort by, take')
		}
	}
}

fn (mut p Parser) parse_summarize(start int) !Pipe {
	mut aggs := []Agg{}
	for {
		fn_tok := p.expect(.ident, 'an aggregate function such as count()')!
		name := fn_tok.text.to_lower()
		if name !in ['count', 'countdistinct', 'dcount', 'sum', 'avg', 'min', 'max', 'make_set'] {
			return error('"${fn_tok.text}" is not a summarize function at byte ${fn_tok.pos}; use count, countdistinct, sum, avg, min, max or make_set')
		}
		p.expect(.lparen, '"(" after ${name}')!
		mut arg := ''
		if !p.check(.rparen) {
			arg_tok := p.peek()
			match arg_tok.kind {
				.ident {
					p.advance()
					// countdistinct(bin(timestamp, 5m)) is idiomatic KQL
					if arg_tok.text.to_lower() == 'bin' && p.check(.lparen) {
						p.advance()
						f := p.expect(.ident, 'a field inside bin()')!.text
						p.expect(.comma, '"," between bin() arguments')!
						d := p.expect(.duration, 'a duration inside bin()')!
						p.expect(.rparen, '")" closing bin()')!
						arg = 'bin(${f},${int(d.num)}s)'
					} else {
						arg = arg_tok.text
					}
				}
				.str {
					p.advance()
					arg = arg_tok.text
				}
				else {
					return error('summarize argument must be a field name at byte ${arg_tok.pos}, found ${p.describe(arg_tok)}')
				}
			}
		}
		p.expect(.rparen, '")" after ${name}(...')!
		if name != 'count' && arg == '' {
			return error('${name}() needs a field argument at byte ${fn_tok.pos}')
		}
		mut alias := ''
		if p.check_kw('as') {
			p.advance()
			alias = p.expect(.ident, 'an alias after "as"')!.text
		}
		if alias == '' {
			alias = if name == 'count' {
				'count_'
			} else {
				'${name}_${arg.replace('.', '_')}'
			}
		}
		aggs << Agg{
			func:  name
			arg:   arg
			alias: alias
		}
		if p.check(.comma) {
			p.advance()
			continue
		}
		break
	}
	mut by_keys := []string{}
	if p.check_kw('by') {
		p.advance()
		for {
			t := p.peek()
			if t.kind == .ident && t.text.to_lower() == 'bin' {
				p.advance()
				p.expect(.lparen, '"(" after bin')!
				field := p.expect(.ident, 'a timestamp field inside bin()')!.text
				p.expect(.comma, '"," between bin() arguments')!
				dur := p.expect(.duration, 'a duration such as 5m inside bin()')!
				p.expect(.rparen, '")" after bin(...)')!
				by_keys << 'bin(${field},${int(dur.num)}s)'
			} else {
				f := p.expect(.ident, 'a grouping field after "by"')!
				by_keys << f.text
			}
			if p.check(.comma) {
				p.advance()
				continue
			}
			break
		}
	}
	if aggs.len == 0 {
		return error('summarize needs at least one aggregate at byte ${start}')
	}
	return Pipe{
		kind: .summarize
		aggs: aggs
		by:   by_keys
	}
}

// ---------------------------------------------------------------- expressions

fn (mut p Parser) parse_or() !&Expr {
	mut left := p.parse_and()!
	for p.check_kw('or') {
		p.advance()
		right := p.parse_and()!
		left = binary_expr('or', left, right)
	}
	return left
}

fn (mut p Parser) parse_and() !&Expr {
	mut left := p.parse_not()!
	for p.check_kw('and') {
		p.advance()
		right := p.parse_not()!
		left = binary_expr('and', left, right)
	}
	return left
}

fn (mut p Parser) parse_not() !&Expr {
	if p.check_kw('not') {
		p.advance()
		inner := p.parse_not()!
		mut node := new_expr(.unary)
		node.op = 'not'
		node.left = inner
		return node
	}
	return p.parse_comparison()
}

fn (mut p Parser) parse_comparison() !&Expr {
	left := p.parse_primary()!
	t := p.peek()
	if t.kind == .op && t.text in comparison_ops {
		p.advance()
		right := p.parse_primary()!
		return binary_expr(t.text, left, right)
	}
	if t.kind == .ident {
		word := t.text.to_lower()
		if word in ['contains', 'startswith', 'endswith', 'has'] {
			p.advance()
			right := p.parse_primary()!
			return binary_expr(word, left, right)
		}
		if word == 'in' {
			p.advance()
			p.expect(.lparen, '"(" after "in"')!
			mut list := []Value{}
			for {
				list << p.parse_literal_value()!
				if p.check(.comma) {
					p.advance()
					continue
				}
				break
			}
			p.expect(.rparen, '")" closing the in(...) list')!
			mut node := new_expr(.in_list)
			node.left = left
			node.list = list
			return node
		}
		if word == 'between' {
			p.advance()
			p.expect(.lparen, '"(" after between')!
			lo := p.parse_literal_value()!
			p.expect(.comma, '"," inside between(...)')!
			hi := p.parse_literal_value()!
			p.expect(.rparen, '")" closing between(...)')!
			mut node := new_expr(.between)
			node.left = left
			node.list = [lo, hi]
			return node
		}
		if word == 'matches' {
			p.advance()
			if !p.check_kw('regex') {
				return error('"matches" must be followed by "regex" at byte ${p.peek().pos}')
			}
			p.advance()
			pat_tok := p.expect(.str, 'a quoted regex pattern after "matches regex"')!
			if pat_tok.text.len > 256 {
				return error('regex pattern longer than 256 bytes at byte ${pat_tok.pos} is not allowed')
			}
			compile_regex(pat_tok.text) or {
				return error('invalid regex at byte ${pat_tok.pos}: ${err}')
			}
			mut node := new_expr(.matches)
			node.left = left
			node.pattern = pat_tok.text
			return node
		}
	}
	return left
}

fn (mut p Parser) parse_literal_value() !Value {
	t := p.peek()
	return match t.kind {
		.str {
			p.advance()
			v_str(t.text)
		}
		.number {
			p.advance()
			v_num(t.num)
		}
		.duration {
			p.advance()
			v_num(t.num)
		}
		.ident {
			p.advance()
			match t.text.to_lower() {
				'true' { v_bool(true) }
				'false' { v_bool(false) }
				'null' { v_null() }
				else { v_str(t.text) }
			}
		}
		else {
			return error('expected a literal value at byte ${t.pos}, found ${p.describe(t)}')
		}
	}
}

fn (mut p Parser) parse_primary() !&Expr {
	t := p.peek()
	match t.kind {
		.lparen {
			p.advance()
			inner := p.parse_or()!
			p.expect(.rparen, '")" closing the group')!
			return inner
		}
		.str {
			p.advance()
			mut node := new_expr(.literal)
			node.lit = v_str(t.text)
			node.pos = t.pos
			return node
		}
		.number {
			p.advance()
			mut node := new_expr(.literal)
			node.lit = v_num(t.num)
			node.pos = t.pos
			return node
		}
		.duration {
			p.advance()
			mut node := new_expr(.literal)
			node.lit = v_num(t.num)
			node.pos = t.pos
			return node
		}
		.ident {
			lower := t.text.to_lower()
			if lower == 'true' || lower == 'false' {
				p.advance()
				mut node := new_expr(.literal)
				node.lit = v_bool(lower == 'true')
				node.pos = t.pos
				return node
			}
			if p.pos + 1 < p.toks.len && p.toks[p.pos + 1].kind == .lparen {
				return p.parse_call()
			}
			p.advance()
			mut node := new_expr(.field)
			node.field = t.text
			node.pos = t.pos
			return node
		}
		else {
			return error('expected a field or literal at byte ${t.pos}, found ${p.describe(t)}')
		}
	}
}

fn (mut p Parser) parse_call() !&Expr {
	name_tok := p.advance()
	name := name_tok.text.to_lower()
	if name !in known_functions {
		return error('unknown function "${name_tok.text}" at byte ${name_tok.pos}; known functions: ${known_functions}')
	}
	p.expect(.lparen, '"(" after ${name}')!
	mut args := []Expr{}
	for !p.check(.rparen) {
		arg := p.parse_primary()!
		args << *arg
		if p.check(.comma) {
			p.advance()
			continue
		}
		break
	}
	p.expect(.rparen, '")" closing ${name}(...)')!
	// arity checks keep rule bugs at validation time, not at 3am
	expected := match name {
		'count', 'now' { 0 }
		'countdistinct', 'dcount', 'sum', 'avg', 'min', 'max', 'make_set', 'tolower',
		'toupper', 'len', 'ago' {
			1
		}
		'bin' { 2 }
		else { args.len }
	}
	if args.len != expected {
		return error('${name}() takes ${expected} argument(s) at byte ${name_tok.pos}, got ${args.len}')
	}
	mut node := new_expr(.call)
	node.field = name
	node.args = args
	node.pos = name_tok.pos
	return node
}

fn binary_expr(op string, left &Expr, right &Expr) &Expr {
	mut node := new_expr(.binary)
	node.op = op
	node.left = left
	node.right = right
	node.pos = left.pos
	return node
}
