// KQL lexer: text -> tokens with byte positions. Positions are what make a
// malformed rule debuggable, so every error names one.
module kql

fn is_digit(c u8) bool {
	return c >= `0` && c <= `9`
}

fn is_alpha(c u8) bool {
	return (c >= `a` && c <= `z`) || (c >= `A` && c <= `Z`) || c == `_`
}

fn is_ident_char(c u8) bool {
	return is_alpha(c) || is_digit(c) || c == `.` || c == `@` || c == `-`
}

fn is_space(c u8) bool {
	return c == ` ` || c == `\t` || c == `\n` || c == `\r`
}

// tokenize converts KQL text into tokens. It never panics; every failure is a
// positioned error message.
pub fn tokenize(text string) ![]Token {
	mut toks := []Token{}
	mut i := 0
	for i < text.len {
		c := text[i]
		if is_space(c) {
			i++
			continue
		}
		// line comments keep rule files readable
		if c == `/` && i + 1 < text.len && text[i + 1] == `/` {
			for i < text.len && text[i] != `\n` {
				i++
			}
			continue
		}
		if c == `|` {
			toks << Token{
				kind: .pipe
				text: '|'
				pos:  i
			}
			i++
			continue
		}
		if c == `(` {
			toks << Token{
				kind: .lparen
				text: '('
				pos:  i
			}
			i++
			continue
		}
		if c == `)` {
			toks << Token{
				kind: .rparen
				text: ')'
				pos:  i
			}
			i++
			continue
		}
		if c == `,` {
			toks << Token{
				kind: .comma
				text: ','
				pos:  i
			}
			i++
			continue
		}
		if c == `'` || c == `"` {
			quote := c
			start := i
			i++
			mut s := []u8{}
			mut closed := false
			for i < text.len {
				ch := text[i]
				if ch == `\\` && i + 1 < text.len {
					next := text[i + 1]
					s << match next {
						`n` { u8(10) }
						`t` { u8(9) }
						`r` { u8(13) }
						else { next }
					}
					i += 2
					continue
				}
				if ch == quote {
					closed = true
					i++
					break
				}
				s << ch
				i++
			}
			if !closed {
				return error('unterminated string literal starting at byte ${start}: close it with ${quote.ascii_str()}')
			}
			toks << Token{
				kind: .str
				text: s.bytestr()
				pos:  start
			}
			continue
		}
		if is_digit(c) || (c == `-` && i + 1 < text.len && is_digit(text[i + 1])) {
			start := i
			if c == `-` {
				i++
			}
			for i < text.len && (is_digit(text[i]) || text[i] == `.`) {
				i++
			}
			num_text := text[start..i]
			// duration suffix: 30s 5m 6h 7d
			if i < text.len {
				unit := text[i]
				secs := match unit {
					`s` { f64(1) }
					`m` { f64(60) }
					`h` { f64(3600) }
					`d` { f64(86400) }
					`w` { f64(604800) }
					else { f64(0) }
				}
				if secs > 0 && (i + 1 >= text.len || !is_ident_char(text[i + 1])) {
					toks << Token{
						kind: .duration
						text: text[start..i + 1]
						pos:  start
						num:  num_text.f64() * secs
					}
					i++
					continue
				}
			}
			toks << Token{
				kind: .number
				text: num_text
				pos:  start
				num:  num_text.f64()
			}
			continue
		}
		if is_alpha(c) {
			start := i
			for i < text.len && is_ident_char(text[i]) {
				i++
			}
			toks << Token{
				kind: .ident
				text: text[start..i]
				pos:  start
			}
			continue
		}
		// operators
		start := i
		if i + 1 < text.len {
			two := text[i..i + 2]
			if two in ['==', '!=', '<=', '>=', '=~', '!~'] {
				if two in ['=~', '!~'] {
					return error('operator "${two}" is not supported at byte ${start}; write: matches regex with a quoted pattern')
				}
				toks << Token{
					kind: .op
					text: two
					pos:  start
				}
				i += 2
				continue
			}
		}
		if c == `=` || c == `<` || c == `>` {
			toks << Token{
				kind: .op
				text: c.ascii_str()
				pos:  start
			}
			i++
			continue
		}
		return error('unexpected character "${c.ascii_str()}" at byte ${start}')
	}
	toks << Token{
		kind: .eof
		pos:  text.len
	}
	return toks
}
