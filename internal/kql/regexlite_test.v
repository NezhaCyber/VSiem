// The regex engine is load-bearing for detection, so it gets its own table tests
// including the two things vlib/regex gets wrong (alternation, substring search).
module kql

import time

fn test_literals_and_substring() {
	re := compile_regex('evil') or { panic(err) }
	assert re.is_match('evil')
	assert re.is_match('an evil domain')
	assert re.is_match('EVIL.COM')
	assert !re.is_match('good.com')
}

fn test_alternation_is_supported() {
	re := compile_regex('(mimikatz|rubeus|sharphound)') or { panic(err) }
	assert re.is_match('C:\\tools\\mimikatz.exe')
	assert re.is_match('RUBEUS.exe')
	assert re.is_match('sharphound.ps1')
	assert !re.is_match('notepad.exe')
	// bare alternation without a group
	re2 := compile_regex('cmd|powershell') or { panic(err) }
	assert re2.is_match('cmd.exe')
	assert re2.is_match('/usr/bin/powershell')
	assert !re2.is_match('bash')
}

fn test_classes_and_escapes() {
	re := compile_regex('[a-z]+[.][a-z]{2,3}/') or { panic(err) }
	assert re.is_match('http://evil.com/x')
	re2 := compile_regex('\\d{1,3}[.]\\d{1,3}[.]\\d{1,3}[.]\\d{1,3}') or { panic(err) }
	assert re2.is_match('from 203.0.113.9 at noon')
	assert !re2.is_match('from nowhere')
	re3 := compile_regex('[^/]+[.]php') or { panic(err) }
	assert re3.is_match('/uploads/shell.php')
	assert !re3.is_match('shell.txt')
}

fn test_quantifiers_greedy_and_lazy() {
	greedy := compile_regex('a+') or { panic(err) }
	assert greedy.is_match('baaa')
	lazy := compile_regex('a+?b') or { panic(err) }
	assert lazy.is_match('aaab')
	optional := compile_regex('colou?r') or { panic(err) }
	assert optional.is_match('color')
	assert optional.is_match('colour')
	bounded := compile_regex('^ab{2,3}c$') or { panic(err) }
	assert bounded.is_match('abbc')
	assert bounded.is_match('abbbc')
	assert !bounded.is_match('abc')
	assert !bounded.is_match('abbbbc')
}

fn test_anchors() {
	start := compile_regex('^powershell') or { panic(err) }
	assert start.is_match('powershell -enc AAAA')
	assert !start.is_match('/bin/powershell')
	end := compile_regex('[.]exe$') or { panic(err) }
	assert end.is_match('C:\\x.exe')
	assert !end.is_match('x.exe.bak')
}

fn test_dotted_domains() {
	re := compile_regex('(paypal|apple)[-.]secure[.]com') or { panic(err) }
	assert re.is_match('https://paypal-secure.com/login')
	assert re.is_match('http://apple.secure.com/x')
	assert !re.is_match('https://paypal.com/login')
}

fn test_unsupported_constructs_error() {
	if _ := compile_regex('(a)\\1') {
		assert false, 'backreferences must be rejected'
	} else {
		assert err.msg().contains('backreference')
	}
	if _ := compile_regex('(?=admin)') {
		assert false, 'lookahead must be rejected'
	} else {
		assert err.msg().contains('unsupported group')
	}
	if _ := compile_regex('') {
		assert false, 'empty pattern must be rejected'
	} else {
		assert err.msg().contains('empty regex')
	}
	if _ := compile_regex('abc(') {
		assert false, 'unbalanced group must be rejected'
	} else {
		assert err.msg().contains('missing')
	}
	if _ := compile_regex('[z-a]') {
		assert false, 'reversed range must be rejected'
	} else {
		assert err.msg().contains('range')
	}
	// pattern length cap matters for ingest latency
	long := 'a'.repeat(300)
	if _ := compile_regex(long) {
		assert false, 'over-long pattern must be rejected'
	} else {
		assert err.msg().contains('longer than')
	}
}

fn test_catastrophic_backtracking_is_bounded() {
	// classic exponential blow-up: (a+)+$ against a run of a's ending in 'b'
	re := compile_regex('^(a+)+$') or { panic(err) }
	start := time_now_ms()
	matched := re.is_match('a'.repeat(40) + 'b')
	elapsed := time_now_ms() - start
	assert !matched
	// the step budget must keep this under a second on any machine
	assert elapsed < 2000
}

fn test_nested_alternation() {
	re := compile_regex('^(Get|Set)-(ChildItem|ItemProperty)$') or { panic(err) }
	assert re.is_match('Get-ChildItem')
	assert re.is_match('Set-ItemProperty')
	assert !re.is_match('Get-Item')
}

fn time_now_ms() i64 {
	return time.now().unix_milli()
}
