// Tests for the network layer: SigV4 against AWS reference vectors, DoH parsing
// and the reachability probes. All HTTP is replayed through a fake transport, so
// the suite is deterministic and runs offline.
module netx

import time

struct FakeRoute {
	status int
	body   string
}

struct FakeTransport {
	routes map[string]FakeRoute
}

fn (f &FakeTransport) get(url string, headers map[string]string) !HttpResponse {
	_ = headers
	return f.lookup(url)
}

fn (f &FakeTransport) post(url string, body string, headers map[string]string) !HttpResponse {
	_ = body
	_ = headers
	return f.lookup(url)
}

fn (f &FakeTransport) lookup(url string) !HttpResponse {
	if url in f.routes {
		r := f.routes[url]
		return HttpResponse{
			status:     r.status
			body:       r.body
			elapsed_ms: 3
		}
	}
	// longest-prefix match keeps fixtures readable
	mut best := ''
	for key, _ in f.routes {
		if url.starts_with(key) && key.len > best.len {
			best = key
		}
	}
	if best != '' {
		r := f.routes[best]
		return HttpResponse{
			status:     r.status
			body:       r.body
			elapsed_ms: 3
		}
	}
	return error('no fake route for ${url}')
}

// ---------------------------------------------------------------- SigV4

fn test_sigv4_matches_aws_get_object_vector() {
	t := time.parse_iso8601('2013-05-24T00:00:00.000Z') or { panic(err) }
	creds := AwsCredentials{
		access_key_id:     'AKIAIOSFODNN7EXAMPLE'
		secret_access_key: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
		region:            'us-east-1'
	}
	headers := sign_aws_v4(creds, SignInput{
		method:    'GET'
		host:      'examplebucket.s3.amazonaws.com'
		path:      '/test.txt'
		payload:   ''
		service:   's3'
		headers:   {
			'range': 'bytes=0-9'
		}
		sign_time: t
	}) or { panic(err) }
	expected := 'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41'
	assert headers['authorization'] == expected
	assert headers['x-amz-date'] == '20130524T000000Z'
	assert headers['x-amz-content-sha256'] == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
}

fn test_sigv4_requires_credentials() {
	if _ := sign_aws_v4(AwsCredentials{}, SignInput{
		method: 'GET'
		host:   'example.com'
	}) {
		assert false, 'expected credentials error'
	} else {
		assert err.msg().contains('credentials')
	}
}

fn test_sigv4_session_token_and_determinism() {
	creds := AwsCredentials{
		access_key_id:     'AKIA'
		secret_access_key: 'secret'
		session_token:     'token-123'
		region:            'cn-north-1'
	}
	t := time.unix(1767225600)
	sign_in := SignInput{
		method:    'POST'
		host:      'sqs.cn-north-1.amazonaws.com.cn'
		path:      '/123456789012/vsiem-logs'
		payload:   'Action=ReceiveMessage&Version=2012-11-05'
		service:   'sqs'
		sign_time: t
	}
	a := sign_aws_v4(creds, sign_in) or { panic(err) }
	b := sign_aws_v4(creds, sign_in) or { panic(err) }
	assert a['authorization'] == b['authorization']
	assert a['x-amz-security-token'] == 'token-123'
	assert a['authorization'].contains('/cn-north-1/sqs/aws4_request')
	assert !a['authorization'].contains('secret')
}

fn test_canonical_query_string_sorts() {
	assert canonical_query_string('b=2&a=1&a=0') == 'a=0&a=1&b=2'
	assert canonical_query_string('') == ''
	assert canonical_query_string('queue=logs&Action=ReceiveMessage') == 'Action=ReceiveMessage&queue=logs'
}

fn test_percent_encoding() {
	assert percent_encode('a b/c') == 'a%20b%2Fc'
	assert percent_encode('ABC-_.~') == 'ABC-_.~'
	assert canonical_uri_path('') == '/'
	assert canonical_uri_path('/test$file.text') == '/test%24file.text'
	assert canonical_uri_path('/queue') == '/queue'
}

fn test_parse_url() {
	u := parse_url('https://sqs.us-east-1.amazonaws.com/123/q?Action=ReceiveMessage') or {
		panic(err)
	}
	assert u.scheme == 'https'
	assert u.host == 'sqs.us-east-1.amazonaws.com'
	assert u.path == '/123/q'
	assert u.query == 'Action=ReceiveMessage'
	u2 := parse_url('https://example.com') or { panic(err) }
	assert u2.path == '/'
	assert u2.query == ''
	if _ := parse_url('example.com') {
		assert false, 'expected invalid URL'
	} else {
		assert err.msg().contains('absolute URL')
	}
}

fn test_redact_url() {
	assert redact_url('https://api.threatbook.cn/v3/ip?apikey=SECRET') == 'https://api.threatbook.cn/v3/ip?<redacted>'
	assert redact_url('https://example.com/path') == 'https://example.com/path'
}

// ---------------------------------------------------------------- DoH

fn test_doh_a_record() {
	fake := FakeTransport{
		routes: {
			'https://cf.example/dns-query': FakeRoute{
				status: 200
				body:   '{"Status":0,"Answer":[{"name":"evil.example.com.","type":1,"TTL":60,"data":"93.184.216.34"}]}'
			}
		}
	}
	res := resolve_doh(fake, 'evil.example.com', ['https://cf.example/dns-query']) or {
		panic(err)
	}
	assert res.addresses == ['93.184.216.34']
	assert res.status == 0
	assert res.server == 'https://cf.example/dns-query'
}

fn test_doh_follows_cname() {
	fake := FakeTransport{
		routes: {
			'https://cf.example/dns-query?name=www.evil.com': FakeRoute{
				status: 200
				body:   '{"Status":0,"Answer":[{"name":"www.evil.com.","type":5,"TTL":60,"data":"evil.com."}]}'
			}
			'https://cf.example/dns-query?name=evil.com':     FakeRoute{
				status: 200
				body:   '{"Status":0,"Answer":[{"name":"evil.com.","type":1,"TTL":60,"data":"203.0.113.9"}]}'
			}
		}
	}
	res := resolve_doh(fake, 'www.evil.com', ['https://cf.example/dns-query']) or { panic(err) }
	assert res.addresses == ['203.0.113.9']
	assert res.cnames == ['evil.com']
}

fn test_doh_failover_between_servers() {
	fake := FakeTransport{
		routes: {
			'https://broken.example':  FakeRoute{
				status: 500
				body:   'oops'
			}
			'https://healthy.example': FakeRoute{
				status: 200
				body:   '{"Status":0,"Answer":[{"name":"x.com.","type":1,"TTL":60,"data":"198.51.100.4"}]}'
			}
		}
	}
	res := resolve_doh(fake, 'x.com', [
		'https://broken.example',
		'https://healthy.example',
	]) or { panic(err) }
	assert res.server == 'https://healthy.example'
	assert res.addresses == ['198.51.100.4']
}

fn test_doh_all_fail_reports_each_server() {
	fake := FakeTransport{
		routes: {
			'https://a.example': FakeRoute{
				status: 500
				body:   ''
			}
		}
	}
	if _ := resolve_doh(fake, 'nothing.example', ['https://a.example']) {
		assert false, 'expected resolution failure'
	} else {
		assert err.msg().contains('DoH resolution failed')
	}
}

// ---------------------------------------------------------------- regions

fn test_region_plan_and_labels() {
	assert region_from('CN') == .cn
	assert region_from('global') == .intl
	assert region_from('') == .auto
	assert Region.cn.label() == 'cn'
	p := region_plan('cn')
	assert p.primary == .cn
	assert p.fallback == .intl
	assert p.servers.len == doh_servers_cn.len
	assert region_plan('intl').servers[0].contains('cloudflare')
	assert servers_for(.auto).len == doh_servers_intl.len + doh_servers_cn.len
}

fn test_probes_and_health() {
	fake := FakeTransport{
		routes: {
			'https://intl-ok.example':    FakeRoute{
				status: 200
				body:   '{}'
			}
			'https://cn-blocked.example': FakeRoute{
				status: 503
				body:   'blocked'
			}
		}
	}
	probes := [
		ProbeSpec{
			label:  'intl'
			url:    'https://intl-ok.example/x'
			region: 'intl'
		},
		ProbeSpec{
			label:  'cn'
			url:    'https://cn-blocked.example/x'
			region: 'cn'
		},
	]
	results := run_probes(fake, probes)
	assert results.len == 2
	assert results[0].ok
	assert !results[1].ok
	assert region_health(results, 'intl')
	assert !region_health(results, 'cn')
	assert fastest(results, 'intl') >= 0
}

fn test_default_probes_cover_both_regions() {
	probes := default_probes()
	assert probes.len >= 10
	mut intl := 0
	mut cn := 0
	for p in probes {
		if p.region == 'intl' {
			intl++
		}
		if p.region == 'cn' {
			cn++
		}
	}
	assert intl >= 3
	assert cn >= 3
}
