// HTTP transport with explicit deadlines. Everything outbound in VSiem goes
// through this type, so a hostile or unreachable endpoint can never wedge an
// ingest worker: fetch has a hard read timeout and a bounded retry count.
module netx

import net.http
import time

pub struct HttpResponse {
pub:
	status     int
	body       string
	elapsed_ms i64
}

// Transport is the seam tests use to replay fixtures without network access.
pub interface Transport {
	get(url string, headers map[string]string) !HttpResponse
	post(url string, body string, headers map[string]string) !HttpResponse
}

pub struct HttpClient {
pub:
	timeout_ms int    = 4000
	user_agent string = 'vsiem/0.1 (+https://github.com/ctkqiang/VSiem)'
	retries    int
}

pub fn new_http_client(timeout_ms int, user_agent string, retries int) HttpClient {
	return HttpClient{
		timeout_ms: timeout_ms
		user_agent: user_agent
		retries:    retries
	}
}

pub fn (c &HttpClient) get(url string, headers map[string]string) !HttpResponse {
	return c.request(http.Method.get, url, '', headers)
}

pub fn (c &HttpClient) post(url string, body string, headers map[string]string) !HttpResponse {
	return c.request(http.Method.post, url, body, headers)
}

fn (c &HttpClient) request(method http.Method, url string, body string,
	headers map[string]string) !HttpResponse {
	if !url.starts_with('http://') && !url.starts_with('https://') {
		return error('refusing non-http(s) URL: ${url}')
	}
	mut attempt := 0
	mut last_error := 'no attempt made'
	timeout := if c.timeout_ms > 0 { c.timeout_ms } else { 4000 }
	for attempt <= c.retries {
		started := time.now()
		resp := http.fetch(http.FetchConfig{
			url:          url
			method:       method
			header:       build_headers(headers)
			data:         body
			user_agent:   c.user_agent
			read_timeout: i64(timeout) * time.millisecond
			max_retries:  0
		}) or {
			last_error = err.msg()
			attempt++
			continue
		}
		return HttpResponse{
			status:     resp.status_code
			body:       resp.body
			elapsed_ms: time.now().unix_milli() - started.unix_milli()
		}
	}
	return error('${method.str().to_upper()} ${redact_url(url)} failed after ${c.retries + 1} attempt(s): ${last_error}')
}

fn build_headers(headers map[string]string) http.Header {
	mut h := http.Header{}
	for k, v in headers {
		h.add_custom(k, v) or { continue }
	}
	return h
}

// redact_url strips query strings before logging or erroring: API keys
// frequently live in AWS-style query parameters (ThreatBook, FOFA, Quake).
pub fn redact_url(url string) string {
	if !url.contains('?') {
		return url
	}
	return '${url.all_before('?')}?<redacted>'
}
