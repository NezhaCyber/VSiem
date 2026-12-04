// AWS Signature Version 4 for the SQS control plane.
//
// S3 object reads use net.s3 (already correct); SQS ReceiveMessage/DeleteMessage
// have no stdlib client, so the daemon signs those two calls itself. The signer is
// covered by the AWS-published reference vectors, so a regression here fails tests
// instead of production ingestion.
module netx

import crypto.hmac
import crypto.sha256
import strings
import time

pub const sigv4_algo = 'AWS4-HMAC-SHA256'

pub struct AwsCredentials {
pub:
	access_key_id     string
	secret_access_key string
	session_token     string
	region            string = 'us-east-1'
}

pub struct SignInput {
pub:
	method    string
	host      string
	path      string = '/'
	query     string
	payload   string
	service   string = 'sqs'
	headers   map[string]string
	sign_time time.Time
}

// sign_aws_v4 returns every header the caller must send, including Authorization.
// It never includes the secret key in its output.
pub fn sign_aws_v4(creds AwsCredentials, input SignInput) !map[string]string {
	if creds.access_key_id == '' || creds.secret_access_key == '' {
		return error('AWS credentials are not configured (access key / secret missing)')
	}
	t := if input.sign_time.is_zero() { time.now().as_utc() } else { input.sign_time.as_utc() }
	date_stamp := date_stamp_only(t)
	time_stamp := time_stamp_only(t)
	amz_date := '${date_stamp}T${time_stamp}Z'
	scope := '${date_stamp}/${creds.region}/${input.service}/aws4_request'
	payload_hash := sha256_hex(input.payload.bytes())

	mut hdrs := map[string]string{}
	hdrs['host'] = input.host
	hdrs['x-amz-date'] = amz_date
	hdrs['x-amz-content-sha256'] = payload_hash
	if creds.session_token != '' {
		hdrs['x-amz-security-token'] = creds.session_token
	}
	for k, v in input.headers {
		hdrs[k.to_lower()] = v
	}
	mut keys := hdrs.keys()
	keys.sort()
	mut canonical_headers := strings.new_builder(256)
	mut signed_names := []string{cap: keys.len}
	for k in keys {
		v := hdrs[k].trim_space().replace('  ', ' ')
		canonical_headers.write_string('${k}:${v}\n')
		signed_names << k
	}
	signed_headers := signed_names.join(';')
	canonical_uri := canonical_uri_path(input.path)
	canonical_query := canonical_query_string(input.query)
	// CanonicalHeaders each end with "\n", and the canonical-request format adds
	// one more "\n" before SignedHeaders: that blank line is required.
	canonical_request := '${input.method}\n${canonical_uri}\n${canonical_query}\n${canonical_headers.str()}\n${signed_headers}\n${payload_hash}'
	string_to_sign := '${sigv4_algo}\n${amz_date}\n${scope}\n${sha256_hex(canonical_request.bytes())}'
	signing_key := derive_signing_key(creds.secret_access_key, date_stamp, creds.region,
		input.service)
	signature := hmac_sha256(signing_key, string_to_sign.bytes()).hex()
	mut out := hdrs.clone()
	out['authorization'] = '${sigv4_algo} Credential=${creds.access_key_id}/${scope}, SignedHeaders=${signed_headers}, Signature=${signature}'
	return out
}

fn pad2(n int) string {
	return if n < 10 { '0${n}' } else { '${n}' }
}

// date_stamp_only renders YYYYMMDD in UTC (AWS wants no separators).
fn date_stamp_only(t time.Time) string {
	return '${t.year}${pad2(t.month)}${pad2(t.day)}'
}

// time_stamp_only renders HHMMSS in UTC.
fn time_stamp_only(t time.Time) string {
	return '${pad2(t.hour)}${pad2(t.minute)}${pad2(t.second)}'
}

pub fn derive_signing_key(secret string, date_stamp string, region string, service string) []u8 {
	k_date := hmac_sha256(('AWS4' + secret).bytes(), date_stamp.bytes())
	k_region := hmac_sha256(k_date, region.bytes())
	k_service := hmac_sha256(k_region, service.bytes())
	return hmac_sha256(k_service, 'aws4_request'.bytes())
}

pub fn hmac_sha256(key []u8, data []u8) []u8 {
	return hmac.new(key, data, sha256.sum256, sha256.block_size)
}

pub fn sha256_hex(data []u8) string {
	return sha256.sum256(data).hex()
}

// canonical_uri_path percent-encodes per AWS rules but keeps the path separator.
pub fn canonical_uri_path(path string) string {
	if path == '' {
		return '/'
	}
	mut out := strings.new_builder(path.len + 8)
	for c in path.bytes() {
		if c == `/` || is_unreserved(c) {
			out.write_u8(c)
		} else {
			out.write_string('%${c.hex().to_upper()}')
		}
	}
	return out.str()
}

// canonical_query_string sorts encoded `k=v` pairs, as SigV4 requires.
pub fn canonical_query_string(query string) string {
	if query == '' {
		return ''
	}
	mut pairs := []string{}
	for part in query.split('&') {
		if part == '' {
			continue
		}
		k := part.all_before('=')
		v := if part.contains('=') { part.all_after('=') } else { '' }
		pairs << '${percent_encode(k)}=${percent_encode(v)}'
	}
	pairs.sort()
	return pairs.join('&')
}

pub fn percent_encode(s string) string {
	mut out := strings.new_builder(s.len)
	for c in s.bytes() {
		if is_unreserved(c) {
			out.write_u8(c)
		} else {
			out.write_string('%${c.hex().to_upper()}')
		}
	}
	return out.str()
}

fn is_unreserved(c u8) bool {
	return (c >= `a` && c <= `z`) || (c >= `A` && c <= `Z`) || (c >= `0` && c <= `9`)
		|| c == `-` || c == `_` || c == `.` || c == `~`
}

// split_host_path extracts the pieces SigV4 hashes. Kept public so ingest can log
// the endpoint without leaking credentials.
pub struct ParsedUrl {
pub:
	scheme string
	host   string
	path   string
	query  string
}

pub fn parse_url(url string) !ParsedUrl {
	if !url.contains('://') {
		return error('not an absolute URL: ${url}')
	}
	scheme := url.all_before('://').to_lower()
	rest := url.all_after('://')
	host := rest.all_before('/').all_before('?')
	if host == '' {
		return error('URL has no host: ${url}')
	}
	mut path := '/'
	mut query := ''
	if slash := rest.index('/') {
		path = rest[slash..]
	} else if q := rest.index('?') {
		query = rest[q + 1..]
		return ParsedUrl{
			scheme: scheme
			host:   host
			path:   path
			query:  query
		}
	}
	if q := path.index('?') {
		query = path[q + 1..]
		path = path[..q]
	}
	return ParsedUrl{
		scheme: scheme
		host:   host
		path:   path
		query:  query
	}
}
