module config

import os

fn test_defaults_are_valid() {
	cfg := defaults()
	report := cfg.validate()
	assert !report.has_errors(), report.errors.join('; ')
	assert cfg.version == 1
	assert cfg.deployment.region_preference == 'auto'
	assert cfg.enrichment.feeds.len == 6
	assert cfg.detection.active_profiles.len == 4
	assert cfg.tui.theme == 'midnight'
}

// repo_root anchors fixtures to the checkout instead of the process cwd.
fn repo_root() string {
	return os.dir(os.dir(os.dir(os.abs_path(@FILE))))
}

fn test_load_repo_sample_config() {
	sample := os.join_path(repo_root(), 'config', 'config.yaml')
	cfg := load(sample) or { panic('sample config must load: ${err}') }
	assert cfg.alerts.channels.len == 6
	assert cfg.channel_by_name('soc-slack') != none
	assert cfg.channels_by_kind('telegram').len == 1
	assert cfg.deployment.name == 'vsiem-prod'
	// ${VSIEM_S3_BUCKET:-vsiem-extra-logs} resolves to the fallback when unset
	if os.getenv('VSIEM_S3_BUCKET') == '' {
		assert cfg.ingest.s3.bucket == 'vsiem-extra-logs'
	}
	// Unresolved channel secrets are warnings, not errors.
	report := cfg.validate()
	assert !report.has_errors()
}

fn test_env_expansion() {
	os.setenv('VSIEM_TEST_TOKEN', 'sekrit', true)
	assert expand_env('https://hooks.example/\${VSIEM_TEST_TOKEN}/x') == 'https://hooks.example/sekrit/x'
	assert expand_env('a/\${MISSING_VAR_XYZ:-fallback}/b') == 'a/fallback/b'
	assert expand_env('no tokens here') == 'no tokens here'
	assert expand_env('$$VSIEM_TEST_TOKEN') == '$$VSIEM_TEST_TOKEN'
	os.unsetenv('VSIEM_TEST_TOKEN')
}

fn test_invalid_region_rejected() {
	path := os.join_path(os.temp_dir(), 'vsiem_bad_region.yaml')
	os.write_file(path, 'version: 1\ndeployment:\n  region_preference: mars\n') or {
		panic(err)
	}
	if cfg := load(path) {
		assert false, 'expected load to fail'
		_ = cfg
	} else {
		assert err.msg().contains('region_preference')
	}
	os.rm(path) or {}
}

fn test_invalid_channel_kind_rejected() {
	path := os.join_path(os.temp_dir(), 'vsiem_bad_channel.yaml')
	os.write_file(path, 'version: 1\nalerts:\n  channels:\n    - name: x\n      kind: carrier_pigeon\n') or {
		panic(err)
	}
	if _ := load(path) {
		assert false, 'expected load to fail'
	} else {
		assert err.msg().contains('carrier_pigeon')
	}
	os.rm(path) or {}
}

fn test_placeholder_target_is_warning() {
	path := os.join_path(os.temp_dir(), 'vsiem_placeholder.yaml')
	os.write_file(path, 'version: 1\nalerts:\n  channels:\n    - name: slack\n      kind: slack\n      webhook_url: \${NOPE_WEBHOOK}\n') or {
		panic(err)
	}
	cfg := load(path) or { panic(err) }
	joined := cfg.warnings.join('; ')
	assert joined.contains('unresolved env placeholder')
	os.rm(path) or {}
}

fn test_profile_paths() {
	mut cfg := defaults()
	cfg.detection.profiles_dir = 'config/profiles'
	cfg.detection.active_profiles = ['intl/auth', 'cn/dns_proxy.yaml']
	paths := cfg.profile_paths()
	assert paths.len == 2
	assert paths[0].ends_with('intl/auth.yaml')
	assert paths[1].ends_with('cn/dns_proxy.yaml')
}

fn test_valid_url_and_severity() {
	assert valid_url('https://hooks.slack.com/x')
	assert !valid_url('ftp://x')
	assert !valid_url('')
	assert valid_severity('critical')
	assert valid_severity('WARN')
	assert !valid_severity('nope')
}

fn test_missing_config_file_errors() {
	if _ := load('/nonexistent/vsiem.yaml') {
		assert false, 'expected error'
	} else {
		assert err.msg().contains('not found')
	}
}
