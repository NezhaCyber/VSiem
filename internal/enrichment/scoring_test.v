module enrichment

import internal.config
import time

const now_ts = 1767225600

fn weights() config.RiskWeights {
	return config.RiskWeights{
		verdict_malicious:    70.0
		verdict_suspicious:   45.0
		verdict_unknown:      20.0
		verdict_benign:       5.0
		per_source:           6.0
		max_source_bonus:     24.0
		recency_window_hours: 72.0
		recency_max:          8.0
		max_hit_bonus:        12.0
		hit_pressure:         4.0
		api_bonus:            6.0
		dispatched_bonus:     10.0
	}
}

fn test_verdict_baselines() {
	w := weights()
	now := time.unix(now_ts)
	assert score_risk(RiskInput{ verdict: .malicious }, w, now) == 70.0
	assert score_risk(RiskInput{ verdict: .suspicious }, w, now) == 45.0
	assert score_risk(RiskInput{ verdict: .unknown }, w, now) == 20.0
	assert score_risk(RiskInput{ verdict: .benign }, w, now) == 5.0
}

fn test_corroboration_is_capped() {
	w := weights()
	now := time.unix(now_ts)
	two := score_risk(RiskInput{
		verdict:      .malicious
		source_count: 2
	}, w, now)
	assert two == 76.0 // 70 + 6
	ten := score_risk(RiskInput{
		verdict:      .malicious
		source_count: 10
	}, w, now)
	assert ten == 94.0 // 70 + capped 24
}

fn test_recency_decays_linearly() {
	w := weights()
	now := time.unix(now_ts)
	fresh := score_risk(RiskInput{
		verdict:   .suspicious
		last_seen: time.unix(now_ts)
	}, w, now)
	assert fresh == 53.0 // 45 + 8
	mid := score_risk(RiskInput{
		verdict:   .suspicious
		last_seen: time.unix(now_ts - 36 * 3600)
	}, w, now)
	assert mid == 49.0 // 45 + 4
	stale := score_risk(RiskInput{
		verdict:   .suspicious
		last_seen: time.unix(now_ts - 100 * 3600)
	}, w, now)
	assert stale == 45.0
}

fn test_hits_and_api_bonuses() {
	w := weights()
	now := time.unix(now_ts)
	hit := score_risk(RiskInput{
		verdict:       .malicious
		observed_hits: 2
	}, w, now)
	assert hit == 78.0 // 70 + 8
	capped := score_risk(RiskInput{
		verdict:       .malicious
		observed_hits: 100
	}, w, now)
	assert capped == 82.0 // 70 + capped 12
	api := score_risk(RiskInput{
		verdict:     .malicious
		api_signals: 1
	}, w, now)
	assert api == 73.0 // 70 + 3
}

fn test_clamped_to_100() {
	w := weights()
	now := time.unix(now_ts)
	maxed := score_risk(RiskInput{
		verdict:       .malicious
		source_count:  10
		last_seen:     time.unix(now_ts)
		observed_hits: 100
		api_signals:   10
		dispatching:   true
	}, w, now)
	assert maxed == 100.0
}

fn test_risk_levels() {
	assert risk_level(0) == 'info'
	assert risk_level(19.9) == 'info'
	assert risk_level(20) == 'low'
	assert risk_level(40) == 'medium'
	assert risk_level(60) == 'high'
	assert risk_level(80) == 'critical'
	assert min_risk_for_level('p0') == 80.0
	assert min_risk_for_level('high') == 60.0
	assert min_risk_for_level('nonsense') == 0.0
}
