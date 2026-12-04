// Risk scoring: the number an incident responder actually acts on.
//
// The model is deliberately additive and auditable -- every component can be
// pointed at in a post-incident review:
//
//   risk = base(verdict)
//        + corroboration (distinct feeds, capped)
//        + recency       (linear decay over the window)
//        + hit pressure  (how often we saw it, capped)
//        + api signals   (external providers that flagged it, capped)
//        + dispatch      (bump when it is already part of a live incident)
//
// Clamped to 0..100. Deterministic for a given clock, which is why every test
// can assert exact numbers.
module enrichment

import internal.config
import internal.model
import time

pub const risk_levels = ['info', 'low', 'medium', 'high', 'critical']

pub struct RiskInput {
pub:
	verdict       model.Verdict = .unknown
	source_count  int
	first_seen    time.Time
	last_seen     time.Time
	observed_hits i64
	api_signals   int
	dispatching   bool
}

// score_risk implements the formula documented above.
pub fn score_risk(input RiskInput, w config.RiskWeights, now time.Time) f64 {
	base := match input.verdict {
		.malicious { w.verdict_malicious }
		.suspicious { w.verdict_suspicious }
		.benign { w.verdict_benign }
		.unknown { w.verdict_unknown }
	}
	mut corroboration := f64(input.source_count - 1) * w.per_source
	if input.source_count <= 1 {
		corroboration = 0
	}
	if corroboration > w.max_source_bonus {
		corroboration = w.max_source_bonus
	}
	if corroboration < 0 {
		corroboration = 0
	}
	mut recency := f64(0)
	anchor := if !input.last_seen.is_zero() { input.last_seen } else { input.first_seen }
	if !anchor.is_zero() && w.recency_window_hours > 0 {
		mut age_hours := f64(now.unix() - anchor.unix()) / 3600.0
		if age_hours < 0 {
			age_hours = 0
		}
		if age_hours <= w.recency_window_hours {
			recency = w.recency_max * (1.0 - age_hours / w.recency_window_hours)
		}
	}
	mut hits := f64(input.observed_hits) * w.hit_pressure
	if hits > w.max_hit_bonus {
		hits = w.max_hit_bonus
	}
	if hits < 0 {
		hits = 0
	}
	mut api := f64(input.api_signals) * (w.api_bonus / 2.0)
	if api > w.api_bonus {
		api = w.api_bonus
	}
	if api < 0 {
		api = 0
	}
	dispatch := if input.dispatching { w.dispatched_bonus } else { f64(0) }
	return clamp(base + corroboration + recency + hits + api + dispatch, 0.0, 100.0)
}

fn clamp(v f64, lo f64, hi f64) f64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// risk_level buckets are the vocabulary used by the TUI badges, KQL filters and
// the CSV export, so they live in one place.
pub fn risk_level(risk f64) string {
	if risk >= 80 {
		return 'critical'
	}
	if risk >= 60 {
		return 'high'
	}
	if risk >= 40 {
		return 'medium'
	}
	if risk >= 20 {
		return 'low'
	}
	return 'info'
}

// min_risk_for_level is the inverse, used by `vsiem export --risk-level high`.
pub fn min_risk_for_level(level string) f64 {
	return match level.trim_space().to_lower() {
		'critical', 'p0' { 80.0 }
		'high', 'p1' { 60.0 }
		'medium', 'med', 'p2' { 40.0 }
		'low', 'p3' { 20.0 }
		else { 0.0 }
	}
}
