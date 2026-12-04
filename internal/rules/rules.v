// Profile-scoped detection rules.
//
// A profile is a YAML file grouping rules for one telemetry domain in one region
// (config/profiles/<region>/<domain>.yaml). Each rule carries a curated KQL query
// that is compiled and validated at load time -- a rule that does not parse never
// reaches production, and `vsiem rules validate` is the gate.
module rules

import internal.config
import internal.kql
import internal.model
import internal.store
import os
import strings
import time
import yaml

pub struct Rule {
pub mut:
	id          string
	name        string
	description string
	severity    string = 'medium'
	kql         string
	min_rows    int = 1
	cooldown_s  int
	enabled     bool = true
	tags        []string
	mitre       []string
}

pub struct Profile {
pub mut:
	profile string
	region  string = 'intl'
	version int    = 1
	rules   []Rule
	path    string
}

pub struct CompiledRule {
pub mut:
	rule      Rule
	statement kql.Statement
	severity  model.Severity
	profile   string
	region    string
}

pub struct Dataset {
pub mut:
	profiles []Profile
	rules    []CompiledRule
	warnings []string
}

pub struct LoadReport {
pub mut:
	profiles int
	rules    int
	warnings []string
	errors   []string
}

// load_profile reads one YAML file and applies schema defaults.
pub fn load_profile(path string) !Profile {
	if !os.exists(path) {
		return error('profile not found: ${path}')
	}
	text := os.read_file(path) or { return error('cannot read ${path}: ${err}') }
	mut p := yaml.decode[Profile](text) or {
		return error('invalid YAML in ${path}: ${err}')
	}
	p.path = path
	if p.profile == '' {
		// derive from the path: config/profiles/intl/auth.yaml -> intl/auth
		dir := os.dir(path).all_after_last('profiles').trim('/')
		base := os.file_name(path).all_before('.yaml')
		p.profile = if dir == '' { base } else { '${dir}/${base}' }
	}
	if p.region == '' {
		p.region = p.profile.all_before('/')
		if p.region == '' {
			p.region = 'intl'
		}
	}
	for i in 0 .. p.rules.len {
		mut r := p.rules[i]
		if r.cooldown_s == 0 {
			r.cooldown_s = -1 // sentinel: use the global default at compile time
		}
		p.rules[i] = r
	}
	return p
}

// compile validates a profile and compiles every KQL statement.
pub fn compile(p Profile, default_cooldown_s int) ![]CompiledRule {
	if p.rules.len == 0 {
		return error('profile ${p.profile} has no rules')
	}
	mut out := []CompiledRule{}
	for r in p.rules {
		if !r.enabled {
			continue
		}
		if r.id == '' {
			return error('profile ${p.profile}: rule without an id')
		}
		if r.name == '' {
			return error('profile ${p.profile}: rule ${r.id} has no name')
		}
		if r.kql.trim_space() == '' {
			return error('profile ${p.profile}: rule ${r.id} has no kql query')
		}
		stmt := kql.parse(r.kql) or {
			return error('profile ${p.profile}: rule ${r.id} has invalid KQL: ${err}')
		}
		sev := model.severity_from(r.severity)
		if !config.valid_severity(r.severity) {
			return error('profile ${p.profile}: rule ${r.id} severity "${r.severity}" is invalid')
		}
		mut cooldown := r.cooldown_s
		if cooldown < 0 {
			cooldown = default_cooldown_s
		}
		mut rr := r
		rr.cooldown_s = cooldown
		if rr.min_rows < 1 {
			rr.min_rows = 1
		}
		out << CompiledRule{
			rule:      rr
			statement: stmt
			severity:  sev
			profile:   p.profile
			region:    p.region
		}
	}
	return out
}

// load_active loads every profile referenced by config.detection.active_profiles.
// Duplicate rule ids across profiles are an error: an alert must map to one rule.
pub fn load_active(cfg config.Config) !Dataset {
	mut ds := Dataset{}
	paths := cfg.profile_paths()
	if paths.len == 0 {
		return error('detection.active_profiles is empty')
	}
	mut seen := map[string]string{}
	for path in paths {
		p := load_profile(path) or { return error('${err}') }
		compiled := compile(p, cfg.detection.default_cooldown_s) or { return error('${err}') }
		for cr in compiled {
			if prior := seen[cr.rule.id] {
				return error('duplicate rule id ${cr.rule.id} in ${p.profile} (already in ${prior})')
			}
			seen[cr.rule.id] = p.profile
			ds.rules << cr
		}
		ds.profiles << p
	}
	return ds
}

// validate_only reports every problem without failing fast, which is what a CI
// check wants to print.
pub fn validate_only(cfg config.Config) LoadReport {
	mut report := LoadReport{}
	for path in cfg.profile_paths() {
		p := load_profile(path) or {
			report.errors << err.msg()
			continue
		}
		compiled := compile(p, cfg.detection.default_cooldown_s) or {
			report.errors << err.msg()
			continue
		}
		report.profiles++
		report.rules += compiled.len
		for cr in compiled {
			if cr.statement.stream.to_lower() == '*' {
				report.warnings << '${cr.rule.id} uses the * stream: it will scan every event'
			}
		}
	}
	return report
}

// alerts_for evaluates the dataset over events and produces alerts, honouring the
// (rule, src_ip, domain) cooldown through the store.
pub fn alerts_for(ds Dataset, events []model.Event, severity_floor model.Severity,
	default_cooldown_s int, mut st store.Store, now time.Time) []model.Alert {
	mut alerts := []model.Alert{}
	for cr in ds.rules {
		if !cr.severity.at_least(severity_floor) {
			continue
		}
		// Profile isolation: an intl/auth rule never scores cn/auth telemetry,
		// even when both were ingested into the same database.
		mut scoped := events
		if cr.profile != '' {
			mut subset := []model.Event{}
			for ev in events {
				if ev.profile == cr.profile {
					subset << ev
				}
			}
			scoped = subset.clone()
		}
		if scoped.len == 0 {
			continue
		}
		result := cr.statement.run(scoped) or { continue }
		if result.count() < cr.rule.min_rows {
			continue
		}
		src_ip := first_value(result, 'src_ip')
		mut domain := first_value(result, 'domain')
		if domain == '' {
			domain = first_value(result, 'root_domain')
		}
		dedupe := '${cr.rule.id}|${src_ip}|${domain}'
		cooldown := if cr.rule.cooldown_s > 0 { cr.rule.cooldown_s } else { default_cooldown_s }
		if !st.cooldown_allows(dedupe, cooldown, now) {
			continue
		}
		alerts << model.Alert{
			timestamp:  now
			rule_id:    cr.rule.id
			rule_name:  cr.rule.name
			profile:    cr.profile
			region:     cr.region
			severity:   max_severity(cr.severity, max_row_severity(result))
			kql:        cr.rule.kql.trim_space()
			src_ip:     src_ip
			domain:     domain
			hit_count:  result.count()
			summary:    summarize(cr, result)
			dedupe_key: dedupe
			iocs:       collect_iocs(result)
		}
	}
	return alerts
}

fn first_value(result kql.Result, column string) string {
	if result.rows.len == 0 {
		return ''
	}
	if v := result.rows[0].cells[column] {
		return v.as_string()
	}
	return ''
}

fn max_row_severity(result kql.Result) model.Severity {
	mut sev := model.Severity.info
	for row in result.rows {
		if v := row.cells['severity'] {
			s := model.severity_from(v.as_string())
			sev = model.severity_max(sev, s)
		}
	}
	return sev
}

fn max_severity(a model.Severity, b model.Severity) model.Severity {
	return model.severity_max(a, b)
}

fn summarize(cr CompiledRule, result kql.Result) string {
	mut sb := strings.new_builder(160)
	sb.write_string('${cr.rule.name}: ${result.count()} row(s)')
	src := first_value(result, 'src_ip')
	if src != '' {
		sb.write_string(' from ${src}')
	}
	dom := first_value(result, 'domain')
	if dom != '' {
		sb.write_string(' to ${dom}')
	}
	if cr.rule.description != '' {
		sb.write_string(' -- ${cr.rule.description}')
	}
	return sb.str()
}

fn collect_iocs(result kql.Result) []model.IocSummary {
	mut out := []model.IocSummary{}
	mut seen := map[string]bool{}
	for row in result.rows {
		value := if v := row.cells['ioc.value'] { v.as_string() } else { '' }
		if value == '' {
			continue
		}
		key := if t := row.cells['ioc.type'] { '${t.as_string()}|${value}' } else { value }
		if seen[key] {
			continue
		}
		seen[key] = true
		if out.len >= 10 {
			break
		}
		verdict := if v := row.cells['ioc.verdict'] {
			model.verdict_from(v.as_string())
		} else {
			model.Verdict.unknown
		}
		risk := if v := row.cells['ioc.risk'] { v.as_num() or { f64(0) } } else { f64(0) }
		out << model.IocSummary{
			ioc_type: if v := row.cells['ioc.type'] {
				model.ioc_type_from(v.as_string())
			} else {
				model.IocType.unknown
			}
			value:    value
			defanged: model.defang(value)
			verdict:  verdict
			risk:     risk
			hits:     1
		}
	}
	return out
}
