// Alert persistence and operator statistics.
module store

import db.sqlite
import json2
import internal.model
import time

const alert_columns = 'ts_unix, rule_id, rule_name, profile, region, severity, kql, src_ip, domain, hit_count, summary, dedupe_key, dispatched, channels, iocs'

pub fn (mut s Store) insert_alert(a model.Alert) !i64 {
	channels := a.channels.join(',')
	iocs := json2.encode(a.iocs)
	s.db.exec_param_many('INSERT INTO alerts (${alert_columns}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
		[
			'${a.timestamp.unix()}',
			a.rule_id,
			a.rule_name,
			a.profile,
			a.region,
			'${int(a.severity)}',
			a.kql,
			a.src_ip,
			a.domain,
			'${a.hit_count}',
			a.summary,
			a.dedupe_key,
			if a.dispatched { '1' } else { '0' },
			channels,
			iocs,
		])!
	return s.db.last_insert_rowid()
}

pub fn (mut s Store) mark_alert_dispatched(id i64, channels []string) ! {
	s.db.exec_param_many("UPDATE alerts SET dispatched = 1,
		channels = CASE WHEN ? != '' THEN ? ELSE channels END WHERE id = ?",
		[channels.join(','), channels.join(','), '${id}'])!
}

fn row_to_alert(r sqlite.Row) model.Alert {
	return model.Alert{
		id:         r.val(15).i64()
		timestamp:  time.unix(r.val(0).i64())
		rule_id:    r.val(1)
		rule_name:  r.val(2)
		profile:    r.val(3)
		region:     r.val(4)
		severity:   model.severity_of(r.val(5).int())
		kql:        r.val(6)
		src_ip:     r.val(7)
		domain:     r.val(8)
		hit_count:  r.val(9).int()
		summary:    r.val(10)
		dedupe_key: r.val(11)
		dispatched: r.val(12).int() == 1
		channels:   if r.val(13) == '' { [] } else { r.val(13).split(',') }
		iocs:       json2.decode[[]model.IocSummary](r.val(14)) or { [] }
	}
}

// query_alerts returns newest first: the TUI live-alerts tab and `vsiem alerts`
// both read this.
pub fn (mut s Store) query_alerts(f model.AlertFilter) []model.Alert {
	mut where := []string{}
	mut params := []string{}
	if !f.range.since.is_zero() {
		where << 'ts_unix >= ?'
		params << '${f.range.since.unix()}'
	}
	if !f.range.until.is_zero() {
		where << 'ts_unix <= ?'
		params << '${f.range.until.unix()}'
	}
	if f.profile != '' {
		where << 'profile = ?'
		params << f.profile
	}
	if f.rule_id != '' {
		where << 'rule_id = ?'
		params << f.rule_id
	}
	if f.min_severity.rank() > 0 {
		where << 'severity >= ?'
		params << '${f.min_severity.rank()}'
	}
	limit := if f.limit > 0 { f.limit } else { 200 }
	mut q := 'SELECT ${alert_columns}, id FROM alerts'
	if where.len > 0 {
		q += ' WHERE ' + where.join(' AND ')
	}
	q += ' ORDER BY ts_unix DESC, id DESC LIMIT ${limit}'
	rows := if params.len > 0 {
		s.db.exec_param_many(q, params) or { return [] }
	} else {
		s.db.exec(q) or { return [] }
	}
	mut out := []model.Alert{cap: rows.len}
	for r in rows {
		out << row_to_alert(r)
	}
	return out
}

pub fn (mut s Store) alert_by_id(id i64) ?model.Alert {
	rows := s.db.exec_param('SELECT ${alert_columns}, id FROM alerts WHERE id = ?',
		'${id}') or { return none }
	if rows.len == 0 {
		return none
	}
	return row_to_alert(rows[0])
}

pub fn (mut s Store) count_alerts() i64 {
	rows := s.db.exec('SELECT COUNT(*) FROM alerts') or { return 0 }
	if rows.len == 0 {
		return 0
	}
	return rows[0].val(0).i64()
}

// ---------------------------------------------------------------- stats

pub fn (mut s Store) stats() model.Stats {
	mut st := model.Stats{}
	st.events = s.count_events(model.EventFilter{})
	st.iocs = s.count_iocs()
	st.alerts = s.count_alerts()
	st.db_bytes = s.db_size()
	feed_rows := s.db.exec("SELECT COUNT(*) FROM source_state WHERE kind = 'feed'") or {
		[]sqlite.Row{}
	}
	if feed_rows.len > 0 {
		st.feeds = feed_rows[0].val(0).int()
	}
	span_rows := s.db.exec('SELECT MIN(ts_unix), MAX(ts_unix) FROM events') or {
		[]sqlite.Row{}
	}
	if span_rows.len > 0 {
		lo := span_rows[0].val(0)
		hi := span_rows[0].val(1)
		if lo != '' {
			st.oldest_event = time.unix(lo.i64())
		}
		if hi != '' {
			st.newest_event = time.unix(hi.i64())
		}
	}
	bucket_rows := s.db.exec('SELECT
		COALESCE(SUM(CASE WHEN risk >= 80 THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN risk >= 60 AND risk < 80 THEN 1 ELSE 0 END), 0) FROM iocs') or {
		[]sqlite.Row{}
	}
	if bucket_rows.len > 0 {
		st.risk_critical = bucket_rows[0].val(0).i64()
		st.risk_high = bucket_rows[0].val(1).i64()
	}
	return st
}
