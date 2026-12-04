// Event persistence: batch insert, filtered queries, retention purge.
module store

import db.sqlite
import internal.model
import time

const event_columns = 'ts_unix, profile, source, event_type, src_ip, dst_ip, domain, url, user, process, action, severity, raw, root_domain, subnet_24, url_path, ioc_matched, ioc_verdict, ioc_type, ioc_value, ioc_risk, ioc_source_count, ioc_root_hits, ioc_subnet_hits, extra'

const insert_event_sql = 'INSERT INTO events (${event_columns}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'

// insert_events writes a batch inside one transaction. Partial success is not a
// thing: either the batch lands or the caller retries, which keeps SQS/S3
// acknowledgement logic honest.
pub fn (mut s Store) insert_events(events []model.Event) !int {
	if events.len == 0 {
		return 0
	}
	s.db.begin(sqlite.Sqlite3TransactionParam{})!
	for ev in events {
		params := event_params(ev)
		s.db.exec_param_many(insert_event_sql, params) or {
			s.db.rollback() or {}
			return error('insert event failed: ${err}')
		}
	}
	s.db.commit()!
	return events.len
}

fn event_params(ev model.Event) []string {
	return [
		'${ev.timestamp.unix()}',
		ev.profile,
		ev.source,
		ev.event_type,
		ev.src_ip,
		ev.dst_ip,
		ev.domain,
		ev.url,
		ev.user,
		ev.process,
		ev.action,
		'${int(ev.severity)}',
		ev.raw,
		ev.root_domain,
		ev.subnet_24,
		ev.url_path,
		if ev.ioc_matched { '1' } else { '0' },
		'${int(ev.ioc_verdict)}',
		'${int(ev.ioc_type)}',
		ev.ioc_value,
		'${ev.ioc_risk}',
		'${ev.ioc_source_count}',
		'${ev.ioc_root_domain_hits}',
		'${ev.ioc_subnet_24_hits}',
		json_extra(ev.extra),
	]
}

fn row_to_event(r sqlite.Row) model.Event {
	return model.Event{
		timestamp:            time.unix(r.val(0).i64())
		profile:              r.val(1)
		source:               r.val(2)
		event_type:           r.val(3)
		src_ip:               r.val(4)
		dst_ip:               r.val(5)
		domain:               r.val(6)
		url:                  r.val(7)
		user:                 r.val(8)
		process:              r.val(9)
		action:               r.val(10)
		severity:             model.severity_of(r.val(11).int())
		raw:                  r.val(12)
		root_domain:          r.val(13)
		subnet_24:            r.val(14)
		url_path:             r.val(15)
		ioc_matched:          r.val(16).int() == 1
		ioc_verdict:          model.verdict_of(r.val(17).int())
		ioc_type:             model.ioc_type_of(r.val(18).int())
		ioc_value:            r.val(19)
		ioc_risk:             r.val(20).f64()
		ioc_source_count:     r.val(21).int()
		ioc_root_domain_hits: r.val(22).int()
		ioc_subnet_24_hits:   r.val(23).int()
		extra:                parse_extra(r.val(24))
	}
}

// query_events builds the WHERE clause from the filter; every value is bound,
// never interpolated, so a hostile log field cannot become SQL.
pub fn (mut s Store) query_events(f model.EventFilter) []model.Event {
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
	if f.source != '' {
		where << 'instr(source, ?) > 0'
		params << f.source
	}
	if f.event_type != '' {
		where << 'event_type = ?'
		params << f.event_type
	}
	if f.src_ip != '' {
		where << 'src_ip = ?'
		params << f.src_ip
	}
	if f.domain != '' {
		where << '(domain = ? OR root_domain = ?)'
		params << f.domain
		params << f.domain
	}
	if f.min_severity.rank() > 0 {
		where << 'severity >= ?'
		params << '${f.min_severity.rank()}'
	}
	if f.ioc_only {
		where << 'ioc_matched = 1'
	}
	if f.min_risk > 0 {
		where << 'ioc_risk >= ?'
		params << '${f.min_risk}'
	}
	mut q := 'SELECT ${event_columns} FROM events'
	if where.len > 0 {
		q += ' WHERE ' + where.join(' AND ')
	}
	q += ' ORDER BY ts_unix DESC'
	limit := if f.limit > 0 { f.limit } else { 500 }
	q += ' LIMIT ${limit}'
	if f.offset > 0 {
		q += ' OFFSET ${f.offset}'
	}
	rows := if params.len > 0 {
		s.db.exec_param_many(q, params) or { return [] }
	} else {
		s.db.exec(q) or { return [] }
	}
	mut out := []model.Event{cap: rows.len}
	for r in rows {
		out << row_to_event(r)
	}
	return out
}

pub fn (mut s Store) count_events(f model.EventFilter) i64 {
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
	if f.ioc_only {
		where << 'ioc_matched = 1'
	}
	mut q := 'SELECT COUNT(*) FROM events'
	if where.len > 0 {
		q += ' WHERE ' + where.join(' AND ')
	}
	rows := if params.len > 0 {
		s.db.exec_param_many(q, params) or { return 0 }
	} else {
		s.db.exec(q) or { return 0 }
	}
	if rows.len == 0 {
		return 0
	}
	return rows[0].val(0).i64()
}

// events_for_range is the ingest-path reader used by the rules diagnostics.
pub fn (mut s Store) events_for_range(since time.Time, until time.Time, limit int) []model.Event {
	return s.query_events(model.EventFilter{
		range: model.TimeRange{
			since: since
			until: until
		}
		limit: limit
	})
}

pub fn (mut s Store) latest_events(limit int) []model.Event {
	return s.query_events(model.EventFilter{ limit: limit })
}

// purge_events enforces retention. Returns the number of deleted rows.
pub fn (mut s Store) purge_events(before time.Time) !int {
	s.db.exec_param('DELETE FROM events WHERE ts_unix < ?', '${before.unix()}')!
	return s.db.get_affected_rows_count()
}
