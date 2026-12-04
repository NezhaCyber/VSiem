// IOC persistence: idempotent upserts, corroboration ledger, risk ordering,
// cluster aggregation and alert cooldown state.
module store

import db.sqlite
import internal.model
import time

const ioc_columns = 'ioc_type, value, defanged, root_domain, subnet_24, url_path, verdict, risk, confidence, hit_count, source_count, first_seen, last_seen, tags, note'

const upsert_ioc_sql = 'INSERT INTO iocs (${ioc_columns}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(ioc_type, value) DO UPDATE SET
		defanged = CASE WHEN excluded.defanged != \'\' THEN excluded.defanged ELSE iocs.defanged END,
		root_domain = CASE WHEN excluded.root_domain != \'\' THEN excluded.root_domain ELSE iocs.root_domain END,
		subnet_24 = CASE WHEN excluded.subnet_24 != \'\' THEN excluded.subnet_24 ELSE iocs.subnet_24 END,
		url_path = CASE WHEN excluded.url_path != \'\' THEN excluded.url_path ELSE iocs.url_path END,
		verdict = CASE WHEN excluded.verdict > iocs.verdict THEN excluded.verdict ELSE iocs.verdict END,
		risk = CASE WHEN excluded.risk > iocs.risk THEN excluded.risk ELSE iocs.risk END,
		confidence = CASE WHEN excluded.confidence > iocs.confidence THEN excluded.confidence ELSE iocs.confidence END,
		first_seen = CASE WHEN iocs.first_seen = 0 THEN excluded.first_seen
			WHEN excluded.first_seen != 0 AND excluded.first_seen < iocs.first_seen THEN excluded.first_seen
			ELSE iocs.first_seen END,
		last_seen = CASE WHEN excluded.last_seen > iocs.last_seen THEN excluded.last_seen ELSE iocs.last_seen END,
		tags = CASE WHEN excluded.tags != \'\' THEN excluded.tags ELSE iocs.tags END,
		note = CASE WHEN excluded.note != \'\' THEN excluded.note ELSE iocs.note END'

// upsert_ioc stores one indicator and registers `source` in the corroboration
// ledger. Re-running the same feed is a no-op apart from last_seen: source_count
// counts distinct sources, so a single feed replayed a hundred times still counts
// once, while a second feed corroborating it raises confidence.
pub fn (mut s Store) upsert_ioc(ioc model.Ioc, source string) ! {
	mut it := ioc
	if it.value == '' {
		return error('ioc value must not be empty')
	}
	if it.defanged == '' {
		it.defanged = model.defang(it.value)
	}
	if it.root_domain == '' && it.ioc_type == .domain {
		it.root_domain = model.root_domain(it.value)
	}
	if it.subnet_24 == '' && it.ioc_type == .ipv4 {
		it.subnet_24 = model.subnet24(it.value)
	}
	if it.url_path == '' && it.ioc_type == .url {
		it.url_path = model.url_path(it.value)
	}
	if it.first_seen.is_zero() {
		it.first_seen = time.now()
	}
	if it.last_seen.is_zero() {
		it.last_seen = it.first_seen
	}
	// Tags are attribution, so they union across sources instead of being
	// replaced by whichever feed synced last.
	tags := if it.tags.len > 0 {
		union_tags(s.existing_tags(it.ioc_type, it.value), it.tags)
	} else {
		[]string{}
	}
	params := [
		'${int(it.ioc_type)}',
		it.value,
		it.defanged,
		it.root_domain,
		it.subnet_24,
		it.url_path,
		'${int(it.verdict)}',
		'${it.risk}',
		'${it.confidence}',
		'${it.hit_count}',
		'${it.source_count}',
		'${it.first_seen.unix()}',
		'${it.last_seen.unix()}',
		enc_tags(tags),
		it.note,
	]
	s.db.exec_param_many(upsert_ioc_sql, params)!
	s.upsert_ioc_source(it.ioc_type, it.value, source, it.first_seen, it.last_seen)!
	s.refresh_source_count(it.ioc_type, it.value)!
}

fn (mut s Store) existing_tags(t model.IocType, value string) []string {
	rows := s.db.exec_param_many('SELECT tags FROM iocs WHERE ioc_type = ? AND value = ?', [
		'${int(t)}',
		value,
	]) or { return [] }
	if rows.len == 0 {
		return []
	}
	return dec_tags(rows[0].val(0))
}

fn union_tags(existing []string, incoming []string) []string {
	mut out := existing.clone()
	for tag in incoming {
		if tag != '' && tag !in out {
			out << tag
		}
	}
	return out
}

fn (mut s Store) upsert_ioc_source(t model.IocType, value string, source string, first time.Time,
	last time.Time) ! {
	if source == '' {
		return
	}
	s.db.exec_param_many('INSERT INTO ioc_sources (ioc_type, value, source, first_seen, last_seen)
		VALUES (?,?,?,?,?)
		ON CONFLICT(ioc_type, value, source) DO UPDATE SET
			last_seen = CASE WHEN excluded.last_seen > ioc_sources.last_seen THEN excluded.last_seen ELSE ioc_sources.last_seen END',
		[
			'${int(t)}',
			value,
			source,
			'${first.unix()}',
			'${last.unix()}',
		])!
}

fn (mut s Store) refresh_source_count(t model.IocType, value string) ! {
	s.db.exec_param_many('UPDATE iocs SET source_count =
		(SELECT COUNT(*) FROM ioc_sources src WHERE src.ioc_type = iocs.ioc_type AND src.value = iocs.value)
		WHERE ioc_type = ? AND value = ?', ['${int(t)}', value])!
}

// upsert_iocs batches feed imports in one transaction.
pub fn (mut s Store) upsert_iocs(iocs []model.Ioc, source string) !int {
	if iocs.len == 0 {
		return 0
	}
	s.db.begin(sqlite.Sqlite3TransactionParam{})!
	for ioc in iocs {
		s.upsert_ioc(ioc, source) or {
			s.db.rollback() or {}
			return error('ioc upsert failed for ${ioc.value}: ${err}')
		}
	}
	s.db.commit()!
	return iocs.len
}

// record_hit bumps observation counters without touching trust fields.
pub fn (mut s Store) record_hit(t model.IocType, value string, at time.Time) ! {
	s.db.exec_param_many('UPDATE iocs SET hit_count = hit_count + 1,
		last_seen = CASE WHEN ? > last_seen THEN ? ELSE last_seen END
		WHERE ioc_type = ? AND value = ?', ['${at.unix()}', '${at.unix()}', '${int(t)}', value])!
}

// record_hits is the batch form used by the enricher's flush: one UPDATE per
// indicator instead of one per observation.
pub fn (mut s Store) record_hits(t model.IocType, value string, count i64, at time.Time) ! {
	if count <= 0 {
		return
	}
	s.db.exec_param_many('UPDATE iocs SET hit_count = hit_count + ?,
		last_seen = CASE WHEN ? > last_seen THEN ? ELSE last_seen END
		WHERE ioc_type = ? AND value = ?', [
		'${count}',
		'${at.unix()}',
		'${at.unix()}',
		'${int(t)}',
		value,
	])!
}

pub fn (mut s Store) get_ioc(t model.IocType, value string) ?model.Ioc {
	rows := s.db.exec_param_many('SELECT ${ioc_columns} FROM iocs WHERE ioc_type = ? AND value = ?',
		['${int(t)}', value]) or { return none }
	if rows.len == 0 {
		return none
	}
	return row_to_ioc(rows[0])
}

fn row_to_ioc(r sqlite.Row) model.Ioc {
	return model.Ioc{
		ioc_type:     model.ioc_type_of(r.val(0).int())
		value:        r.val(1)
		defanged:     r.val(2)
		root_domain:  r.val(3)
		subnet_24:    r.val(4)
		url_path:     r.val(5)
		verdict:      model.verdict_of(r.val(6).int())
		risk:         r.val(7).f64()
		confidence:   r.val(8).f64()
		hit_count:    r.val(9).i64()
		source_count: r.val(10).int()
		first_seen:   time.unix(r.val(11).i64())
		last_seen:    time.unix(r.val(12).i64())
		tags:         dec_tags(r.val(13))
		note:         r.val(14)
	}
}

// find_iocs powers the TUI IOC tab, `vsiem export` and `vsiem ioc list`.
pub fn (mut s Store) find_iocs(f model.IocFilter) []model.Ioc {
	mut where := []string{}
	mut params := []string{}
	if !f.range.since.is_zero() {
		where << 'last_seen >= ?'
		params << '${f.range.since.unix()}'
	}
	if f.ioc_type != .unknown {
		where << 'ioc_type = ?'
		params << '${int(f.ioc_type)}'
	}
	if f.verdict != .unknown {
		where << 'verdict = ?'
		params << '${int(f.verdict)}'
	}
	if f.min_risk > 0 {
		where << 'risk >= ?'
		params << '${f.min_risk}'
	}
	if f.search != '' {
		where << '(value LIKE ? ESCAPE "!" OR root_domain LIKE ? ESCAPE "!")'
		params << '%${escape_like(f.search)}%'
		params << '%${escape_like(f.search)}%'
	}
	mut q := 'SELECT ${ioc_columns} FROM iocs'
	if where.len > 0 {
		q += ' WHERE ' + where.join(' AND ')
	}
	order := match f.order_by {
		'hits' { 'hit_count DESC' }
		'recent' { 'last_seen DESC' }
		'value' { 'value ASC' }
		else { 'risk DESC, hit_count DESC' }
	}
	q += ' ORDER BY ${order}'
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
	mut out := []model.Ioc{cap: rows.len}
	for r in rows {
		out << row_to_ioc(r)
	}
	return out
}

// escape_like makes a user search term inert inside a LIKE pattern.
fn escape_like(s string) string {
	return s.replace('!', '!!').replace('%', '!%').replace('_', '!_')
}

pub fn (mut s Store) iocs_by_root_domain(rd string, limit int) []model.Ioc {
	return s.find_iocs(model.IocFilter{
		search:   rd
		limit:    limit
		order_by: 'risk'
	})
}

pub fn (mut s Store) count_iocs() i64 {
	rows := s.db.exec('SELECT COUNT(*) FROM iocs') or { return 0 }
	if rows.len == 0 {
		return 0
	}
	return rows[0].val(0).i64()
}

// clusters groups IOC infrastructure three ways. The query is the same shape for
// each kind, so the switch only picks the column and its validity predicate.
pub fn (mut s Store) clusters(kind string, limit int) []model.Cluster {
	column := match kind {
		'subnet_24' { 'subnet_24' }
		'url_path' { 'url_path' }
		else { 'root_domain' }
	}
	q := "SELECT ${column}, COUNT(*) AS hits, COUNT(DISTINCT value) AS uniq,
		MAX(risk) AS max_risk, MAX(last_seen) AS last_ts,
		(SELECT value FROM iocs sub WHERE sub.${column} = iocs.${column} AND sub.${column} != ''
			ORDER BY sub.risk DESC, sub.hit_count DESC LIMIT 1) AS sample
		FROM iocs WHERE ${column} != ''
		GROUP BY ${column} ORDER BY hits DESC, max_risk DESC LIMIT ${limit}"
	rows := s.db.exec(q) or { return [] }
	mut out := []model.Cluster{cap: rows.len}
	for r in rows {
		out << model.Cluster{
			kind:      kind
			key:       r.val(0)
			hits:      r.val(1).int()
			ioc_count: r.val(2).int()
			max_risk:  r.val(3).f64()
			last_seen: time.unix(r.val(4).i64())
			sample:    r.val(5)
		}
	}
	return out
}

// ---------------------------------------------------------------- sources

pub struct SourceState {
pub mut:
	name      string
	kind      string
	region    string
	last_sync time.Time
	records   int
	status    string
	detail    string
}

pub fn (mut s Store) record_source(name string, kind string, region string, records int,
	status string, detail string) ! {
	s.db.exec_param_many('INSERT INTO source_state (name, kind, region, last_sync, records, status, detail)
		VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET
			last_sync = excluded.last_sync,
			records = excluded.records,
			status = excluded.status,
			detail = excluded.detail,
			kind = excluded.kind,
			region = excluded.region',
		[name, kind, region, '${time.now().unix()}', '${records}', status, detail])!
}

pub fn (mut s Store) source_states() []SourceState {
	rows := s.db.exec('SELECT name, kind, region, last_sync, records, status, detail
		FROM source_state ORDER BY kind, name') or { return [] }
	mut out := []SourceState{cap: rows.len}
	for r in rows {
		out << SourceState{
			name:      r.val(0)
			kind:      r.val(1)
			region:    r.val(2)
			last_sync: time.unix(r.val(3).i64())
			records:   r.val(4).int()
			status:    r.val(5)
			detail:    r.val(6)
		}
	}
	return out
}

// ---------------------------------------------------------------- cooldown

// cooldown_allows is the alert-storm brake. The check-and-set is atomic inside
// one statement pair; SQLite serialises writers, and `vsiem run` is documented as
// a single worker per database. Returns true when the alert may fire.
pub fn (mut s Store) cooldown_allows(key string, window_s int, now time.Time) bool {
	if window_s <= 0 {
		s.bump_cooldown(key, now)
		return true
	}
	rows := s.db.exec_param('SELECT last_fired FROM cooldowns WHERE key = ?', key) or { return true }
	if rows.len == 0 {
		s.bump_cooldown(key, now)
		return true
	}
	last := rows[0].val(0).i64()
	if now.unix() - last >= window_s {
		s.bump_cooldown(key, now)
		return true
	}
	return false
}

fn (mut s Store) bump_cooldown(key string, now time.Time) {
	s.db.exec_param_many('INSERT INTO cooldowns (key, last_fired, count) VALUES (?,?,1)
		ON CONFLICT(key) DO UPDATE SET last_fired = excluded.last_fired, count = cooldowns.count + 1',
		[key, '${now.unix()}']) or {}
}

pub fn (mut s Store) clear_cooldowns() ! {
	s.db.exec('DELETE FROM cooldowns')!
}
