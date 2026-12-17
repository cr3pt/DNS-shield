# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

from __future__ import annotations

import logging
import queue
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from app.netmatch import ip_matches
from app.syslog_export import SyslogForwarder
from app.upstream import matches_domain_or_parent, protected_hostnames

logger = logging.getLogger("dnsshield.stats")

# Upper bounds that keep a stalled query-log writer from exhausting memory.
_MAX_QUEUE = 200_000
_MAX_PENDING = 100_000
_MAX_BATCH = 5_000

_TIMESERIES_RANGES: dict[str, tuple[int, int]] = {
    "24h": (86400, 3600),
    "7d": (7 * 86400, 6 * 3600),
    "30d": (30 * 86400, 86400),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    domain TEXT NOT NULL,
    qtype TEXT NOT NULL,
    client TEXT NOT NULL,
    blocked INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_queries_ts ON queries(ts);
CREATE INDEX IF NOT EXISTS idx_queries_domain ON queries(domain);
CREATE INDEX IF NOT EXISTS idx_queries_blocked ON queries(blocked);
CREATE INDEX IF NOT EXISTS idx_queries_client_ts ON queries(client, ts);
CREATE TABLE IF NOT EXISTS query_hourly (
    hour INTEGER NOT NULL,
    client TEXT NOT NULL,
    domain TEXT NOT NULL,
    qtype TEXT NOT NULL,
    blocked INTEGER NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    count INTEGER NOT NULL,
    PRIMARY KEY (hour, client, domain, qtype, blocked, reason)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS query_clients (
    client TEXT PRIMARY KEY,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL
) WITHOUT ROWID;
"""

# query_hourly holds the same rows as queries, counted per hour: the dashboard's
# totals, top lists and charts read it instead of scanning every logged query.
# query_clients lists every client still in the query log, so "which clients
# are there" (asked on most dashboard requests) doesn't scan the log.
_AGGREGATES_VERSION = 2


class Stats:
    def __init__(self, db_path: Path, config_store, flush_interval: float = 1.0):
        self._db_path = db_path
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._config = config_store
        self._flush_interval = flush_interval
        self._queue: queue.Queue[tuple] = queue.Queue(maxsize=_MAX_QUEUE)
        self._started_at = time.time()
        self._stop_event = threading.Event()
        self._dropped = 0
        self._drop_lock = threading.Lock()
        self.syslog = SyslogForwarder(config_store)

        self._init_schema()

        self._writer_thread = threading.Thread(target=self._writer_loop, name="stats-writer", daemon=True)
        self._writer_thread.start()

        self._cleanup_thread = threading.Thread(target=self._cleanup_loop, name="stats-cleanup", daemon=True)
        self._cleanup_thread.start()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=10)
        # WAL mode is persistent in the database; setting it on every
        # dashboard/read connection needlessly acquires SQLite locks.
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            # WAL mode persists in the database, so set it during
            # initialization rather than on every short-lived read connection.
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(queries)")}
            if "reason" not in columns:
                conn.execute("ALTER TABLE queries ADD COLUMN reason TEXT")
            if "answer_ip" not in columns:
                conn.execute("ALTER TABLE queries ADD COLUMN answer_ip TEXT")
            if "alert_rule" not in columns:
                conn.execute("ALTER TABLE queries ADD COLUMN alert_rule TEXT")
            if "typosquat_match" not in columns:
                conn.execute("ALTER TABLE queries ADD COLUMN typosquat_match TEXT")
            if "rebinding_ip" not in columns:
                conn.execute("ALTER TABLE queries ADD COLUMN rebinding_ip TEXT")
            if "local_tld_match" not in columns:
                conn.execute("ALTER TABLE queries ADD COLUMN local_tld_match TEXT")
            conn.commit()
            self._backfill_aggregates(conn)
        finally:
            conn.close()

    @staticmethod
    def _backfill_aggregates(conn: sqlite3.Connection) -> None:
        """Fill query_hourly / query_clients from an existing query log once
        (upgrade from a version without them). BEGIN IMMEDIATE makes it run in one DNS worker
        process only; the others then see the new user_version."""
        if conn.execute("PRAGMA user_version").fetchone()[0] >= _AGGREGATES_VERSION:
            return
        conn.execute("BEGIN IMMEDIATE")
        try:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version < 1:
                conn.execute("DELETE FROM query_hourly")
                conn.execute(
                    "INSERT INTO query_hourly (hour, client, domain, qtype, blocked, reason, count) "
                    "SELECT CAST(ts / 3600 AS INTEGER), client, domain, qtype, blocked, COALESCE(reason, ''), COUNT(*) "
                    "FROM queries GROUP BY 1, 2, 3, 4, 5, 6"
                )
            if version < 2:
                conn.execute("DELETE FROM query_clients")
                conn.execute(
                    "INSERT INTO query_clients (client, first_seen, last_seen) "
                    "SELECT client, MIN(ts), MAX(ts) FROM queries GROUP BY client"
                )
            if version < _AGGREGATES_VERSION:
                conn.execute(f"PRAGMA user_version = {_AGGREGATES_VERSION}")
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def record(
        self,
        qname: str,
        blocked: bool,
        client_ip: str,
        qtype: str,
        reason: str | None = None,
        answer_ip: str | None = None,
        alert_rule: str | None = None,
        typosquat_match: str | None = None,
        rebinding_ip: str | None = None,
        local_tld_match: str | None = None,
    ) -> None:
        if self._is_ignored(qname, client_ip):
            return
        now = time.time()
        self.syslog.submit(
            {"ts": now, "client": client_ip, "domain": qname, "qtype": qtype, "blocked": blocked, "reason": reason}
        )
        row = (
            now,
            qname,
            qtype,
            client_ip,
            int(blocked),
            reason,
            answer_ip,
            alert_rule,
            typosquat_match,
            rebinding_ip,
            local_tld_match,
        )
        try:
            # put_nowait is atomic with respect to the queue's capacity;
            # qsize() followed by put() could overfill under concurrent DNS
            # workers and allowed the supposedly bounded queue to grow.
            self._queue.put_nowait(row)
        except queue.Full:
            with self._drop_lock:
                self._dropped += 1
                dropped = self._dropped
            if dropped % 10000 == 1:
                logger.warning("query log queue full - dropped %d row(s) so far", dropped)

    def _is_ignored(self, qname: str, client_ip: str) -> bool:
        # Read one stable copy-on-write section so a single DNS query cannot
        # mix logging settings from two config versions, and only lock once.
        logging_config = self._config.get("logging", default={}) or {}
        ignored_domains = logging_config.get("ignored_domains", []) or []
        if any(qname == d or qname.endswith("." + d) for d in ignored_domains):
            return True
        ignored_clients = logging_config.get("ignored_clients", []) or []
        if any(ip_matches(client_ip, pattern) for pattern in ignored_clients):
            return True
        return matches_domain_or_parent(qname, protected_hostnames(self._config))

    _INSERT_SQL = (
        "INSERT INTO queries "
        "(ts, domain, qtype, client, blocked, reason, answer_ip, alert_rule, typosquat_match, "
        "rebinding_ip, local_tld_match) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )
    _HOURLY_SQL = (
        "INSERT INTO query_hourly (hour, client, domain, qtype, blocked, reason, count) "
        "VALUES (?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (hour, client, domain, qtype, blocked, reason) DO UPDATE SET count = count + excluded.count"
    )

    _CLIENTS_SQL = (
        "INSERT INTO query_clients (client, first_seen, last_seen) VALUES (?, ?, ?) "
        "ON CONFLICT (client) DO UPDATE SET last_seen = MAX(last_seen, excluded.last_seen)"
    )

    @staticmethod
    def _client_spans(rows: list[tuple]) -> list[tuple]:
        spans: dict[str, tuple[float, float]] = {}
        for row in rows:
            ts, client = row[0], row[3]
            span = spans.get(client)
            if span is None:
                spans[client] = (ts, ts)
            elif ts < span[0]:
                spans[client] = (ts, span[1])
            elif ts > span[1]:
                spans[client] = (span[0], ts)
        return [(client, first, last) for client, (first, last) in spans.items()]

    @staticmethod
    def _hourly_counts(rows: list[tuple]) -> list[tuple]:
        counts: dict[tuple, int] = {}
        for row in rows:
            key = (int(row[0] // 3600), row[3], row[1], row[2], row[4], row[5] or "")
            counts[key] = counts.get(key, 0) + 1
        return [key + (count,) for key, count in counts.items()]

    @staticmethod
    def _batch_aggregates(rows: list[tuple]) -> tuple[list[tuple], list[tuple]]:
        counts: dict[tuple, int] = {}
        spans: dict[str, tuple[float, float]] = {}
        for row in rows:
            ts, client = row[0], row[3]
            key = (int(ts // 3600), client, row[1], row[2], row[4], row[5] or "")
            counts[key] = counts.get(key, 0) + 1
            span = spans.get(client)
            if span is None:
                spans[client] = (ts, ts)
            elif ts < span[0]:
                spans[client] = (ts, span[1])
            elif ts > span[1]:
                spans[client] = (span[0], ts)
        return (
            [key + (count,) for key, count in counts.items()],
            [(client, first, last) for client, (first, last) in spans.items()],
        )

    def _writer_loop(self) -> None:
        # The writer must never die: if it did, the query log would silently
        # stop and the in-memory queue would grow without bound. A failed
        # batch (e.g. "database is locked" while another DNS worker process
        # writes) is kept and retried with a growing pause, and the database
        # connection is reopened in case it went bad.
        conn: sqlite3.Connection | None = None
        pending: list[tuple] = []
        backoff = self._flush_interval
        while not self._stop_event.is_set():
            if not pending:
                try:
                    pending = [self._queue.get(timeout=self._flush_interval)]
                except queue.Empty:
                    continue
            while len(pending) < _MAX_BATCH:
                try:
                    pending.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            try:
                if conn is None:
                    conn = self._connect()
                hourly, clients = self._batch_aggregates(pending)
                conn.executemany(self._INSERT_SQL, pending)
                conn.executemany(self._HOURLY_SQL, hourly)
                conn.executemany(self._CLIENTS_SQL, clients)
                conn.commit()
                pending = []
                backoff = self._flush_interval
            except Exception:
                logger.exception("writing %d query log row(s) failed - will retry", len(pending))
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = None
                if len(pending) > _MAX_PENDING:
                    dropped = len(pending) - _MAX_PENDING
                    pending = pending[dropped:]
                    logger.warning("dropped %d oldest query log row(s) that could not be written", dropped)
                self._stop_event.wait(backoff)
                backoff = min(backoff * 2, 30.0)
        if conn is not None:
            conn.close()

    def stop(self) -> None:
        self._stop_event.set()

    def clear(self) -> None:
        conn = self._connect()
        try:
            conn.execute("DELETE FROM queries")
            conn.execute("DELETE FROM query_hourly")
            conn.execute("DELETE FROM query_clients")
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()

    def _cleanup_loop(self) -> None:
        while not self._stop_event.wait(3600):
            self._prune()

    def _prune(self) -> None:
        retention_days = float(self._config.get("logging", "retention_days", default=30))
        cutoff = time.time() - retention_days * 86400
        conn = self._connect()
        try:
            conn.execute("DELETE FROM queries WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM query_hourly WHERE hour < ?", (int(cutoff // 3600),))
            conn.execute("DELETE FROM query_clients WHERE last_seen < ?", (cutoff,))
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()

    def distinct_clients(self) -> list[str]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT client FROM query_clients").fetchall()
        finally:
            conn.close()
        return [row[0] for row in rows]

    def recent_clients_for_domain(
        self, domain: str, limit: int = 20, restrict_client_ips: list[str] | None = None
    ) -> list[str]:
        domain = domain.strip().lower().rstrip(".")
        if not domain:
            return []
        if restrict_client_ips is not None and not restrict_client_ips:
            return []

        where = ["domain = ?"]
        params: list[Any] = [domain]
        if restrict_client_ips is not None:
            where.append("client IN (%s)" % ",".join("?" for _ in restrict_client_ips))
            params.extend(restrict_client_ips)

        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT client, MAX(id) AS last_id FROM queries WHERE {' AND '.join(where)} "
                f"GROUP BY client ORDER BY last_id DESC LIMIT ?",
                params + [limit],
            ).fetchall()
        finally:
            conn.close()
        return [row[0] for row in rows]

    def snapshot(self, top_n: int = 25, log_n: int = 200, client_ips: list[str] | None = None) -> dict[str, Any]:
        where_clients = ""
        base_params: list[Any] = []
        if client_ips is not None:
            if not client_ips:
                where_clients = "WHERE 0"
            else:
                where_clients = "WHERE client IN (%s)" % ",".join("?" for _ in client_ips)
                base_params = list(client_ips)

        def _and_clients(extra: str = "") -> str:
            if not where_clients:
                return f"WHERE {extra}" if extra else ""
            return f"{where_clients} AND {extra}" if extra else where_clients

        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            totals = conn.execute(
                f"SELECT COALESCE(SUM(count), 0) AS c, COALESCE(SUM(count * blocked), 0) AS b "
                f"FROM query_hourly {where_clients}",
                base_params,
            ).fetchone()
            total, blocked = totals["c"], totals["b"]
            top_domains = conn.execute(
                f"SELECT domain, SUM(count) AS c FROM query_hourly {where_clients} "
                "GROUP BY domain ORDER BY c DESC LIMIT ?",
                base_params + [top_n],
            ).fetchall()
            top_blocked_domains = conn.execute(
                f"SELECT domain, SUM(count) AS c FROM query_hourly {_and_clients('blocked = 1')} "
                "GROUP BY domain ORDER BY c DESC LIMIT ?",
                base_params + [top_n],
            ).fetchall()
            top_clients = conn.execute(
                f"SELECT client, SUM(count) AS c FROM query_hourly {where_clients} "
                "GROUP BY client ORDER BY c DESC LIMIT ?",
                base_params + [top_n],
            ).fetchall()
            qtype_counts = conn.execute(
                f"SELECT qtype, SUM(count) AS c FROM query_hourly {where_clients} GROUP BY qtype ORDER BY c DESC",
                base_params,
            ).fetchall()
            with_reason = _and_clients("blocked = 1 AND reason != ''")
            block_reasons = conn.execute(
                f"SELECT reason, SUM(count) AS c FROM query_hourly {with_reason} "
                "GROUP BY reason ORDER BY c DESC LIMIT ?",
                base_params + [top_n],
            ).fetchall()
            recent = conn.execute(
                f"SELECT ts, domain, qtype, client, blocked, reason, answer_ip, alert_rule, typosquat_match, "
                f"rebinding_ip, local_tld_match "
                f"FROM queries {where_clients} ORDER BY id DESC LIMIT ?",
                base_params + [log_n],
            ).fetchall()
        finally:
            conn.close()

        return {
            "started_at": self._started_at,
            "total_queries": total,
            "blocked_queries": blocked,
            "top_domains": [[row["domain"], row["c"]] for row in top_domains],
            "top_blocked_domains": [[row["domain"], row["c"]] for row in top_blocked_domains],
            "top_clients": [[row["client"], row["c"]] for row in top_clients],
            "qtype_counts": [[row["qtype"], row["c"]] for row in qtype_counts],
            "block_reasons": [[row["reason"], row["c"]] for row in block_reasons],
            "recent_queries": [
                {
                    "ts": row["ts"],
                    "domain": row["domain"],
                    "qtype": row["qtype"],
                    "client": row["client"],
                    "blocked": bool(row["blocked"]),
                    "reason": row["reason"],
                    "answer_ip": row["answer_ip"],
                    "alert_rule": row["alert_rule"],
                    "typosquat_match": row["typosquat_match"],
                    "rebinding_ip": row["rebinding_ip"],
                    "local_tld_match": row["local_tld_match"],
                }
                for row in recent
            ],
        }

    def _query_log_where(
        self,
        domain: str | None = None,
        client_like: str | None = None,
        client_ips: list[str] | None = None,
        qtype: str | None = None,
        blocked: bool | None = None,
        since: float | None = None,
        until: float | None = None,
        restrict_client_ips: list[str] | None = None,
    ) -> tuple[str, list[Any]]:
        where: list[str] = []
        params: list[Any] = []

        if restrict_client_ips is not None:
            if not restrict_client_ips:
                where.append("0")
            else:
                where.append("client IN (%s)" % ",".join("?" for _ in restrict_client_ips))
                params.extend(restrict_client_ips)
        if domain:
            where.append("domain LIKE ?")
            params.append(f"%{domain.lower()}%")
        if qtype:
            where.append("qtype = ?")
            params.append(qtype)
        if blocked is not None:
            where.append("blocked = ?")
            params.append(int(blocked))
        if since is not None:
            where.append("ts >= ?")
            params.append(since)
        if until is not None:
            where.append("ts <= ?")
            params.append(until)

        client_clauses = []
        if client_ips:
            client_clauses.append("client IN (%s)" % ",".join("?" for _ in client_ips))
            params_client = list(client_ips)
        else:
            params_client = []
        if client_like:
            client_clauses.append("client LIKE ?")
            params_client.append(f"%{client_like}%")
        if client_clauses:
            where.append("(" + " OR ".join(client_clauses) + ")")
            params.extend(params_client)

        where_sql = f"WHERE {' AND '.join(where)}" if where else ""
        return where_sql, params

    def iter_query_log(self, max_rows: int = 100000, batch: int = 2000, **filters: Any):
        """Matching query-log rows, newest first, in batches (for exports):
        holds no connection between batches, so a slow download doesn't keep
        a read transaction open."""
        where_sql, params = self._query_log_where(**filters)
        last_id: int | None = None
        sent = 0
        while sent < max_rows:
            clause = where_sql
            extra: list[Any] = []
            if last_id is not None:
                clause = f"{where_sql} AND id < ?" if where_sql else "WHERE id < ?"
                extra = [last_id]
            conn = self._connect()
            try:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    f"SELECT id, ts, domain, qtype, client, blocked, reason, answer_ip FROM queries {clause} "
                    "ORDER BY id DESC LIMIT ?",
                    params + extra + [min(batch, max_rows - sent)],
                ).fetchall()
            finally:
                conn.close()
            if not rows:
                return
            for row in rows:
                yield {
                    "ts": row["ts"],
                    "domain": row["domain"],
                    "qtype": row["qtype"],
                    "client": row["client"],
                    "blocked": bool(row["blocked"]),
                    "reason": row["reason"],
                    "answer_ip": row["answer_ip"],
                }
            sent += len(rows)
            last_id = rows[-1]["id"]

    def query_log(
        self,
        domain: str | None = None,
        client_like: str | None = None,
        client_ips: list[str] | None = None,
        qtype: str | None = None,
        blocked: bool | None = None,
        since: float | None = None,
        until: float | None = None,
        limit: int = 200,
        offset: int = 0,
        restrict_client_ips: list[str] | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        where_sql, params = self._query_log_where(
            domain=domain,
            client_like=client_like,
            client_ips=client_ips,
            qtype=qtype,
            blocked=blocked,
            since=since,
            until=until,
            restrict_client_ips=restrict_client_ips,
        )

        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            total = conn.execute(f"SELECT COUNT(*) AS c FROM queries {where_sql}", params).fetchone()["c"]
            rows = conn.execute(
                f"SELECT ts, domain, qtype, client, blocked, reason, answer_ip, alert_rule, typosquat_match, "
                f"rebinding_ip, local_tld_match "
                f"FROM queries {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            ).fetchall()
        finally:
            conn.close()

        return (
            [
                {
                    "ts": row["ts"],
                    "domain": row["domain"],
                    "qtype": row["qtype"],
                    "client": row["client"],
                    "blocked": bool(row["blocked"]),
                    "reason": row["reason"],
                    "answer_ip": row["answer_ip"],
                    "alert_rule": row["alert_rule"],
                    "typosquat_match": row["typosquat_match"],
                    "rebinding_ip": row["rebinding_ip"],
                    "local_tld_match": row["local_tld_match"],
                }
                for row in rows
            ],
            total,
        )

    def client_activity(self, window_seconds: float, until_ts: float | None = None) -> list[dict[str, Any]]:
        until_ts = time.time() if until_ts is None else until_ts
        since = until_ts - window_seconds
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT client, COUNT(*) AS total, SUM(blocked) AS blocked, "
                "COUNT(DISTINCT domain) AS distinct_domains, "
                "COUNT(DISTINCT CASE WHEN blocked = 1 THEN domain END) AS distinct_blocked_domains "
                "FROM queries WHERE ts >= ? AND ts < ? GROUP BY client",
                (since, until_ts),
            ).fetchall()
        finally:
            conn.close()
        return [
            {
                "client": row["client"],
                "total": row["total"],
                "blocked": row["blocked"] or 0,
                "distinct_domains": row["distinct_domains"],
                "distinct_blocked_domains": row["distinct_blocked_domains"],
            }
            for row in rows
        ]

    def client_domains(self, window_seconds: float, until_ts: float | None = None) -> dict[str, list[str]]:
        until_ts = time.time() if until_ts is None else until_ts
        since = until_ts - window_seconds
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT DISTINCT client, domain FROM queries WHERE ts >= ? AND ts < ?", (since, until_ts)
            ).fetchall()
        finally:
            conn.close()
        by_client: dict[str, list[str]] = {}
        for row in rows:
            by_client.setdefault(row["client"], []).append(row["domain"])
        return by_client

    def distinct_domains_in_window(self, since_ts: float, until_ts: float | None = None) -> list[str]:
        until_ts = time.time() if until_ts is None else until_ts
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT DISTINCT domain FROM queries WHERE ts >= ? AND ts < ?", (since_ts, until_ts)
            ).fetchall()
        finally:
            conn.close()
        return [row[0] for row in rows]

    def max_query_id(self) -> int:
        conn = self._connect()
        try:
            row = conn.execute("SELECT MAX(id) FROM queries").fetchone()
            return row[0] or 0
        finally:
            conn.close()

    def total_count(self) -> int:
        conn = self._connect()
        try:
            return conn.execute("SELECT COALESCE(SUM(count), 0) FROM query_hourly").fetchone()[0]
        finally:
            conn.close()

    def blocked_count(self) -> int:
        conn = self._connect()
        try:
            return conn.execute("SELECT COALESCE(SUM(count), 0) FROM query_hourly WHERE blocked = 1").fetchone()[0]
        finally:
            conn.close()

    def queries_since(self, last_id: int, limit: int = 2000) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, ts, domain, qtype, client, blocked FROM queries "
                "WHERE id > ? ORDER BY id ASC LIMIT ?",
                (last_id, limit),
            ).fetchall()
        finally:
            conn.close()
        return [
            {
                "id": row["id"], "ts": row["ts"], "domain": row["domain"], "qtype": row["qtype"],
                "client": row["client"], "blocked": bool(row["blocked"]),
            }
            for row in rows
        ]

    def alert_hits_since(self, last_id: int, limit: int = 500) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, ts, domain, client, alert_rule FROM queries "
                "WHERE id > ? AND alert_rule IS NOT NULL ORDER BY id ASC LIMIT ?",
                (last_id, limit),
            ).fetchall()
        finally:
            conn.close()
        return [
            {"id": row["id"], "ts": row["ts"], "domain": row["domain"], "client": row["client"], "alert_rule": row["alert_rule"]}
            for row in rows
        ]

    def typosquat_hits_since(self, last_id: int, limit: int = 500) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, ts, domain, client, typosquat_match FROM queries "
                "WHERE id > ? AND typosquat_match IS NOT NULL ORDER BY id ASC LIMIT ?",
                (last_id, limit),
            ).fetchall()
        finally:
            conn.close()
        return [
            {
                "id": row["id"],
                "ts": row["ts"],
                "domain": row["domain"],
                "client": row["client"],
                "typosquat_match": row["typosquat_match"],
            }
            for row in rows
        ]

    def rebinding_hits_since(self, last_id: int, limit: int = 500) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, ts, domain, client, rebinding_ip FROM queries "
                "WHERE id > ? AND rebinding_ip IS NOT NULL ORDER BY id ASC LIMIT ?",
                (last_id, limit),
            ).fetchall()
        finally:
            conn.close()
        return [
            {"id": row["id"], "ts": row["ts"], "domain": row["domain"], "client": row["client"], "rebinding_ip": row["rebinding_ip"]}
            for row in rows
        ]

    def local_tld_hits_since(self, last_id: int, limit: int = 500) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, ts, domain, client, local_tld_match FROM queries "
                "WHERE id > ? AND local_tld_match IS NOT NULL ORDER BY id ASC LIMIT ?",
                (last_id, limit),
            ).fetchall()
        finally:
            conn.close()
        return [
            {"id": row["id"], "ts": row["ts"], "domain": row["domain"], "client": row["client"], "local_tld_match": row["local_tld_match"]}
            for row in rows
        ]

    def client_ptr_targets(self, window_seconds: float, until_ts: float | None = None) -> dict[str, list[str]]:
        until_ts = time.time() if until_ts is None else until_ts
        since = until_ts - window_seconds
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT DISTINCT client, domain FROM queries WHERE qtype = 'PTR' AND ts >= ? AND ts < ?",
                (since, until_ts),
            ).fetchall()
        finally:
            conn.close()
        by_client: dict[str, list[str]] = {}
        for row in rows:
            by_client.setdefault(row["client"], []).append(row["domain"])
        return by_client

    def domains_for_client_window(
        self, client: str, since_ts: float, until_ts: float, blocked_only: bool = False
    ) -> list[str]:
        where_blocked = "AND blocked = 1" if blocked_only else ""
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                f"SELECT DISTINCT domain FROM queries WHERE client = ? AND ts >= ? AND ts < ? {where_blocked} "
                "ORDER BY domain",
                (client, since_ts, until_ts),
            ).fetchall()
        finally:
            conn.close()
        return [row["domain"] for row in rows]

    def timeseries(self, range_key: str = "24h", client_ips: list[str] | None = None) -> list[dict[str, Any]]:
        window_seconds, bucket_seconds = _TIMESERIES_RANGES.get(range_key, _TIMESERIES_RANGES["24h"])
        # Buckets line up with whole hours (the aggregate's resolution); the
        # last one holds the current, still running hour.
        since = (int(time.time() // 3600) + 1) * 3600 - window_seconds

        where_clients = ""
        client_params: list[Any] = []
        if client_ips is not None:
            if not client_ips:
                where_clients = "AND 0"
            else:
                where_clients = "AND client IN (%s)" % ",".join("?" for _ in client_ips)
                client_params = list(client_ips)

        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT (hour * 3600 - ?) / ? AS bucket, SUM(count) AS total, SUM(count * blocked) AS blocked "
                f"FROM query_hourly WHERE hour >= ? {where_clients} GROUP BY bucket",
                [since, bucket_seconds, since // 3600] + client_params,
            ).fetchall()
        finally:
            conn.close()

        by_bucket = {row["bucket"]: (row["total"], row["blocked"] or 0) for row in rows}
        num_buckets = window_seconds // bucket_seconds
        return [
            {
                "bucket_start": since + i * bucket_seconds,
                "total": by_bucket.get(i, (0, 0))[0],
                "blocked": by_bucket.get(i, (0, 0))[1],
            }
            for i in range(num_buckets)
        ]
