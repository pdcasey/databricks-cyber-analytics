"""
SQL Tools for Agent Bricks

These tools execute real SQL queries against the cyberanalytics tables in
Lakebase (PostgreSQL wire protocol), using the same engine/session the rest of
the app uses for the dashboard. Filters are case-insensitive because the seeded
data mixes casing (e.g. both "Critical" and "critical"), and urgency/threat_level
are normalized to lowercase on the way out so the brick formatters render the
correct severity icons.

Notes:
- Optional filters use `CAST(:p AS text) IS NULL OR ...`. The CAST gives Postgres
  an explicit type for the bind parameter (a bare `:p IS NULL` fails with "could
  not determine data type"), and we use CAST(...) rather than `:p::text` because
  SQLAlchemy's text() treats `::` as bind-parameter syntax.
"""

import asyncio
import logging
from datetime import datetime, date
from typing import Any, Dict, List, Optional

from sqlalchemy import text

from app.db.session import get_session_local

logger = logging.getLogger(__name__)

SCHEMA = "cyberanalytics"


def _query_sync(sql: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Run a query against Lakebase and return rows as JSON-safe dicts."""
    SessionLocal = get_session_local()
    db = SessionLocal()
    try:
        result = db.execute(text(sql), params or {})
        columns = list(result.keys())
        rows: List[Dict[str, Any]] = []
        for row in result.fetchall():
            record: Dict[str, Any] = {}
            for i, col in enumerate(columns):
                value = row[i]
                if isinstance(value, (datetime, date)):
                    value = value.isoformat()
                record[col] = value
            rows.append(record)
        return rows
    finally:
        db.close()


async def _query(sql: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Async wrapper that runs the blocking query off the event loop."""
    return await asyncio.to_thread(_query_sync, sql, params)


def _lower(record: Dict[str, Any], *fields: str) -> Dict[str, Any]:
    """Lowercase the given string fields in-place (for consistent icon matching)."""
    for f in fields:
        v = record.get(f)
        if isinstance(v, str):
            record[f] = v.lower()
    return record


# =============================================================================
# Alerts
# =============================================================================

async def query_alerts(
    urgency: Optional[str] = None,
    status: Optional[str] = None,
    source: Optional[str] = None,
    limit: int = 10,
    **kwargs: Any,  # absorb extra params the bricks pass through (e.g. "keywords")
) -> Dict[str, Any]:
    """Query security alerts from the alerts table (case-insensitive filters)."""
    logger.info(f"Querying alerts: urgency={urgency}, status={status}, source={source}, limit={limit}")

    sql = f"""
        SELECT id, alert_type, urgency, message, source, event_time, status
        FROM {SCHEMA}.alerts
        WHERE (CAST(:urgency AS text) IS NULL OR LOWER(urgency) = LOWER(:urgency))
          AND (CAST(:status AS text) IS NULL OR LOWER(REPLACE(status, ' ', '_')) = LOWER(REPLACE(:status, ' ', '_')))
          AND (CAST(:source AS text) IS NULL OR LOWER(source) LIKE LOWER(:source_like))
        ORDER BY event_time DESC
        LIMIT :limit
    """
    params = {
        "urgency": urgency,
        "status": status,
        "source": source,
        "source_like": f"%{source}%" if source else None,
        "limit": limit,
    }
    rows = await _query(sql, params)
    for r in rows:
        _lower(r, "urgency")

    return {
        "alerts": rows,
        "total_count": len(rows),
        "query_params": {"urgency": urgency, "status": status, "source": source, "limit": limit},
        "sql": sql.strip(),
    }


# =============================================================================
# Notable Events
# =============================================================================

async def query_notable_events(
    urgency: Optional[str] = None,
    status: Optional[str] = None,
    security_domain: Optional[str] = None,
    owner: Optional[str] = None,
    limit: int = 10,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Query notable events from the notable_events table (case-insensitive filters)."""
    logger.info(f"Querying notable events: urgency={urgency}, domain={security_domain}")

    sql = f"""
        SELECT id, event_time, urgency, status, owner, title, source, destination,
               security_domain, event_count
        FROM {SCHEMA}.notable_events
        WHERE (CAST(:urgency AS text) IS NULL OR LOWER(urgency) = LOWER(:urgency))
          AND (CAST(:status AS text) IS NULL OR LOWER(REPLACE(status, ' ', '_')) = LOWER(REPLACE(:status, ' ', '_')))
          AND (CAST(:domain AS text) IS NULL OR LOWER(security_domain) = LOWER(:domain))
          AND (CAST(:owner AS text) IS NULL OR LOWER(owner) = LOWER(:owner))
        ORDER BY event_time DESC
        LIMIT :limit
    """
    params = {
        "urgency": urgency,
        "status": status,
        "domain": security_domain,
        "owner": owner,
        "limit": limit,
    }
    rows = await _query(sql, params)
    for r in rows:
        _lower(r, "urgency")

    return {
        "notable_events": rows,
        "total_count": len(rows),
        "query_params": {"urgency": urgency, "status": status, "security_domain": security_domain},
        "sql": sql.strip(),
    }


# =============================================================================
# Investigations
# =============================================================================

async def query_investigations(
    status: Optional[str] = None,
    priority: Optional[str] = None,
    lead: Optional[str] = None,
    limit: int = 10,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Query investigations from the investigations table (case-insensitive filters)."""
    logger.info(f"Querying investigations: status={status}, priority={priority}")

    sql = f"""
        SELECT id, title, status, priority, lead, progress, events_count, description
        FROM {SCHEMA}.investigations
        WHERE (CAST(:status AS text) IS NULL OR LOWER(REPLACE(status, ' ', '_')) = LOWER(REPLACE(:status, ' ', '_')))
          AND (CAST(:priority AS text) IS NULL OR LOWER(priority) = LOWER(:priority))
          AND (CAST(:lead AS text) IS NULL OR LOWER(lead) = LOWER(:lead))
        ORDER BY progress DESC
        LIMIT :limit
    """
    params = {"status": status, "priority": priority, "lead": lead, "limit": limit}
    rows = await _query(sql, params)

    return {
        "investigations": rows,
        "total_count": len(rows),
        "query_params": {"status": status, "priority": priority, "lead": lead},
        "sql": sql.strip(),
    }


# =============================================================================
# IOCs (Indicators of Compromise)
# =============================================================================

async def query_iocs(
    ioc_type: Optional[str] = None,
    threat_level: Optional[str] = None,
    value: Optional[str] = None,
    limit: int = 10,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Query IOCs from the iocs table (case-insensitive filters)."""
    logger.info(f"Querying IOCs: type={ioc_type}, threat_level={threat_level}, value={value}")

    sql = f"""
        SELECT id, ioc_type, value, threat_level, confidence, source, hits, tags
        FROM {SCHEMA}.iocs
        WHERE (CAST(:threat_level AS text) IS NULL OR LOWER(threat_level) = LOWER(:threat_level))
          AND (CAST(:ioc_type AS text) IS NULL OR LOWER(ioc_type) LIKE LOWER(:ioc_type_like))
          AND (CAST(:value AS text) IS NULL OR LOWER(value) LIKE LOWER(:value_like))
        ORDER BY hits DESC NULLS LAST
        LIMIT :limit
    """
    params = {
        "threat_level": threat_level,
        "ioc_type": ioc_type,
        "ioc_type_like": f"%{ioc_type}%" if ioc_type else None,
        "value": value,
        "value_like": f"%{value}%" if value else None,
        "limit": limit,
    }
    rows = await _query(sql, params)
    for r in rows:
        _lower(r, "threat_level")

    return {
        "iocs": rows,
        "total_count": len(rows),
        "query_params": {"ioc_type": ioc_type, "threat_level": threat_level, "value": value},
        "sql": sql.strip(),
    }


# =============================================================================
# Threat Actors
# =============================================================================

async def query_threat_actors(
    origin: Optional[str] = None,
    motivation: Optional[str] = None,
    threat_level: Optional[str] = None,
    name: Optional[str] = None,
    limit: int = 10,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Query threat actors from the threat_actors table (case-insensitive filters)."""
    logger.info(f"Querying threat actors: origin={origin}, motivation={motivation}")

    sql = f"""
        SELECT id, name, aliases, origin, motivation, threat_level, target_sectors,
               is_active, last_activity
        FROM {SCHEMA}.threat_actors
        WHERE (CAST(:threat_level AS text) IS NULL OR LOWER(threat_level) = LOWER(:threat_level))
          AND (CAST(:origin AS text) IS NULL OR LOWER(origin) LIKE LOWER(:origin_like))
          AND (CAST(:motivation AS text) IS NULL OR LOWER(motivation) LIKE LOWER(:motivation_like))
          AND (CAST(:name AS text) IS NULL OR LOWER(name) LIKE LOWER(:name_like))
        ORDER BY last_activity DESC NULLS LAST
        LIMIT :limit
    """
    params = {
        "threat_level": threat_level,
        "origin": origin,
        "origin_like": f"%{origin}%" if origin else None,
        "motivation": motivation,
        "motivation_like": f"%{motivation}%" if motivation else None,
        "name": name,
        "name_like": f"%{name}%" if name else None,
        "limit": limit,
    }
    rows = await _query(sql, params)
    for r in rows:
        _lower(r, "threat_level")

    return {
        "threat_actors": rows,
        "total_count": len(rows),
        "query_params": {"origin": origin, "motivation": motivation, "name": name},
        "sql": sql.strip(),
    }


# =============================================================================
# Statistics / Workload
# =============================================================================

async def get_alert_statistics(**kwargs: Any) -> Dict[str, Any]:
    """Get alert statistics by urgency and status (live counts)."""
    logger.info("Getting alert statistics")

    sql = f"""
        SELECT
            COUNT(*) AS total,
            COUNT(*) FILTER (WHERE LOWER(urgency) = 'critical') AS critical,
            COUNT(*) FILTER (WHERE LOWER(urgency) = 'high') AS high,
            COUNT(*) FILTER (WHERE LOWER(urgency) = 'medium') AS medium,
            COUNT(*) FILTER (WHERE LOWER(urgency) = 'low') AS low,
            COUNT(*) FILTER (WHERE LOWER(REPLACE(status, ' ', '_')) = 'new') AS new,
            COUNT(*) FILTER (WHERE LOWER(REPLACE(status, ' ', '_')) = 'in_progress') AS in_progress,
            COUNT(*) FILTER (WHERE LOWER(REPLACE(status, ' ', '_')) = 'closed') AS closed
        FROM {SCHEMA}.alerts
    """
    rows = await _query(sql)
    row = rows[0] if rows else {}
    stats = {k: int(row.get(k) or 0) for k in
             ("total", "critical", "high", "medium", "low", "new", "in_progress", "closed")}

    return {"statistics": stats, "sql": sql.strip()}


async def get_soc_workload(**kwargs: Any) -> Dict[str, Any]:
    """Get overall SOC workload summary from live data."""
    logger.info("Getting SOC workload summary")

    sql = f"""
        SELECT
            (SELECT COUNT(*) FROM {SCHEMA}.alerts) AS total_alerts,
            (SELECT COUNT(*) FROM {SCHEMA}.alerts WHERE LOWER(urgency) = 'critical') AS critical_alerts,
            (SELECT COUNT(*) FROM {SCHEMA}.alerts WHERE LOWER(urgency) = 'high') AS high_alerts,
            (SELECT COUNT(*) FROM {SCHEMA}.alerts WHERE LOWER(REPLACE(status, ' ', '_')) = 'new') AS new_alerts,
            (SELECT COUNT(*) FROM {SCHEMA}.investigations
                WHERE LOWER(REPLACE(status, ' ', '_')) != 'closed') AS open_investigations,
            (SELECT COUNT(*) FROM {SCHEMA}.investigations WHERE LOWER(priority) = 'critical') AS critical_investigations,
            (SELECT COUNT(*) FROM {SCHEMA}.notable_events
                WHERE owner IS NULL OR owner = '' OR LOWER(owner) = 'unassigned') AS unassigned_events,
            (SELECT COUNT(*) FROM {SCHEMA}.iocs) AS active_iocs
    """
    rows = await _query(sql)
    row = rows[0] if rows else {}
    workload = {k: int(row.get(k) or 0) for k in
                ("total_alerts", "critical_alerts", "high_alerts", "new_alerts",
                 "open_investigations", "critical_investigations", "unassigned_events", "active_iocs")}

    return {
        "workload": workload,
        "summary": (
            f"SOC currently has {workload['total_alerts']} alerts "
            f"({workload['critical_alerts']} critical), "
            f"{workload['open_investigations']} open investigations, and "
            f"{workload['unassigned_events']} unassigned events."
        ),
        "sql": sql.strip(),
    }
