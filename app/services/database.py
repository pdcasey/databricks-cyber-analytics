"""
Database service for querying cyberanalytics data from Lakebase.

This service provides functions to query data from <LAKEBASE_INSTANCE>-managed.cyberanalytics
tables synced from the Unity Catalog Delta tables.
"""

import logging
from typing import List, Optional, Dict, Any
from datetime import datetime, date
from sqlalchemy import text
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

# Schema configuration
SCHEMA = "cyberanalytics"


def execute_query(db: Session, query: str, params: Optional[Dict] = None) -> List[Dict]:
    """Execute a SQL query and return results as list of dicts."""
    try:
        result = db.execute(text(query), params or {})
        columns = result.keys()
        rows = []
        for row in result.fetchall():
            row_dict = {}
            for i, col in enumerate(columns):
                value = row[i]
                # Convert date/datetime to string for JSON serialization
                if isinstance(value, (datetime, date)):
                    value = value.isoformat()
                row_dict[col] = value
            rows.append(row_dict)
        return rows
    except Exception as e:
        logger.error(f"Database query error: {e}")
        raise


# =============================================================================
# Alerts
# =============================================================================

def get_alerts(db: Session, limit: int = 100, status: Optional[str] = None) -> List[Dict]:
    """Get security alerts."""
    query = f"""
        SELECT id, alert_type, urgency, message, source, event_time, status, created_at, updated_at
        FROM {SCHEMA}.alerts
        WHERE 1=1
    """
    if status:
        query += " AND status = :status"
    query += " ORDER BY event_time DESC LIMIT :limit"

    return execute_query(db, query, {"status": status, "limit": limit})


def get_recent_alerts(db: Session, limit: int = 10) -> List[Dict]:
    """Get most recent alerts for dashboard."""
    return get_alerts(db, limit=limit)


# =============================================================================
# IOCs (Indicators of Compromise)
# =============================================================================

def get_iocs(db: Session, limit: int = 100, ioc_type: Optional[str] = None) -> List[Dict]:
    """Get IOCs with optional type filter."""
    query = f"""
        SELECT id, ioc_type, value, threat_level, confidence, source,
               first_seen, last_seen, tags, hits, created_at, updated_at
        FROM {SCHEMA}.iocs
        WHERE 1=1
    """
    if ioc_type:
        query += " AND ioc_type = :ioc_type"
    query += " ORDER BY last_seen DESC LIMIT :limit"

    return execute_query(db, query, {"ioc_type": ioc_type, "limit": limit})


def get_ioc_stats(db: Session) -> Dict:
    """Get IOC statistics by type and threat level."""
    by_type = execute_query(db, f"""
        SELECT ioc_type as name, COUNT(*) as value
        FROM {SCHEMA}.iocs
        GROUP BY ioc_type
        ORDER BY value DESC
    """)

    by_threat_level = execute_query(db, f"""
        SELECT threat_level as name, COUNT(*) as value
        FROM {SCHEMA}.iocs
        GROUP BY threat_level
        ORDER BY CASE threat_level
            WHEN 'Critical' THEN 1
            WHEN 'High' THEN 2
            WHEN 'Medium' THEN 3
            WHEN 'Low' THEN 4
        END
    """)

    return {"by_type": by_type, "by_threat_level": by_threat_level}


# =============================================================================
# Threat Actors
# =============================================================================

def get_threat_actors(db: Session, limit: int = 50, active_only: bool = False) -> List[Dict]:
    """Get threat actor profiles."""
    query = f"""
        SELECT id, name, aliases, origin, motivation, target_sectors, techniques,
               is_active, threat_level, last_activity, created_at, updated_at
        FROM {SCHEMA}.threat_actors
        WHERE 1=1
    """
    if active_only:
        query += " AND is_active = true"
    query += " ORDER BY last_activity DESC LIMIT :limit"

    return execute_query(db, query, {"limit": limit})


# =============================================================================
# Investigations
# =============================================================================

def get_investigations(db: Session, limit: int = 50, status: Optional[str] = None) -> List[Dict]:
    """Get security investigations."""
    query = f"""
        SELECT id, title, status, priority, lead, created_date, updated_date,
               events_count, progress, description, tags, created_at, updated_at
        FROM {SCHEMA}.investigations
        WHERE 1=1
    """
    if status:
        query += " AND status = :status"
    query += " ORDER BY updated_date DESC LIMIT :limit"

    return execute_query(db, query, {"status": status, "limit": limit})


def get_investigation_stats(db: Session) -> Dict:
    """Get investigation statistics."""
    stats = execute_query(db, f"""
        SELECT
            COUNT(*) as total,
            SUM(CASE WHEN status = 'In Progress' THEN 1 ELSE 0 END) as in_progress,
            SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END) as pending,
            SUM(CASE WHEN status = 'Closed' THEN 1 ELSE 0 END) as closed,
            SUM(CASE WHEN priority = 'Critical' THEN 1 ELSE 0 END) as critical
        FROM {SCHEMA}.investigations
    """)

    if stats:
        return {
            "total": int(stats[0].get("total", 0) or 0),
            "inProgress": int(stats[0].get("in_progress", 0) or 0),
            "pending": int(stats[0].get("pending", 0) or 0),
            "closed": int(stats[0].get("closed", 0) or 0),
            "critical": int(stats[0].get("critical", 0) or 0),
        }
    return {"total": 0, "inProgress": 0, "pending": 0, "closed": 0, "critical": 0}


# =============================================================================
# Notable Events
# =============================================================================

def get_notable_events(db: Session, limit: int = 100, urgency: Optional[str] = None, status: Optional[str] = None) -> List[Dict]:
    """Get notable events for incident review."""
    query = f"""
        SELECT id, event_time, urgency, status, owner, title, source, destination,
               security_domain, event_count, created_at, updated_at
        FROM {SCHEMA}.notable_events
        WHERE 1=1
    """
    if urgency:
        query += " AND urgency = :urgency"
    if status:
        query += " AND status = :status"
    query += " ORDER BY event_time DESC LIMIT :limit"

    return execute_query(db, query, {"urgency": urgency, "status": status, "limit": limit})


def get_notable_event_stats(db: Session) -> Dict:
    """Get notable event statistics."""
    stats = execute_query(db, f"""
        SELECT
            COUNT(*) as total,
            SUM(CASE WHEN urgency = 'Critical' THEN 1 ELSE 0 END) as critical,
            SUM(CASE WHEN urgency = 'High' THEN 1 ELSE 0 END) as high,
            SUM(CASE WHEN urgency = 'Medium' THEN 1 ELSE 0 END) as medium,
            SUM(CASE WHEN urgency = 'Low' THEN 1 ELSE 0 END) as low,
            SUM(CASE WHEN status = 'New' THEN 1 ELSE 0 END) as new,
            SUM(CASE WHEN status = 'In Progress' THEN 1 ELSE 0 END) as in_progress,
            SUM(CASE WHEN status = 'Closed' THEN 1 ELSE 0 END) as closed
        FROM {SCHEMA}.notable_events
    """)

    if stats:
        return {
            "total": int(stats[0].get("total", 0) or 0),
            "critical": int(stats[0].get("critical", 0) or 0),
            "high": int(stats[0].get("high", 0) or 0),
            "medium": int(stats[0].get("medium", 0) or 0),
            "low": int(stats[0].get("low", 0) or 0),
            "new": int(stats[0].get("new", 0) or 0),
            "inProgress": int(stats[0].get("in_progress", 0) or 0),
            "closed": int(stats[0].get("closed", 0) or 0),
        }
    return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "new": 0, "inProgress": 0, "closed": 0}


# =============================================================================
# Data Sources
# =============================================================================

def get_data_sources(db: Session) -> List[Dict]:
    """Get all data sources."""
    return execute_query(db, f"""
        SELECT id, name, category, status, volume_tb_per_day, latency_seconds,
               color, created_at, updated_at
        FROM {SCHEMA}.data_sources
        ORDER BY category, name
    """)


def get_data_sources_by_category(db: Session) -> Dict[str, List[Dict]]:
    """Get data sources grouped by category."""
    sources = get_data_sources(db)
    by_category = {}
    for src in sources:
        cat = src["category"]
        if cat not in by_category:
            by_category[cat] = []
        by_category[cat].append(src)
    return by_category


def get_data_source_volume_by_category(db: Session) -> List[Dict]:
    """Get total volume by category."""
    return execute_query(db, f"""
        SELECT category as name, SUM(volume_tb_per_day) as value, MIN(color) as color
        FROM {SCHEMA}.data_sources
        GROUP BY category
        ORDER BY value DESC
    """)


# =============================================================================
# Security Metrics (Time Series)
# =============================================================================

def get_security_metrics(db: Session, category: Optional[str] = None, metric_name: Optional[str] = None) -> List[Dict]:
    """Get security metrics time series data."""
    query = f"""
        SELECT id, metric_date, metric_name, metric_value, category, created_at
        FROM {SCHEMA}.security_metrics
        WHERE 1=1
    """
    if category:
        query += " AND category = :category"
    if metric_name:
        query += " AND metric_name = :metric_name"
    query += " ORDER BY metric_date ASC"

    return execute_query(db, query, {"category": category, "metric_name": metric_name})


def get_performance_trends(db: Session) -> List[Dict]:
    """Get performance trends for dashboard (threat_detection, incident_response, compliance)."""
    metrics = get_security_metrics(db, category="dashboard")

    # Pivot the data into the format expected by the frontend
    by_date = {}
    for m in metrics:
        date_str = m["metric_date"][:7] if m["metric_date"] else None  # Get YYYY-MM
        if date_str:
            if date_str not in by_date:
                by_date[date_str] = {"timestamp": date_str}
            metric_name = m["metric_name"]
            # Convert snake_case to camelCase
            if metric_name == "threat_detection":
                by_date[date_str]["threatDetection"] = float(m["metric_value"])
            elif metric_name == "incident_response":
                by_date[date_str]["incidentResponse"] = float(m["metric_value"])
            elif metric_name == "compliance":
                by_date[date_str]["compliance"] = float(m["metric_value"])

    # Convert month format to display format (Jul, Aug, etc.)
    import calendar
    result = []
    for date_str, data in sorted(by_date.items()):
        month_num = int(date_str.split("-")[1])
        data["timestamp"] = calendar.month_abbr[month_num]
        result.append(data)

    return result


# =============================================================================
# Intelligence Feeds
# =============================================================================

def get_intelligence_feeds(db: Session) -> List[Dict]:
    """Get intelligence feed status."""
    return execute_query(db, f"""
        SELECT id, name, status, last_sync, indicator_count, created_at, updated_at
        FROM {SCHEMA}.intelligence_feeds
        ORDER BY name
    """)


# =============================================================================
# KPIs
# =============================================================================

def get_kpis(db: Session, category: Optional[str] = None) -> List[Dict]:
    """Get KPIs with optional category filter."""
    query = f"""
        SELECT id, title, value, change, description, color, category, created_at, updated_at
        FROM {SCHEMA}.kpis
        WHERE 1=1
    """
    if category:
        query += " AND category = :category"
    query += " ORDER BY id"

    return execute_query(db, query, {"category": category})


def get_dashboard_kpis(db: Session) -> List[Dict]:
    """Get KPIs for the main dashboard."""
    return get_kpis(db, category="dashboard")


def get_posture_kpis(db: Session) -> List[Dict]:
    """Get KPIs for security posture page."""
    return get_kpis(db, category="posture")


def get_analytics_kpis(db: Session) -> List[Dict]:
    """Get KPIs for analytics page."""
    return get_kpis(db, category="analytics")


# =============================================================================
# Analytics Tables (Threat Hunting, Network Segments, Risk Profile)
# =============================================================================

def get_threat_hunting(db: Session) -> List[Dict]:
    """
    Get threat hunting analytics data.
    Returns: category, detected, investigated, resolved
    """
    query = f"""
        SELECT category, detected, investigated, resolved
        FROM {SCHEMA}.threat_hunting
        ORDER BY detected DESC
    """
    try:
        return execute_query(db, query)
    except Exception as e:
        logger.warning(f"threat_hunting table not found, using fallback data: {e}")
        # Fallback to static data if table doesn't exist yet
        return [
            {"category": "Malware", "detected": 156, "investigated": 134, "resolved": 128},
            {"category": "Phishing", "detected": 234, "investigated": 198, "resolved": 187},
            {"category": "Data Exfiltration", "detected": 67, "investigated": 62, "resolved": 58},
            {"category": "Insider Threat", "detected": 23, "investigated": 21, "resolved": 18},
            {"category": "APT", "detected": 12, "investigated": 12, "resolved": 9},
        ]


def get_network_segments(db: Session) -> List[Dict]:
    """
    Get network segments analytics data.
    Returns: name, risk (0-100), compliance (0-100), traffic
    """
    query = f"""
        SELECT name, risk, compliance, traffic
        FROM {SCHEMA}.network_segments
        ORDER BY risk DESC
    """
    try:
        return execute_query(db, query)
    except Exception as e:
        logger.warning(f"network_segments table not found, using fallback data: {e}")
        # Fallback to static data if table doesn't exist yet
        return [
            {"name": "DMZ", "risk": 23, "compliance": 95, "traffic": "1.2 TB/day"},
            {"name": "Production", "risk": 45, "compliance": 88, "traffic": "45 TB/day"},
            {"name": "Development", "risk": 67, "compliance": 72, "traffic": "8.5 TB/day"},
            {"name": "Corporate", "risk": 34, "compliance": 91, "traffic": "12 TB/day"},
            {"name": "Guest", "risk": 78, "compliance": 65, "traffic": "2.3 TB/day"},
        ]


def get_risk_profile(db: Session) -> List[Dict]:
    """
    Get risk profile analytics data.
    Returns: subject, score (0-100 independent per category), fullMark (100)
    Note: Scores are independent measurements per category, NOT percentages that add to 100%
    """
    query = f"""
        SELECT subject, score, "fullMark" as fullmark
        FROM {SCHEMA}.risk_profile
        ORDER BY score DESC
    """
    try:
        rows = execute_query(db, query)
        # Ensure fullMark is present
        for row in rows:
            if 'fullmark' in row:
                row['fullMark'] = row.pop('fullmark')
            if 'fullMark' not in row:
                row['fullMark'] = 100
        return rows
    except Exception as e:
        logger.warning(f"risk_profile table not found, using fallback data: {e}")
        # Fallback to static data if table doesn't exist yet
        return [
            {"subject": "External Threats", "score": 78, "fullMark": 100},
            {"subject": "Insider Risk", "score": 45, "fullMark": 100},
            {"subject": "Data Loss", "score": 62, "fullMark": 100},
            {"subject": "Compliance", "score": 88, "fullMark": 100},
            {"subject": "Vulnerability", "score": 56, "fullMark": 100},
            {"subject": "Third Party", "score": 71, "fullMark": 100},
        ]
