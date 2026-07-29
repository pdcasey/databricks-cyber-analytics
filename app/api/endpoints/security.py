"""
Security API Endpoints

Provides consolidated endpoints for security data from Lakebase.
Queries <LAKEBASE_INSTANCE>-managed.cyberanalytics tables synced from Unity Catalog.
"""

from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
from sqlalchemy.orm import Session
import logging

from app.db.session import get_db
from app.services import database as db_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/security", tags=["security"])


# =============================================================================
# Response Models
# =============================================================================

class KPIMetric(BaseModel):
    """Key Performance Indicator"""
    id: str
    title: str
    value: str
    change: str
    description: str
    color: str


class TimeSeriesPoint(BaseModel):
    """Single point in a time series"""
    timestamp: str
    values: Dict[str, float]


class CategoryMetric(BaseModel):
    """Metric by category"""
    name: str
    value: float
    color: Optional[str] = None


class Alert(BaseModel):
    """Security alert"""
    id: int
    type: str
    urgency: str
    message: str
    source: str
    time: str
    status: str = "new"


class DataSourceStatus(BaseModel):
    """Data source status"""
    name: str
    status: str
    volume: str
    latency: str


class DataSourceCategory(BaseModel):
    """Data source category with nested sources"""
    id: str
    name: str
    color: str
    totalVolume: str
    growth: str
    sources: List[DataSourceStatus]


class ThreatActor(BaseModel):
    """Threat actor profile"""
    id: str
    name: str
    aliases: List[str]
    origin: str
    motivation: str
    targetSectors: List[str]
    techniques: List[str]
    active: bool
    threatLevel: str
    lastActivity: str


class IOC(BaseModel):
    """Indicator of Compromise"""
    id: str
    type: str
    value: str
    threatLevel: str
    confidence: int
    source: str
    firstSeen: str
    lastSeen: str
    tags: List[str]
    hits: int


class Investigation(BaseModel):
    """Investigation case"""
    id: str
    title: str
    status: str
    priority: str
    lead: str
    created: str
    updated: str
    eventsCount: int
    progress: int
    description: str
    tags: List[str]


class NotableEvent(BaseModel):
    """Notable event for incident review"""
    id: int
    time: str
    urgency: str
    status: str
    owner: str
    title: str
    source: str
    destination: str
    securityDomain: str
    count: int


# =============================================================================
# Response Containers
# =============================================================================

class DashboardResponse(BaseModel):
    """Dashboard data - feeds main dashboard components"""
    kpis: List[KPIMetric]
    performanceTrends: List[TimeSeriesPoint]
    dataSourceDistribution: List[CategoryMetric]
    recentAlerts: List[Alert]
    securityMetrics: List[Dict[str, Any]]


class SecurityPostureResponse(BaseModel):
    """Security posture data"""
    keyIndicators: List[Dict[str, Any]]
    urgencyDistribution: List[CategoryMetric]
    eventsOverTime: List[TimeSeriesPoint]
    topNotableEvents: List[Dict[str, Any]]
    topEventSources: List[Dict[str, Any]]


class ThreatIntelligenceResponse(BaseModel):
    """Threat intelligence data"""
    iocs: List[IOC]
    threatActors: List[ThreatActor]
    iocByType: List[CategoryMetric]
    iocByThreatLevel: List[CategoryMetric]
    feeds: List[Dict[str, Any]]


class AnalyticsResponse(BaseModel):
    """Analytics data - threat hunting, cyber metrics, network, risk"""
    threatHunting: List[Dict[str, Any]]
    cyberMetrics: List[TimeSeriesPoint]
    networkSegments: List[Dict[str, Any]]
    riskProfile: List[Dict[str, Any]]
    kpiSummary: List[Dict[str, Any]]


class DataSourcesResponse(BaseModel):
    """Data sources status and metrics"""
    categories: List[DataSourceCategory]
    ingestionTrend: List[TimeSeriesPoint]
    volumeByCategory: List[CategoryMetric]


class InvestigationsResponse(BaseModel):
    """Investigation cases"""
    investigations: List[Investigation]
    stats: Dict[str, int]


class IncidentsResponse(BaseModel):
    """Incident/notable events data"""
    notableEvents: List[NotableEvent]
    stats: Dict[str, int]


class AIDetectionResponse(BaseModel):
    """AI detection performance data"""
    stages: List[Dict[str, Any]]
    detectionFunnel: List[CategoryMetric]
    aiPerformance: List[TimeSeriesPoint]


class BIDashboardResponse(BaseModel):
    """BI Dashboard data"""
    securityEventsByCategory: List[Dict[str, Any]]
    threatTrend: List[TimeSeriesPoint]
    severityDistribution: List[CategoryMetric]
    topSources: List[Dict[str, Any]]
    geoDistribution: List[Dict[str, Any]]


# =============================================================================
# Helper Functions
# =============================================================================

def format_time_ago(timestamp: str) -> str:
    """Convert timestamp to 'X min ago' format."""
    from datetime import datetime, timezone
    try:
        if isinstance(timestamp, str):
            # Handle ISO format
            dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        else:
            dt = timestamp
        now = datetime.now(timezone.utc)
        diff = now - dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else now - dt
        minutes = int(diff.total_seconds() / 60)
        if minutes < 60:
            return f"{minutes} min ago"
        hours = minutes // 60
        if hours < 24:
            return f"{hours} hr ago"
        days = hours // 24
        return f"{days} day ago"
    except:
        return timestamp


def get_color_for_type(type_name: str) -> str:
    """Get color for IOC type."""
    colors = {
        "IP Address": "#002E6D",
        "Domain": "#004B93",
        "Hash": "#FF3621",
        "URL": "#2E7D32",
        "Email": "#F57C00",
    }
    return colors.get(type_name, "#666666")


def get_color_for_threat_level(level: str) -> str:
    """Get color for threat level."""
    colors = {
        "Critical": "#D32F2F",
        "High": "#F57C00",
        "Medium": "#FFC107",
        "Low": "#4CAF50",
    }
    return colors.get(level, "#666666")


# =============================================================================
# API Endpoints
# =============================================================================

@router.get("/dashboard", response_model=DashboardResponse)
async def get_dashboard_data(db: Session = Depends(get_db)):
    """
    Get dashboard data including KPIs, performance trends, data source distribution,
    recent alerts, and security metrics.
    """
    try:
        # Get KPIs
        kpi_rows = db_service.get_dashboard_kpis(db)
        kpis = [
            KPIMetric(
                id=row["id"],
                title=row["title"],
                value=row["value"],
                change=row["change"] or "",
                description=row["description"] or "",
                color=row["color"] or "#002E6D"
            )
            for row in kpi_rows
        ]

        # Get performance trends
        trends = db_service.get_performance_trends(db)
        performance_trends = [
            TimeSeriesPoint(
                timestamp=t["timestamp"],
                values={
                    "threatDetection": t.get("threatDetection", 0),
                    "incidentResponse": t.get("incidentResponse", 0),
                    "compliance": t.get("compliance", 0)
                }
            )
            for t in trends
        ]

        # Get data source distribution
        volume_by_cat = db_service.get_data_source_volume_by_category(db)
        data_source_distribution = [
            CategoryMetric(
                name=row["name"],
                value=float(row["value"]) if row["value"] else 0,
                color=row["color"]
            )
            for row in volume_by_cat
        ]

        # Get recent alerts
        alert_rows = db_service.get_recent_alerts(db, limit=10)
        recent_alerts = [
            Alert(
                id=row["id"],
                type=row["alert_type"],
                urgency=row["urgency"],
                message=row["message"],
                source=row["source"],
                time=format_time_ago(row["event_time"]),
                status=row["status"] or "new"
            )
            for row in alert_rows
        ]

        # Security metrics summary
        security_metrics = [
            {"metric": "Events Processed", "value": "2.4B", "trend": "+15%"},
            {"metric": "Active Detections", "value": str(len(alert_rows)), "trend": "+23%"},
            {"metric": "Mean Response Time", "value": "4.2s", "trend": "-18%"},
            {"metric": "False Positive Rate", "value": "2.1%", "trend": "-8%"},
        ]

        return DashboardResponse(
            kpis=kpis,
            performanceTrends=performance_trends,
            dataSourceDistribution=data_source_distribution,
            recentAlerts=recent_alerts,
            securityMetrics=security_metrics
        )

    except Exception as e:
        logger.error(f"Error fetching dashboard data: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/posture", response_model=SecurityPostureResponse)
async def get_security_posture(db: Session = Depends(get_db)):
    """
    Get security posture data including key indicators, urgency distribution,
    events over time, and top notable events/sources.
    """
    try:
        # Get posture KPIs as key indicators
        kpi_rows = db_service.get_posture_kpis(db)
        key_indicators = [
            {
                "label": row["title"],
                "value": int(row["value"]) if row["value"].isdigit() else row["value"],
                "change": row["change"] or "",
                "color": row["color"] or "#002E6D"
            }
            for row in kpi_rows
        ]

        # Get notable event stats for urgency distribution
        stats = db_service.get_notable_event_stats(db)
        urgency_distribution = [
            CategoryMetric(name="Critical", value=stats["critical"], color="#D32F2F"),
            CategoryMetric(name="High", value=stats["high"], color="#F57C00"),
            CategoryMetric(name="Medium", value=stats["medium"], color="#FFC107"),
            CategoryMetric(name="Low", value=stats["low"], color="#4CAF50"),
        ]

        # Static events over time (would need time-series notable events table)
        events_over_time = [
            TimeSeriesPoint(timestamp="00:00", values={"access": 12, "network": 34, "threat": 8}),
            TimeSeriesPoint(timestamp="04:00", values={"access": 8, "network": 28, "threat": 5}),
            TimeSeriesPoint(timestamp="08:00", values={"access": 45, "network": 67, "threat": 12}),
            TimeSeriesPoint(timestamp="12:00", values={"access": 67, "network": 89, "threat": 23}),
            TimeSeriesPoint(timestamp="16:00", values={"access": 56, "network": 78, "threat": 18}),
            TimeSeriesPoint(timestamp="20:00", values={"access": 34, "network": 56, "threat": 15}),
        ]

        # Get top notable events by title
        events = db_service.get_notable_events(db, limit=8)
        top_notable_events = [
            {
                "rule": event["title"],
                "sparkline": [45, 52, 48, 67, 72, 58, 63, 71, 68],
                "count": event["event_count"]
            }
            for event in events
        ]

        # Top event sources
        top_event_sources = [
            {
                "src": event["source"] or "Unknown",
                "sparkline": [45, 52, 48, 56, 51, 58, 54],
                "correlationCount": event["event_count"],
                "domainCount": 12,
                "count": event["event_count"]
            }
            for event in events[:5]
        ]

        return SecurityPostureResponse(
            keyIndicators=key_indicators,
            urgencyDistribution=urgency_distribution,
            eventsOverTime=events_over_time,
            topNotableEvents=top_notable_events,
            topEventSources=top_event_sources
        )

    except Exception as e:
        logger.error(f"Error fetching security posture: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/threats", response_model=ThreatIntelligenceResponse)
async def get_threat_intelligence(db: Session = Depends(get_db)):
    """
    Get threat intelligence data including IOCs, threat actors, and intelligence feeds.
    """
    try:
        # Get IOCs
        ioc_rows = db_service.get_iocs(db, limit=100)
        iocs = [
            IOC(
                id=row["id"],
                type=row["ioc_type"],
                value=row["value"],
                threatLevel=row["threat_level"],
                confidence=row["confidence"],
                source=row["source"],
                firstSeen=row["first_seen"] or "",
                lastSeen=row["last_seen"] or "",
                tags=row["tags"] if row["tags"] else [],
                hits=row["hits"] or 0
            )
            for row in ioc_rows
        ]

        # Get threat actors
        actor_rows = db_service.get_threat_actors(db, limit=50)
        threat_actors = [
            ThreatActor(
                id=row["id"],
                name=row["name"],
                aliases=row["aliases"] if row["aliases"] else [],
                origin=row["origin"] or "",
                motivation=row["motivation"] or "",
                targetSectors=row["target_sectors"] if row["target_sectors"] else [],
                techniques=row["techniques"] if row["techniques"] else [],
                active=row["is_active"] if row["is_active"] is not None else True,
                threatLevel=row["threat_level"],
                lastActivity=row["last_activity"] or ""
            )
            for row in actor_rows
        ]

        # Get IOC stats
        ioc_stats = db_service.get_ioc_stats(db)
        ioc_by_type = [
            CategoryMetric(
                name=row["name"],
                value=row["value"],
                color=get_color_for_type(row["name"])
            )
            for row in ioc_stats["by_type"]
        ]
        ioc_by_threat_level = [
            CategoryMetric(
                name=row["name"],
                value=row["value"],
                color=get_color_for_threat_level(row["name"])
            )
            for row in ioc_stats["by_threat_level"]
        ]

        # Get intelligence feeds
        feed_rows = db_service.get_intelligence_feeds(db)
        feeds = [
            {
                "name": row["name"],
                "status": row["status"] or "Active",
                "lastSync": format_time_ago(row["last_sync"]) if row["last_sync"] else "Unknown",
                "indicators": row["indicator_count"] or 0
            }
            for row in feed_rows
        ]

        return ThreatIntelligenceResponse(
            iocs=iocs,
            threatActors=threat_actors,
            iocByType=ioc_by_type,
            iocByThreatLevel=ioc_by_threat_level,
            feeds=feeds
        )

    except Exception as e:
        logger.error(f"Error fetching threat intelligence: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/analytics", response_model=AnalyticsResponse)
async def get_analytics_data(db: Session = Depends(get_db)):
    """
    Get analytics data including threat hunting stats, cyber metrics,
    network segments, and risk profile.
    """
    import calendar

    # Fallback cyber metrics
    fallback_cyber_metrics = [
        TimeSeriesPoint(timestamp="Jan", values={"mttd": 4.2, "mttr": 12.5, "falsePositive": 8}),
        TimeSeriesPoint(timestamp="Feb", values={"mttd": 3.8, "mttr": 11.2, "falsePositive": 7}),
        TimeSeriesPoint(timestamp="Mar", values={"mttd": 3.5, "mttr": 10.8, "falsePositive": 6}),
        TimeSeriesPoint(timestamp="Apr", values={"mttd": 3.2, "mttr": 9.5, "falsePositive": 5}),
        TimeSeriesPoint(timestamp="May", values={"mttd": 2.9, "mttr": 8.7, "falsePositive": 4}),
        TimeSeriesPoint(timestamp="Jun", values={"mttd": 2.7, "mttr": 8.2, "falsePositive": 4}),
    ]

    # Fallback KPI summary
    fallback_kpi_summary = [
        {"label": "Mean Time to Detect", "value": "2.7 hrs", "trend": "-15%", "positive": True},
        {"label": "Mean Time to Respond", "value": "8.2 hrs", "trend": "-22%", "positive": True},
        {"label": "False Positive Rate", "value": "4.2%", "trend": "-3%", "positive": True},
        {"label": "Coverage Score", "value": "94%", "trend": "+2%", "positive": True},
    ]

    # Try to get cyber metrics from database
    cyber_metrics = fallback_cyber_metrics
    try:
        metrics = db_service.get_security_metrics(db, category="analytics")
        if metrics:
            by_date = {}
            for m in metrics:
                date_str = m["metric_date"][:7] if m["metric_date"] else None
                if date_str:
                    if date_str not in by_date:
                        by_date[date_str] = {}
                    by_date[date_str][m["metric_name"]] = float(m["metric_value"])

            if by_date:
                cyber_metrics = []
                for date_str in sorted(by_date.keys()):
                    month_num = int(date_str.split("-")[1])
                    cyber_metrics.append(TimeSeriesPoint(
                        timestamp=calendar.month_abbr[month_num],
                        values={
                            "mttd": by_date[date_str].get("mttd", 0),
                            "mttr": by_date[date_str].get("mttr", 0),
                            "falsePositive": by_date[date_str].get("false_positive", 0)
                        }
                    ))
    except Exception as e:
        logger.warning(f"Could not fetch security_metrics, using fallback: {e}")

    # Get analytics data from Lakebase (with fallback to static data - handled in db_service)
    threat_hunting = db_service.get_threat_hunting(db)
    network_segments = db_service.get_network_segments(db)
    risk_profile = db_service.get_risk_profile(db)

    # Try to get analytics KPIs
    kpi_summary = fallback_kpi_summary
    try:
        kpi_rows = db_service.get_analytics_kpis(db)
        if kpi_rows:
            kpi_summary = [
                {
                    "label": row["title"],
                    "value": row["value"],
                    "trend": row.get("change") or "",
                    "positive": not (row.get("change") or "").startswith("-")
                }
                for row in kpi_rows
            ]
    except Exception as e:
        logger.warning(f"Could not fetch analytics KPIs, using fallback: {e}")

    return AnalyticsResponse(
        threatHunting=threat_hunting,
        cyberMetrics=cyber_metrics,
        networkSegments=network_segments,
        riskProfile=risk_profile,
        kpiSummary=kpi_summary
    )


@router.get("/datasources", response_model=DataSourcesResponse)
async def get_datasources(db: Session = Depends(get_db)):
    """
    Get data sources status and ingestion metrics.
    """
    try:
        # Get data sources grouped by category
        sources_by_cat = db_service.get_data_sources_by_category(db)

        categories = []
        cat_colors = {
            "Cloud": "#002E6D",
            "Endpoint": "#004B93",
            "Identity": "#FF3621",
            "Network": "#2E7D32",
            "Business": "#F57C00"
        }

        for cat_name, sources in sources_by_cat.items():
            total_volume = sum(float(s["volume_tb_per_day"] or 0) for s in sources)
            categories.append(DataSourceCategory(
                id=cat_name.lower(),
                name=cat_name,
                color=cat_colors.get(cat_name, "#666666"),
                totalVolume=f"{total_volume:.0f} TB/day",
                growth="+10%",
                sources=[
                    DataSourceStatus(
                        name=s["name"],
                        status=s["status"] or "Active",
                        volume=f"{float(s['volume_tb_per_day'] or 0):.0f} TB/day",
                        latency=f"< {s['latency_seconds'] or 1}s"
                    )
                    for s in sources
                ]
            ))

        # Volume by category
        volume_by_cat = db_service.get_data_source_volume_by_category(db)
        volume_by_category = [
            CategoryMetric(
                name=row["name"],
                value=float(row["value"]) if row["value"] else 0,
                color=cat_colors.get(row["name"], "#666666")
            )
            for row in volume_by_cat
        ]

        # Static ingestion trend
        ingestion_trend = [
            TimeSeriesPoint(timestamp="00:00", values={"cloud": 7.2, "endpoint": 5.1, "identity": 2.4, "network": 4.0, "business": 1.4}),
            TimeSeriesPoint(timestamp="04:00", values={"cloud": 6.8, "endpoint": 4.8, "identity": 2.1, "network": 3.8, "business": 1.2}),
            TimeSeriesPoint(timestamp="08:00", values={"cloud": 8.5, "endpoint": 6.2, "identity": 3.2, "network": 4.8, "business": 1.8}),
            TimeSeriesPoint(timestamp="12:00", values={"cloud": 9.2, "endpoint": 6.8, "identity": 3.5, "network": 5.2, "business": 2.0}),
            TimeSeriesPoint(timestamp="16:00", values={"cloud": 8.8, "endpoint": 6.5, "identity": 3.3, "network": 5.0, "business": 1.9}),
            TimeSeriesPoint(timestamp="20:00", values={"cloud": 7.8, "endpoint": 5.5, "identity": 2.8, "network": 4.3, "business": 1.6}),
        ]

        return DataSourcesResponse(
            categories=categories,
            ingestionTrend=ingestion_trend,
            volumeByCategory=volume_by_category
        )

    except Exception as e:
        logger.error(f"Error fetching data sources: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/investigations", response_model=InvestigationsResponse)
async def get_investigations(db: Session = Depends(get_db)):
    """
    Get investigation cases and statistics.
    """
    try:
        # Get investigations
        inv_rows = db_service.get_investigations(db, limit=50)
        investigations = [
            Investigation(
                id=row["id"],
                title=row["title"],
                status=row["status"],
                priority=row["priority"],
                lead=row["lead"] or "Unassigned",
                created=row["created_date"] or "",
                updated=row["updated_date"] or "",
                eventsCount=row["events_count"] or 0,
                progress=row["progress"] or 0,
                description=row["description"] or "",
                tags=row["tags"] if row["tags"] else []
            )
            for row in inv_rows
        ]

        # Get stats
        stats = db_service.get_investigation_stats(db)

        return InvestigationsResponse(
            investigations=investigations,
            stats=stats
        )

    except Exception as e:
        logger.error(f"Error fetching investigations: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/incidents", response_model=IncidentsResponse)
async def get_incidents(db: Session = Depends(get_db)):
    """
    Get notable events/incidents for review.
    """
    try:
        # Get notable events
        event_rows = db_service.get_notable_events(db, limit=100)
        notable_events = [
            NotableEvent(
                id=row["id"],
                time=row["event_time"] or "",
                urgency=row["urgency"],
                status=row["status"] or "New",
                owner=row["owner"] or "Unassigned",
                title=row["title"],
                source=row["source"] or "",
                destination=row["destination"] or "N/A",
                securityDomain=row["security_domain"] or "",
                count=row["event_count"] or 1
            )
            for row in event_rows
        ]

        # Get stats
        stats = db_service.get_notable_event_stats(db)

        return IncidentsResponse(
            notableEvents=notable_events,
            stats=stats
        )

    except Exception as e:
        logger.error(f"Error fetching incidents: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/ai-detection", response_model=AIDetectionResponse)
async def get_ai_detection(db: Session = Depends(get_db)):
    """
    Get AI detection performance and implementation stages.
    """
    try:
        # Get AI detection metrics
        metrics = db_service.get_security_metrics(db, category="ai_detection")

        # Build AI performance time series
        by_date = {}
        for m in metrics:
            date_str = m["metric_date"][:7] if m["metric_date"] else None
            if date_str:
                if date_str not in by_date:
                    by_date[date_str] = {}
                by_date[date_str][m["metric_name"]] = float(m["metric_value"])

        import calendar
        ai_performance = []
        for date_str in sorted(by_date.keys()):
            month_num = int(date_str.split("-")[1])
            ai_performance.append(TimeSeriesPoint(
                timestamp=calendar.month_abbr[month_num],
                values={
                    "traditional": by_date[date_str].get("traditional_detection", 0),
                    "aiEnabled": by_date[date_str].get("ai_detection", 0),
                    "falsePositives": by_date[date_str].get("false_positive", 0)
                }
            ))

        # Static stages data
        stages = [
            {
                "id": 1, "title": "Data Foundation", "color": "#002E6D",
                "description": "Unified data lake with normalized security telemetry",
                "features": ["Unified data ingestion", "Schema normalization", "Data quality monitoring", "Retention management"],
                "metrics": [{"label": "Data Sources", "value": "200+"}, {"label": "Daily Volume", "value": "500 TB"}]
            },
            {
                "id": 2, "title": "Analytics & Observability", "color": "#004B93",
                "description": "Real-time analytics and comprehensive observability",
                "features": ["Real-time streaming", "Interactive dashboards", "Anomaly detection", "Correlation engine"],
                "metrics": [{"label": "Query Latency", "value": "< 5s"}, {"label": "Dashboards", "value": "50+"}]
            },
            {
                "id": 3, "title": "Advanced Detection & AI", "color": "#FF3621",
                "description": "ML-powered threat detection and automated response",
                "features": ["ML threat models", "Behavioral analytics", "Automated triage", "Predictive intelligence"],
                "metrics": [{"label": "Detection Rate", "value": "99.2%"}, {"label": "False Positives", "value": "< 5%"}]
            },
        ]

        detection_funnel = [
            CategoryMetric(name="Raw Events", value=2400000000, color="#002E6D"),
            CategoryMetric(name="Normalized", value=1800000000, color="#004B93"),
            CategoryMetric(name="Correlated", value=45000000, color="#0066CC"),
            CategoryMetric(name="Alerts", value=125000, color="#FF3621"),
            CategoryMetric(name="Confirmed Threats", value=847, color="#D32F2F"),
        ]

        return AIDetectionResponse(
            stages=stages,
            detectionFunnel=detection_funnel,
            aiPerformance=ai_performance
        )

    except Exception as e:
        logger.error(f"Error fetching AI detection data: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/bi-dashboard", response_model=BIDashboardResponse)
async def get_bi_dashboard(db: Session = Depends(get_db)):
    """
    Get BI dashboard data for executive reporting.
    """
    try:
        # Get alert stats by urgency for security events by category
        stats = db_service.get_notable_event_stats(db)

        security_events_by_category = [
            {"category": "Authentication", "critical": 23, "high": 67, "medium": 156, "low": 234},
            {"category": "Network", "critical": stats["critical"], "high": stats["high"], "medium": stats["medium"], "low": stats["low"]},
            {"category": "Endpoint", "critical": 12, "high": 45, "medium": 123, "low": 189},
            {"category": "Cloud", "critical": 8, "high": 34, "medium": 89, "low": 156},
            {"category": "Application", "critical": 5, "high": 23, "medium": 67, "low": 123},
        ]

        # Static threat trend
        threat_trend = [
            TimeSeriesPoint(timestamp="Dec 1", values={"threats": 234, "resolved": 198, "pending": 36}),
            TimeSeriesPoint(timestamp="Dec 2", values={"threats": 256, "resolved": 212, "pending": 44}),
            TimeSeriesPoint(timestamp="Dec 3", values={"threats": 289, "resolved": 245, "pending": 44}),
            TimeSeriesPoint(timestamp="Dec 4", values={"threats": 267, "resolved": 234, "pending": 33}),
            TimeSeriesPoint(timestamp="Dec 5", values={"threats": 312, "resolved": 278, "pending": 34}),
            TimeSeriesPoint(timestamp="Dec 6", values={"threats": 298, "resolved": 265, "pending": 33}),
            TimeSeriesPoint(timestamp="Dec 7", values={"threats": 278, "resolved": 256, "pending": 22}),
        ]

        severity_distribution = [
            CategoryMetric(name="Critical", value=stats["critical"], color="#D32F2F"),
            CategoryMetric(name="High", value=stats["high"], color="#F57C00"),
            CategoryMetric(name="Medium", value=stats["medium"], color="#FFC107"),
            CategoryMetric(name="Low", value=stats["low"], color="#4CAF50"),
        ]

        # Get data source volumes as top sources
        volume_by_cat = db_service.get_data_source_volume_by_category(db)
        top_sources = [
            {"source": row["name"], "events": int(float(row["value"]) * 1000), "change": "+12%"}
            for row in volume_by_cat[:5]
        ]

        geo_distribution = [
            {"region": "North America", "attacks": 4567, "blocked": 4234},
            {"region": "Europe", "attacks": 3456, "blocked": 3123},
            {"region": "Asia Pacific", "attacks": 2345, "blocked": 2012},
            {"region": "South America", "attacks": 1234, "blocked": 1098},
            {"region": "Africa", "attacks": 567, "blocked": 512},
        ]

        return BIDashboardResponse(
            securityEventsByCategory=security_events_by_category,
            threatTrend=threat_trend,
            severityDistribution=severity_distribution,
            topSources=top_sources,
            geoDistribution=geo_distribution
        )

    except Exception as e:
        logger.error(f"Error fetching BI dashboard data: {e}")
        raise HTTPException(status_code=500, detail=str(e))
