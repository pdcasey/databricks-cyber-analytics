"""
Demo Data Service for Local Development

This module provides realistic sample data when no database is configured.
Used automatically when Lakebase is not available (local development mode).
"""

from datetime import datetime, timedelta
from typing import List, Dict, Any
import random

# =============================================================================
# Demo Mode Detection
# =============================================================================

def is_demo_mode() -> bool:
    """Check if we're running in demo mode (no database configured)."""
    from app.core.config import settings
    return not (settings.DATABASE_URL or settings.LAKEBASE_INSTANCE)


# =============================================================================
# KPIs
# =============================================================================

def get_demo_dashboard_kpis() -> List[Dict]:
    """Demo KPIs for main dashboard."""
    return [
        {
            "id": "1",
            "title": "Events Processed",
            "value": "1.2M",
            "change": "+12%",
            "description": "Total events in last 24h",
            "color": "#002E6D"
        },
        {
            "id": "2",
            "title": "Active Alerts",
            "value": "1,247",
            "change": "+47%",
            "description": "Volt Typhoon campaign spike",
            "color": "#FF3621"
        },
        {
            "id": "3",
            "title": "Threat Intel IOCs",
            "value": "45.2K",
            "change": "+156",
            "description": "Indicators tracked",
            "color": "#00A3BF"
        },
        {
            "id": "4",
            "title": "Mean Detection Time",
            "value": "4.2m",
            "change": "-23%",
            "description": "Avg time to detect",
            "color": "#00875A"
        }
    ]


def get_demo_posture_kpis() -> List[Dict]:
    """Demo KPIs for security posture."""
    return [
        {"label": "Critical Events", "value": 23, "change": "+5%", "color": "#FF3621"},
        {"label": "High Events", "value": 156, "change": "-12%", "color": "#FF8B00"},
        {"label": "Medium Events", "value": 892, "change": "+3%", "color": "#FFAB00"},
        {"label": "Low Events", "value": 2341, "change": "-2%", "color": "#00875A"},
    ]


def get_demo_analytics_kpis() -> List[Dict]:
    """Demo KPIs for analytics."""
    return [
        {"label": "Detection Rate", "value": "98.7%", "trend": "+2.3%", "positive": True},
        {"label": "False Positive Rate", "value": "3.2%", "trend": "-0.8%", "positive": True},
        {"label": "MTTD", "value": "4.2 min", "trend": "-1.5 min", "positive": True},
        {"label": "MTTR", "value": "28 min", "trend": "+3 min", "positive": False},
    ]


# =============================================================================
# Performance Trends (Time Series)
# =============================================================================

def get_demo_performance_trends() -> List[Dict]:
    """Demo performance trends for dashboard."""
    months = ["Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    return [
        {
            "timestamp": month,
            "threatDetection": 85 + random.randint(-5, 10),
            "incidentResponse": 78 + random.randint(-5, 10),
            "compliance": 92 + random.randint(-3, 5)
        }
        for month in months
    ]


# =============================================================================
# Data Source Distribution
# =============================================================================

def get_demo_data_source_distribution() -> List[Dict]:
    """Demo data source distribution for dashboard."""
    return [
        {"name": "Cloud Logs", "value": 35, "color": "#002E6D"},
        {"name": "Endpoint", "value": 28, "color": "#00A3BF"},
        {"name": "Network", "value": 22, "color": "#00875A"},
        {"name": "Identity", "value": 15, "color": "#FF8B00"},
    ]


# =============================================================================
# Alerts
# =============================================================================

def get_demo_recent_alerts() -> List[Dict]:
    """Demo recent alerts for dashboard."""
    now = datetime.now()

    # Volt Typhoon scenario alerts at the top
    scenario_alerts = [
        {
            "id": 1,
            "type": "APT",
            "urgency": "Critical",
            "message": "CISA Alert: Volt Typhoon APT activity targeting ERCOT SCADA network from 223.71.167.42",
            "source": "ICS Monitor",
            "time": (now - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M"),
            "status": "In Progress"
        },
        {
            "id": 2,
            "type": "C2 Beacon",
            "urgency": "Critical",
            "message": "Active C2 beaconing to scada-monitor.energy-tx.net from ERCOT Control Center",
            "source": "Firewall",
            "time": (now - timedelta(hours=4)).strftime("%Y-%m-%d %H:%M"),
            "status": "New"
        },
        {
            "id": 3,
            "type": "Data Exfil",
            "urgency": "Critical",
            "message": "Data exfiltration attempt to api.volt-sync.io — 2.3 GB staged for transfer",
            "source": "DLP",
            "time": (now - timedelta(hours=5)).strftime("%Y-%m-%d %H:%M"),
            "status": "New"
        },
    ]

    # Generic background alerts
    alert_types = ["Malware", "Phishing", "Brute Force", "Insider"]
    sources = ["CrowdStrike", "Sentinel", "Firewall", "Okta", "CloudTrail"]
    for i in range(7):
        time_offset = timedelta(minutes=random.randint(30, 300))
        scenario_alerts.append({
            "id": i + 4,
            "type": random.choice(alert_types),
            "urgency": random.choice(["High", "Medium", "Low"]),
            "message": f"Suspicious activity detected - {random.choice(['lateral movement', 'privilege escalation', 'data access', 'login anomaly'])}",
            "source": random.choice(sources),
            "time": (now - time_offset).strftime("%Y-%m-%d %H:%M"),
            "status": random.choice(["New", "In Progress", "Pending"])
        })
    return scenario_alerts


# =============================================================================
# Security Metrics
# =============================================================================

def get_demo_security_metrics() -> List[Dict]:
    """Demo security metrics for dashboard."""
    return [
        {"metric": "Detection Accuracy", "value": "98.7%", "trend": "+2.3%"},
        {"metric": "False Positive Rate", "value": "3.2%", "trend": "-0.8%"},
        {"metric": "Coverage Score", "value": "94%", "trend": "+1.5%"},
        {"metric": "Compliance Score", "value": "97%", "trend": "+0.5%"},
    ]


# =============================================================================
# Security Posture Data
# =============================================================================

def get_demo_urgency_distribution() -> List[Dict]:
    """Demo urgency distribution for security posture."""
    return [
        {"name": "Critical", "value": 23, "color": "#FF3621"},
        {"name": "High", "value": 156, "color": "#FF8B00"},
        {"name": "Medium", "value": 892, "color": "#FFAB00"},
        {"name": "Low", "value": 2341, "color": "#00875A"},
    ]


def get_demo_events_over_time() -> List[Dict]:
    """Demo events over time for security posture."""
    result = []
    for i in range(24):
        hour = datetime.now() - timedelta(hours=23-i)
        result.append({
            "timestamp": hour.strftime("%H:00"),
            "values": {
                "critical": random.randint(0, 5),
                "high": random.randint(10, 30),
                "medium": random.randint(50, 100),
                "low": random.randint(100, 200)
            }
        })
    return result


def get_demo_top_notable_events() -> List[Dict]:
    """Demo top notable events for security posture."""
    rules = [
        "Brute Force Authentication",
        "Malware Detected",
        "Data Exfiltration Attempt",
        "Privilege Escalation",
        "Suspicious DNS Query",
        "C2 Communication Detected"
    ]
    return [
        {
            "rule": rule,
            "sparkline": [random.randint(5, 50) for _ in range(12)],
            "count": random.randint(50, 500)
        }
        for rule in rules
    ]


def get_demo_top_event_sources() -> List[Dict]:
    """Demo top event sources for security posture."""
    sources = [
        "192.168.1.100", "10.0.0.50", "172.16.0.25",
        "192.168.2.200", "10.1.1.100", "172.16.1.50"
    ]
    return [
        {
            "src": src,
            "sparkline": [random.randint(10, 100) for _ in range(12)],
            "correlationCount": random.randint(5, 25),
            "domainCount": random.randint(3, 15),
            "count": random.randint(100, 1000)
        }
        for src in sources
    ]


# =============================================================================
# Threat Intelligence
# =============================================================================

def get_demo_iocs() -> List[Dict]:
    """Demo IOCs for threat intelligence."""
    today = datetime.now().strftime("%Y-%m-%d")

    # Volt Typhoon scenario IOCs — these appear first
    scenario_iocs = [
        {"id": "ioc-vt-1", "type": "IP Address", "value": "223.71.167.42", "threatLevel": "Critical", "confidence": 98, "source": "CISA Advisory AA24-038A", "firstSeen": "2026-03-15", "lastSeen": today, "tags": ["Volt Typhoon", "ICS", "ERCOT", "C2"], "hits": 456},
        {"id": "ioc-vt-2", "type": "IP Address", "value": "116.62.139.201", "threatLevel": "Critical", "confidence": 96, "source": "CISA Advisory AA24-038A", "firstSeen": "2026-03-22", "lastSeen": today, "tags": ["Volt Typhoon", "ICS", "Relay"], "hits": 312},
        {"id": "ioc-vt-3", "type": "IP Address", "value": "39.108.218.95", "threatLevel": "Critical", "confidence": 95, "source": "CISA Advisory AA24-038A", "firstSeen": "2026-04-01", "lastSeen": today, "tags": ["Volt Typhoon", "Staging"], "hits": 234},
        {"id": "ioc-vt-4", "type": "IP Address", "value": "47.93.52.170", "threatLevel": "Critical", "confidence": 97, "source": "CISA Advisory AA24-038A", "firstSeen": "2026-04-10", "lastSeen": today, "tags": ["Volt Typhoon", "Exfiltration"], "hits": 189},
        {"id": "ioc-vt-5", "type": "Domain", "value": "update-service.ercot-grid.com", "threatLevel": "Critical", "confidence": 99, "source": "DOE Threat Intel", "firstSeen": "2026-04-20", "lastSeen": today, "tags": ["Volt Typhoon", "C2", "Typosquat"], "hits": 567},
        {"id": "ioc-vt-6", "type": "Domain", "value": "scada-monitor.energy-tx.net", "threatLevel": "Critical", "confidence": 97, "source": "DOE Threat Intel", "firstSeen": "2026-04-18", "lastSeen": today, "tags": ["Volt Typhoon", "C2", "SCADA"], "hits": 342},
        {"id": "ioc-vt-7", "type": "Domain", "value": "api.volt-sync.io", "threatLevel": "Critical", "confidence": 95, "source": "CISA Advisory AA24-038A", "firstSeen": "2026-04-22", "lastSeen": today, "tags": ["Volt Typhoon", "Exfiltration"], "hits": 198},
        {"id": "ioc-vt-8", "type": "File Hash", "value": "a3b8c9d2e4f5678901234567890abcdef12345678", "threatLevel": "Critical", "confidence": 96, "source": "CISA Advisory AA24-038A", "firstSeen": "2026-04-25", "lastSeen": today, "tags": ["Volt Typhoon", "KV Botnet"], "hits": 45},
        {"id": "ioc-vt-9", "type": "File Hash", "value": "e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8", "threatLevel": "Critical", "confidence": 94, "source": "DOE Threat Intel", "firstSeen": "2026-04-26", "lastSeen": today, "tags": ["Volt Typhoon", "LOTL Proxy"], "hits": 23},
    ]

    # Generic background IOCs
    ioc_types = ["IP Address", "Domain", "File Hash", "URL", "Email"]
    sources = ["AlienVault OTX", "MISP", "VirusTotal", "MITRE ATT&CK", "Internal"]
    for i in range(11):
        ioc_type = random.choice(ioc_types)
        if ioc_type == "IP Address":
            value = f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
        elif ioc_type == "Domain":
            value = f"malicious-{random.randint(100,999)}.evil.com"
        elif ioc_type == "File Hash":
            value = f"{''.join(random.choices('0123456789abcdef', k=64))}"
        elif ioc_type == "URL":
            value = f"https://phishing-{random.randint(100,999)}.fake.com/login"
        else:
            value = f"attacker{random.randint(1,99)}@malware.net"

        days_ago = random.randint(1, 90)
        scenario_iocs.append({
            "id": f"ioc-{i+10}",
            "type": ioc_type,
            "value": value,
            "threatLevel": random.choice(["High", "Medium", "Low"]),
            "confidence": random.randint(60, 85),
            "source": random.choice(sources),
            "firstSeen": (datetime.now() - timedelta(days=days_ago)).strftime("%Y-%m-%d"),
            "lastSeen": (datetime.now() - timedelta(days=random.randint(0, days_ago))).strftime("%Y-%m-%d"),
            "tags": random.sample(["APT", "Ransomware", "Botnet", "Phishing", "C2"], k=random.randint(1, 3)),
            "hits": random.randint(0, 50)
        })
    return scenario_iocs


def get_demo_threat_actors() -> List[Dict]:
    """Demo threat actors for threat intelligence."""
    today = datetime.now().strftime("%Y-%m-%d")

    # Volt Typhoon is the primary actor for the DOE/CISA demo scenario
    result = [
        {
            "id": "ta-vt-1",
            "name": "Volt Typhoon",
            "aliases": ["VOLTZITE", "BRONZE SILHOUETTE", "DEV-0391", "Insidious Taurus"],
            "origin": "China (PRC)",
            "motivation": "State-Sponsored / Critical Infrastructure Pre-positioning",
            "targetSectors": ["Energy", "Water", "Transportation", "Communications", "Government"],
            "techniques": ["T1190", "T1078", "T1059.001", "T1021.001", "T1003.001", "T1071.001", "T1562.001"],
            "active": True,
            "threatLevel": "Critical",
            "lastActivity": today
        },
    ]

    actors = [
        {"name": "APT29", "aliases": ["Cozy Bear", "The Dukes"], "origin": "Russia", "motivation": "Espionage"},
        {"name": "APT41", "aliases": ["Double Dragon", "Barium"], "origin": "China", "motivation": "Financial/Espionage"},
        {"name": "Lazarus Group", "aliases": ["Hidden Cobra", "Guardians of Peace"], "origin": "North Korea", "motivation": "Financial"},
        {"name": "FIN7", "aliases": ["Carbanak", "Navigator Group"], "origin": "Russia", "motivation": "Financial"},
        {"name": "APT28", "aliases": ["Fancy Bear", "Sofacy"], "origin": "Russia", "motivation": "Espionage"},
    ]

    for i, actor in enumerate(actors):
        result.append({
            "id": f"ta-{i+2}",
            "name": actor["name"],
            "aliases": actor["aliases"],
            "origin": actor["origin"],
            "motivation": actor["motivation"],
            "targetSectors": random.sample(["Government", "Finance", "Healthcare", "Energy", "Technology"], k=3),
            "techniques": random.sample(["T1566", "T1059", "T1055", "T1003", "T1071", "T1486"], k=4),
            "active": random.choice([True, True, True, False]),
            "threatLevel": random.choice(["Critical", "High"]),
            "lastActivity": (datetime.now() - timedelta(days=random.randint(1, 60))).strftime("%Y-%m-%d")
        })
    return result


def get_demo_ioc_by_type() -> List[Dict]:
    """Demo IOC counts by type."""
    return [
        {"name": "IP Address", "value": 12500, "color": "#002E6D"},
        {"name": "Domain", "value": 8900, "color": "#00A3BF"},
        {"name": "File Hash", "value": 15600, "color": "#00875A"},
        {"name": "URL", "value": 5200, "color": "#FF8B00"},
        {"name": "Email", "value": 3000, "color": "#FF3621"},
    ]


def get_demo_ioc_by_threat_level() -> List[Dict]:
    """Demo IOC counts by threat level."""
    return [
        {"name": "Critical", "value": 2340, "color": "#FF3621"},
        {"name": "High", "value": 8760, "color": "#FF8B00"},
        {"name": "Medium", "value": 21500, "color": "#FFAB00"},
        {"name": "Low", "value": 12600, "color": "#00875A"},
    ]


def get_demo_intelligence_feeds() -> List[Dict]:
    """Demo intelligence feeds."""
    return [
        {"name": "CISA Advisory Feed (AA24-038A)", "status": "Active", "lastSync": "2 min ago", "indicators": 1247},
        {"name": "DOE CESER Threat Intel", "status": "Active", "lastSync": "8 min ago", "indicators": 892},
        {"name": "AlienVault OTX", "status": "Active", "lastSync": "5 min ago", "indicators": 45200},
        {"name": "MISP Community", "status": "Active", "lastSync": "15 min ago", "indicators": 32100},
        {"name": "VirusTotal", "status": "Active", "lastSync": "2 min ago", "indicators": 89500},
        {"name": "MITRE ATT&CK", "status": "Active", "lastSync": "1 hour ago", "indicators": 12800},
        {"name": "Abuse.ch", "status": "Active", "lastSync": "10 min ago", "indicators": 28400},
    ]


# =============================================================================
# Analytics Data
# =============================================================================

def get_demo_threat_hunting() -> List[Dict]:
    """Demo threat hunting analytics."""
    return [
        {"category": "ICS/SCADA Exploitation", "detected": 78, "investigated": 72, "resolved": 45},
        {"category": "APT", "detected": 156, "investigated": 148, "resolved": 89},
        {"category": "Malware", "detected": 156, "investigated": 134, "resolved": 128},
        {"category": "Phishing", "detected": 234, "investigated": 198, "resolved": 187},
        {"category": "Data Exfiltration", "detected": 67, "investigated": 62, "resolved": 58},
        {"category": "C2 Communication", "detected": 134, "investigated": 128, "resolved": 95},
        {"category": "Insider Threat", "detected": 23, "investigated": 21, "resolved": 18},
    ]


def get_demo_cyber_metrics() -> List[Dict]:
    """Demo cyber metrics time series."""
    result = []
    for i in range(12):
        month = datetime.now() - timedelta(days=30*(11-i))
        result.append({
            "timestamp": month.strftime("%b"),
            "values": {
                "incidents": random.randint(80, 150),
                "resolved": random.randint(70, 140),
                "mttr": random.randint(20, 45)
            }
        })
    return result


def get_demo_network_segments() -> List[Dict]:
    """Demo network segments analytics."""
    return [
        {"name": "DMZ", "risk": 23, "compliance": 95, "traffic": "1.2 TB/day"},
        {"name": "Production", "risk": 45, "compliance": 88, "traffic": "45 TB/day"},
        {"name": "Development", "risk": 67, "compliance": 72, "traffic": "8.5 TB/day"},
        {"name": "Corporate", "risk": 34, "compliance": 91, "traffic": "12 TB/day"},
        {"name": "Guest", "risk": 78, "compliance": 65, "traffic": "2.3 TB/day"},
    ]


def get_demo_risk_profile() -> List[Dict]:
    """Demo risk profile radar chart."""
    return [
        {"subject": "External Threats", "score": 94, "fullMark": 100},
        {"subject": "Insider Risk", "score": 45, "fullMark": 100},
        {"subject": "Data Loss", "score": 78, "fullMark": 100},
        {"subject": "Compliance", "score": 88, "fullMark": 100},
        {"subject": "ICS/SCADA Risk", "score": 89, "fullMark": 100},
        {"subject": "Third Party", "score": 71, "fullMark": 100},
    ]


# =============================================================================
# Data Sources
# =============================================================================

def get_demo_data_source_categories() -> List[Dict]:
    """Demo data source categories."""
    return [
        {
            "id": "cloud",
            "name": "Cloud Logs",
            "color": "#002E6D",
            "totalVolume": "35 TB/day",
            "growth": "+12%",
            "sources": [
                {"name": "AWS CloudTrail", "status": "Active", "volume": "12 TB/day", "latency": "< 1 min"},
                {"name": "Azure Activity", "status": "Active", "volume": "8 TB/day", "latency": "< 2 min"},
                {"name": "GCP Audit Logs", "status": "Active", "volume": "5 TB/day", "latency": "< 1 min"},
                {"name": "O365 Audit", "status": "Active", "volume": "10 TB/day", "latency": "< 3 min"},
            ]
        },
        {
            "id": "endpoint",
            "name": "Endpoint",
            "color": "#00A3BF",
            "totalVolume": "28 TB/day",
            "growth": "+8%",
            "sources": [
                {"name": "CrowdStrike EDR", "status": "Active", "volume": "15 TB/day", "latency": "< 30 sec"},
                {"name": "Windows Events", "status": "Active", "volume": "8 TB/day", "latency": "< 1 min"},
                {"name": "Sysmon", "status": "Active", "volume": "5 TB/day", "latency": "< 1 min"},
            ]
        },
        {
            "id": "network",
            "name": "Network",
            "color": "#00875A",
            "totalVolume": "22 TB/day",
            "growth": "+5%",
            "sources": [
                {"name": "Palo Alto Firewall", "status": "Active", "volume": "10 TB/day", "latency": "< 30 sec"},
                {"name": "DNS Logs", "status": "Active", "volume": "5 TB/day", "latency": "< 1 min"},
                {"name": "Zeek/Bro", "status": "Active", "volume": "7 TB/day", "latency": "< 2 min"},
            ]
        },
        {
            "id": "identity",
            "name": "Identity",
            "color": "#FF8B00",
            "totalVolume": "15 TB/day",
            "growth": "+15%",
            "sources": [
                {"name": "Okta", "status": "Active", "volume": "6 TB/day", "latency": "< 1 min"},
                {"name": "Active Directory", "status": "Active", "volume": "5 TB/day", "latency": "< 2 min"},
                {"name": "Azure AD", "status": "Active", "volume": "4 TB/day", "latency": "< 1 min"},
            ]
        },
    ]


def get_demo_ingestion_trend() -> List[Dict]:
    """Demo ingestion trend time series."""
    result = []
    for i in range(24):
        hour = datetime.now() - timedelta(hours=23-i)
        result.append({
            "timestamp": hour.strftime("%H:00"),
            "values": {
                "cloud": random.randint(30, 40),
                "endpoint": random.randint(25, 32),
                "network": random.randint(18, 25),
                "identity": random.randint(12, 18)
            }
        })
    return result


def get_demo_volume_by_category() -> List[Dict]:
    """Demo volume by category."""
    return [
        {"name": "Cloud Logs", "value": 35, "color": "#002E6D"},
        {"name": "Endpoint", "value": 28, "color": "#00A3BF"},
        {"name": "Network", "value": 22, "color": "#00875A"},
        {"name": "Identity", "value": 15, "color": "#FF8B00"},
    ]


# =============================================================================
# Investigations
# =============================================================================

def get_demo_investigations() -> List[Dict]:
    """Demo investigations."""
    today = datetime.now().strftime("%Y-%m-%d")

    # Volt Typhoon primary investigation
    investigations = [
        {
            "id": "INV-2026-0428",
            "title": "Volt Typhoon Campaign — ERCOT Grid Targeting",
            "status": "In Progress",
            "priority": "Critical",
            "lead": "DOE-CISA Joint Task Force",
            "created": today,
            "updated": today,
            "eventsCount": 1247,
            "progress": 45,
            "description": "State-sponsored APT campaign (Volt Typhoon / VOLTZITE) targeting ERCOT energy grid infrastructure in Texas. Multiple ICS/SCADA systems compromised. C2 communications active from mainland China. Joint DOE-CISA investigation initiated under CISA Advisory AA24-038A.",
            "tags": ["volt-typhoon", "ics", "ercot", "state-sponsored", "critical-infrastructure"]
        },
        {
            "id": "INV-2026-0427",
            "title": "SCADA Credential Compromise — ERCOT EMS",
            "status": "In Progress",
            "priority": "Critical",
            "lead": "Alice Chen",
            "created": (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d"),
            "updated": today,
            "eventsCount": 342,
            "progress": 30,
            "description": "Credential dumping detected on ERCOT EMS Historian server (10.200.2.30). LSASS memory access via living-off-the-land binaries. Linked to Volt Typhoon campaign.",
            "tags": ["volt-typhoon", "credential-theft", "ercot", "lotl"]
        },
    ]

    # Background investigations
    statuses = ["In Progress", "Pending", "Closed"]
    priorities = ["High", "Medium", "Low"]
    leads = ["Bob Smith", "Carol Davis", "David Lee", "Eva Martinez"]

    for i in range(10):
        days_ago = random.randint(3, 30)
        investigations.append({
            "id": f"INV-2026-{1000+i}",
            "title": random.choice([
                "Ransomware Activity Investigation",
                "Suspicious Login Pattern Analysis",
                "Malware Outbreak Response",
                "Phishing Campaign Response",
                "Privilege Escalation Review"
            ]),
            "status": random.choice(statuses),
            "priority": random.choice(priorities),
            "lead": random.choice(leads),
            "created": (datetime.now() - timedelta(days=days_ago)).strftime("%Y-%m-%d"),
            "updated": (datetime.now() - timedelta(days=random.randint(0, days_ago))).strftime("%Y-%m-%d"),
            "eventsCount": random.randint(50, 500),
            "progress": random.randint(10, 100),
            "description": "Investigation into suspicious security events requiring analysis.",
            "tags": random.sample(["malware", "phishing", "apt", "insider", "ransomware", "exfil"], k=2)
        })
    return investigations


def get_demo_investigation_stats() -> Dict:
    """Demo investigation statistics."""
    return {
        "total": 47,
        "inProgress": 20,
        "pending": 10,
        "closed": 17,
        "critical": 7
    }


# =============================================================================
# Incidents / Notable Events
# =============================================================================

def get_demo_notable_events() -> List[Dict]:
    """Demo notable events for incident review."""
    now = datetime.now()

    # Volt Typhoon scenario events at the top
    scenario_events = [
        {
            "id": 1,
            "time": (now - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M"),
            "urgency": "Critical",
            "status": "In Progress",
            "owner": "DOE-CISA Joint Task Force",
            "title": "CISA Alert: Volt Typhoon Activity on ERCOT SCADA Network",
            "source": "223.71.167.42",
            "destination": "10.200.1.15",
            "securityDomain": "Threat",
            "count": 1247
        },
        {
            "id": 2,
            "time": (now - timedelta(hours=4)).strftime("%Y-%m-%d %H:%M"),
            "urgency": "Critical",
            "status": "In Progress",
            "owner": "Threat Hunter",
            "title": "ICS Protocol Anomaly — Unauthorized Modbus Command to Substation RTU",
            "source": "116.62.139.201",
            "destination": "10.200.3.45",
            "securityDomain": "Network",
            "count": 456
        },
        {
            "id": 3,
            "time": (now - timedelta(hours=5)).strftime("%Y-%m-%d %H:%M"),
            "urgency": "Critical",
            "status": "New",
            "owner": "Incident Responder",
            "title": "Data Exfiltration Attempt to api.volt-sync.io",
            "source": "10.200.2.30",
            "destination": "47.93.52.170",
            "securityDomain": "Threat",
            "count": 234
        },
        {
            "id": 4,
            "time": (now - timedelta(hours=5, minutes=30)).strftime("%Y-%m-%d %H:%M"),
            "urgency": "High",
            "status": "In Progress",
            "owner": "SOC Analyst",
            "title": "Credential Dumping Detected on ERCOT EMS Historian",
            "source": "39.108.218.95",
            "destination": "10.200.2.30",
            "securityDomain": "Endpoint",
            "count": 89
        },
        {
            "id": 5,
            "time": (now - timedelta(hours=6)).strftime("%Y-%m-%d %H:%M"),
            "urgency": "High",
            "status": "New",
            "owner": "SOC Analyst",
            "title": "Suspicious DNS Query to scada-monitor.energy-tx.net",
            "source": "10.200.4.60",
            "destination": "116.62.139.201",
            "securityDomain": "Network",
            "count": 67
        },
        {
            "id": 6,
            "time": (now - timedelta(hours=6, minutes=15)).strftime("%Y-%m-%d %H:%M"),
            "urgency": "High",
            "status": "New",
            "owner": "Threat Hunter",
            "title": "Living-off-the-Land Binary Execution on ERCOT Control Server",
            "source": "10.200.1.15",
            "destination": "10.200.2.30",
            "securityDomain": "Endpoint",
            "count": 34
        },
    ]

    # Background notable events
    urgencies = ["Medium", "Low"]
    statuses = ["New", "In Progress", "Closed"]
    owners = ["Security Team", "SOC Analyst", "Incident Responder"]
    domains = ["Access", "Endpoint", "Network", "Identity"]

    for i in range(19):
        time_offset = timedelta(hours=random.randint(8, 72))
        scenario_events.append({
            "id": i + 7,
            "time": (now - time_offset).strftime("%Y-%m-%d %H:%M"),
            "urgency": random.choice(urgencies),
            "status": random.choice(statuses),
            "owner": random.choice(owners),
            "title": random.choice([
                "Multiple Failed Login Attempts",
                "Malware Detection - Endpoint",
                "Suspicious DNS Query",
                "Data Transfer Anomaly",
                "Privilege Escalation Detected",
                "Unauthorized Access Attempt",
                "Brute Force Attack Detected"
            ]),
            "source": f"192.168.{random.randint(1,10)}.{random.randint(1,255)}",
            "destination": f"10.0.{random.randint(1,10)}.{random.randint(1,255)}",
            "securityDomain": random.choice(domains),
            "count": random.randint(1, 50)
        })
    return scenario_events


def get_demo_notable_event_stats() -> Dict:
    """Demo notable event statistics."""
    return {
        "total": 1247,
        "critical": 23,
        "high": 156,
        "medium": 892,
        "low": 176,
        "new": 347,
        "inProgress": 512,
        "closed": 388
    }


# =============================================================================
# AI Detection
# =============================================================================

def get_demo_ai_detection_stages() -> List[Dict]:
    """Demo AI detection pipeline stages."""
    return [
        {
            "id": 1,
            "title": "Data Collection",
            "color": "#002E6D",
            "description": "Raw security events from 22+ sources",
            "features": ["Auto Loader ingestion", "Schema enforcement", "Deduplication"],
            "metrics": [{"label": "Events/sec", "value": "125K"}, {"label": "Sources", "value": "22"}]
        },
        {
            "id": 2,
            "title": "Feature Engineering",
            "color": "#00A3BF",
            "description": "ML feature extraction and enrichment",
            "features": ["Entity resolution", "Behavioral features", "Temporal patterns"],
            "metrics": [{"label": "Features", "value": "450+"}, {"label": "Latency", "value": "< 100ms"}]
        },
        {
            "id": 3,
            "title": "ML Detection",
            "color": "#00875A",
            "description": "Ensemble ML models for threat detection",
            "features": ["Anomaly detection", "Classification", "Sequence modeling"],
            "metrics": [{"label": "Accuracy", "value": "98.7%"}, {"label": "F1 Score", "value": "0.94"}]
        },
        {
            "id": 4,
            "title": "Alert Generation",
            "color": "#FF8B00",
            "description": "Intelligent alert prioritization",
            "features": ["Risk scoring", "Alert correlation", "Noise reduction"],
            "metrics": [{"label": "FP Rate", "value": "3.2%"}, {"label": "MTTD", "value": "4.2 min"}]
        },
    ]


def get_demo_detection_funnel() -> List[Dict]:
    """Demo detection funnel."""
    return [
        {"name": "Raw Events", "value": 1200000},
        {"name": "Filtered", "value": 450000},
        {"name": "Enriched", "value": 125000},
        {"name": "Analyzed", "value": 35000},
        {"name": "Alerts", "value": 847},
    ]


def get_demo_ai_performance() -> List[Dict]:
    """Demo AI performance time series."""
    result = []
    for i in range(30):
        day = datetime.now() - timedelta(days=29-i)
        result.append({
            "timestamp": day.strftime("%m/%d"),
            "values": {
                "accuracy": 97 + random.uniform(-1, 2),
                "precision": 96 + random.uniform(-1, 2),
                "recall": 95 + random.uniform(-2, 3)
            }
        })
    return result


# =============================================================================
# BI Dashboard
# =============================================================================

def get_demo_bi_events_by_category() -> List[Dict]:
    """Demo BI events by category."""
    return [
        {"category": "Malware", "critical": 23, "high": 89, "medium": 234, "low": 456},
        {"category": "Phishing", "critical": 12, "high": 67, "medium": 345, "low": 567},
        {"category": "Network", "critical": 34, "high": 123, "medium": 456, "low": 789},
        {"category": "Identity", "critical": 8, "high": 45, "medium": 234, "low": 345},
        {"category": "Data Loss", "critical": 5, "high": 23, "medium": 89, "low": 123},
    ]


def get_demo_bi_threat_trend() -> List[Dict]:
    """Demo BI threat trend."""
    result = []
    for i in range(30):
        day = datetime.now() - timedelta(days=29-i)
        result.append({
            "timestamp": day.strftime("%m/%d"),
            "values": {
                "threats": random.randint(200, 400),
                "blocked": random.randint(180, 380),
                "investigated": random.randint(50, 150)
            }
        })
    return result


def get_demo_bi_severity_distribution() -> List[Dict]:
    """Demo BI severity distribution."""
    return [
        {"name": "Critical", "value": 82, "color": "#FF3621"},
        {"name": "High", "value": 347, "color": "#FF8B00"},
        {"name": "Medium", "value": 1358, "color": "#FFAB00"},
        {"name": "Low", "value": 2280, "color": "#00875A"},
    ]


def get_demo_bi_top_sources() -> List[Dict]:
    """Demo BI top sources."""
    return [
        {"source": "External IPs", "events": 45000, "change": "+12%"},
        {"source": "Email Gateway", "events": 32000, "change": "-5%"},
        {"source": "Web Proxy", "events": 28000, "change": "+8%"},
        {"source": "VPN Endpoints", "events": 15000, "change": "+23%"},
        {"source": "Cloud Services", "events": 12000, "change": "+15%"},
    ]


def get_demo_bi_geo_distribution() -> List[Dict]:
    """Demo BI geographic distribution."""
    return [
        {"region": "North America", "attacks": 12500, "blocked": 11800},
        {"region": "Europe", "attacks": 8900, "blocked": 8200},
        {"region": "Asia Pacific", "attacks": 15600, "blocked": 14900},
        {"region": "South America", "attacks": 3200, "blocked": 2900},
        {"region": "Africa", "attacks": 1800, "blocked": 1650},
    ]
