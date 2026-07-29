#!/usr/bin/env python3
"""
Seed Volt Typhoon / ERCOT demo scenario data into the live Lakebase database.

This script inserts scenario-specific data for the DOE/CISA joint demo:
- Alerts (Volt Typhoon SCADA alerts)
- IOCs (Chinese IPs, C2 domains, malware hashes)
- Threat actors (Volt Typhoon profile)
- Notable events (ERCOT incidents)
- Investigations (Joint DOE-CISA case)
- Intelligence feeds (CISA, DOE feeds)
- Threat hunting categories (ICS/SCADA)
- KPIs (elevated active alerts)

Usage:
    cd backend
    source venv/bin/activate
    python scripts/seed_volt_typhoon.py
"""

import sys
import os
import json
import logging
from datetime import datetime, timedelta

# Add parent directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

# Load .env file
from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


def get_connection():
    """Get a psycopg connection to Lakebase using the app's OAuth config."""
    try:
        from app.db.lakebase_oauth import get_lakebase_oauth_manager
        mgr = get_lakebase_oauth_manager()
        if not mgr or not mgr.can_connect:
            logger.error("LakeBase OAuth manager not available. Check LAKEBASE_* env vars or .databrickscfg")
            sys.exit(1)

        params = mgr.get_connection_params()
        import psycopg
        conn = psycopg.connect(
            host=params['host'],
            port=params.get('port', 5432),
            dbname=params.get('dbname', 'databricks_postgres'),
            user=params['user'],
            password=params['password'],
            sslmode='require',
            autocommit=True
        )
        logger.info(f"Connected to LakeBase at {params['host']}")
        return conn
    except Exception as e:
        logger.error(f"Failed to connect: {e}")
        sys.exit(1)


def get_schema():
    """Get the Lakebase schema from config."""
    from app.core.config import settings
    # Try LAKEBASE_SCHEMA env var, fall back to checking common schemas
    schema = os.environ.get('LAKEBASE_SCHEMA', 'cyberanalytics')
    return schema


def seed_alerts(cur, schema):
    """Insert Volt Typhoon scenario alerts."""
    logger.info("Seeding alerts...")
    now = datetime.now()

    alerts = [
        (90001, 'APT', 'Critical', 'CISA Alert: Volt Typhoon APT activity targeting ERCOT SCADA network from 223.71.167.42', 'ICS Monitor', now - timedelta(hours=3), 'in_progress'),
        (90002, 'C2 Beacon', 'Critical', 'Active C2 beaconing to scada-monitor.energy-tx.net from ERCOT Control Center', 'Firewall', now - timedelta(hours=4), 'new'),
        (90003, 'Data Exfil', 'Critical', 'Data exfiltration attempt to api.volt-sync.io — 2.3 GB staged for transfer', 'DLP', now - timedelta(hours=5), 'new'),
        (90004, 'ICS Anomaly', 'Critical', 'Unauthorized Modbus command to ERCOT Substation RTU from 116.62.139.201', 'ICS Monitor', now - timedelta(hours=4, minutes=30), 'in_progress'),
        (90005, 'Credential Theft', 'High', 'LSASS credential dumping detected on ERCOT EMS Historian (10.200.2.30)', 'EDR', now - timedelta(hours=5, minutes=30), 'new'),
    ]

    for alert in alerts:
        cur.execute(f"""
            INSERT INTO {schema}.alerts (id, alert_type, urgency, message, source, event_time, status, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO UPDATE SET message = EXCLUDED.message, urgency = EXCLUDED.urgency, status = EXCLUDED.status, updated_at = EXCLUDED.updated_at
        """, (*alert, now, now))

    logger.info(f"  Inserted {len(alerts)} alerts")


def seed_iocs(cur, schema):
    """Insert Volt Typhoon IOCs."""
    logger.info("Seeding IOCs...")
    today = datetime.now().date()

    iocs = [
        ('ioc-vt-1', 'IP Address', '223.71.167.42', 'Critical', 98, 'CISA Advisory AA24-038A', '2026-03-15', today, ['Volt Typhoon', 'ICS', 'ERCOT', 'C2'], 456),
        ('ioc-vt-2', 'IP Address', '116.62.139.201', 'Critical', 96, 'CISA Advisory AA24-038A', '2026-03-22', today, ['Volt Typhoon', 'ICS', 'Relay'], 312),
        ('ioc-vt-3', 'IP Address', '39.108.218.95', 'Critical', 95, 'CISA Advisory AA24-038A', '2026-04-01', today, ['Volt Typhoon', 'Staging'], 234),
        ('ioc-vt-4', 'IP Address', '47.93.52.170', 'Critical', 97, 'CISA Advisory AA24-038A', '2026-04-10', today, ['Volt Typhoon', 'Exfiltration'], 189),
        ('ioc-vt-5', 'Domain', 'update-service.ercot-grid.com', 'Critical', 99, 'DOE Threat Intel', '2026-04-20', today, ['Volt Typhoon', 'C2', 'Typosquat'], 567),
        ('ioc-vt-6', 'Domain', 'scada-monitor.energy-tx.net', 'Critical', 97, 'DOE Threat Intel', '2026-04-18', today, ['Volt Typhoon', 'C2', 'SCADA'], 342),
        ('ioc-vt-7', 'Domain', 'api.volt-sync.io', 'Critical', 95, 'CISA Advisory AA24-038A', '2026-04-22', today, ['Volt Typhoon', 'Exfiltration'], 198),
        ('ioc-vt-8', 'File Hash', 'a3b8c9d2e4f5678901234567890abcdef12345678', 'Critical', 96, 'CISA Advisory AA24-038A', '2026-04-25', today, ['Volt Typhoon', 'KV Botnet'], 45),
        ('ioc-vt-9', 'File Hash', 'e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8', 'Critical', 94, 'DOE Threat Intel', '2026-04-26', today, ['Volt Typhoon', 'LOTL Proxy'], 23),
    ]

    now = datetime.now()
    for ioc in iocs:
        # Convert list to tuple, serializing the tags array as JSON for Lakebase
        ioc_list = list(ioc)
        ioc_list[8] = json.dumps(ioc_list[8])  # tags array → JSON string
        cur.execute(f"""
            INSERT INTO {schema}.iocs (id, ioc_type, value, threat_level, confidence, source, first_seen, last_seen, tags, hits, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO UPDATE SET last_seen = EXCLUDED.last_seen, hits = EXCLUDED.hits, updated_at = EXCLUDED.updated_at
        """, (*ioc_list, now, now))

    logger.info(f"  Inserted {len(iocs)} IOCs")


def seed_threat_actors(cur, schema):
    """Insert Volt Typhoon threat actor."""
    logger.info("Seeding threat actors...")
    now = datetime.now()
    today = now.date()

    cur.execute(f"""
        INSERT INTO {schema}.threat_actors (id, name, aliases, origin, motivation, target_sectors, techniques, is_active, threat_level, last_activity, created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (id) DO UPDATE SET last_activity = EXCLUDED.last_activity, updated_at = EXCLUDED.updated_at
    """, (
        'ta-vt-1', 'Volt Typhoon',
        json.dumps(['VOLTZITE', 'BRONZE SILHOUETTE', 'DEV-0391', 'Insidious Taurus']),
        'China (PRC)',
        'State-Sponsored / Critical Infrastructure Pre-positioning',
        json.dumps(['Energy', 'Water', 'Transportation', 'Communications', 'Government']),
        json.dumps(['T1190', 'T1078', 'T1059.001', 'T1021.001', 'T1003.001', 'T1071.001', 'T1562.001']),
        True, 'Critical', today, now, now
    ))

    logger.info("  Inserted Volt Typhoon threat actor")


def seed_notable_events(cur, schema):
    """Insert Volt Typhoon notable events."""
    logger.info("Seeding notable events...")
    now = datetime.now()

    events = [
        (90001, now - timedelta(hours=3), 'Critical', 'In Progress', 'DOE-CISA Joint Task Force', 'CISA Alert: Volt Typhoon Activity on ERCOT SCADA Network', '223.71.167.42', '10.200.1.15', 'Threat', 1247),
        (90002, now - timedelta(hours=4), 'Critical', 'In Progress', 'Threat Hunter', 'ICS Protocol Anomaly — Unauthorized Modbus Command to Substation RTU', '116.62.139.201', '10.200.3.45', 'Network', 456),
        (90003, now - timedelta(hours=5), 'Critical', 'New', 'Incident Responder', 'Data Exfiltration Attempt to api.volt-sync.io', '10.200.2.30', '47.93.52.170', 'Threat', 234),
        (90004, now - timedelta(hours=5, minutes=30), 'High', 'In Progress', 'SOC Analyst', 'Credential Dumping Detected on ERCOT EMS Historian', '39.108.218.95', '10.200.2.30', 'Endpoint', 89),
        (90005, now - timedelta(hours=6), 'High', 'New', 'SOC Analyst', 'Suspicious DNS Query to scada-monitor.energy-tx.net', '10.200.4.60', '116.62.139.201', 'Network', 67),
        (90006, now - timedelta(hours=6, minutes=15), 'High', 'New', 'Threat Hunter', 'Living-off-the-Land Binary Execution on ERCOT Control Server', '10.200.1.15', '10.200.2.30', 'Endpoint', 34),
    ]

    for evt in events:
        cur.execute(f"""
            INSERT INTO {schema}.notable_events (id, event_time, urgency, status, owner, title, source, destination, security_domain, event_count, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status, updated_at = EXCLUDED.updated_at
        """, (*evt, now, now))

    logger.info(f"  Inserted {len(events)} notable events")


def seed_investigations(cur, schema):
    """Insert Volt Typhoon investigations."""
    logger.info("Seeding investigations...")
    now = datetime.now()
    today = now.date()

    investigations = [
        ('INV-2026-0428', 'Volt Typhoon Campaign — ERCOT Grid Targeting', 'In Progress', 'Critical',
         'DOE-CISA Joint Task Force', today, today, 1247, 45,
         'State-sponsored APT campaign (Volt Typhoon / VOLTZITE) targeting ERCOT energy grid infrastructure in Texas. Multiple ICS/SCADA systems compromised. C2 communications active from mainland China. Joint DOE-CISA investigation initiated under CISA Advisory AA24-038A.',
         ['volt-typhoon', 'ics', 'ercot', 'state-sponsored', 'critical-infrastructure']),
        ('INV-2026-0427', 'SCADA Credential Compromise — ERCOT EMS', 'In Progress', 'Critical',
         'Alice Chen', today - timedelta(days=1), today, 342, 30,
         'Credential dumping detected on ERCOT EMS Historian server (10.200.2.30). LSASS memory access via living-off-the-land binaries. Linked to Volt Typhoon campaign.',
         ['volt-typhoon', 'credential-theft', 'ercot', 'lotl']),
    ]

    for inv in investigations:
        inv_list = list(inv)
        inv_list[10] = json.dumps(inv_list[10])  # tags array → JSON string
        cur.execute(f"""
            INSERT INTO {schema}.investigations (id, title, status, priority, lead, created_date, updated_date, events_count, progress, description, tags, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO UPDATE SET progress = EXCLUDED.progress, events_count = EXCLUDED.events_count, updated_at = EXCLUDED.updated_at
        """, (*inv_list, now, now))

    logger.info(f"  Inserted {len(investigations)} investigations")


def seed_intelligence_feeds(cur, schema):
    """Insert CISA and DOE intel feeds."""
    logger.info("Seeding intelligence feeds...")
    now = datetime.now()

    feeds = [
        ('feed-cisa', 'CISA Advisory Feed (AA24-038A)', 'Active', now - timedelta(minutes=2), 1247),
        ('feed-doe', 'DOE CESER Threat Intel', 'Active', now - timedelta(minutes=8), 892),
    ]

    for feed in feeds:
        cur.execute(f"""
            INSERT INTO {schema}.intelligence_feeds (id, name, status, last_sync, indicator_count, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO UPDATE SET last_sync = EXCLUDED.last_sync, indicator_count = EXCLUDED.indicator_count, updated_at = EXCLUDED.updated_at
        """, (*feed, now, now))

    logger.info(f"  Inserted {len(feeds)} intelligence feeds")


def seed_threat_hunting(cur, schema):
    """Insert ICS/SCADA threat hunting categories."""
    logger.info("Seeding threat hunting categories...")
    now = datetime.now()

    categories = [
        ('ICS/SCADA Exploitation', 78, 72, 45),
        ('APT', 156, 148, 89),
        ('C2 Communication', 134, 128, 95),
    ]

    for cat in categories:
        cur.execute(f"""
            INSERT INTO {schema}.threat_hunting (category, detected, investigated, resolved, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (category) DO UPDATE SET detected = EXCLUDED.detected, investigated = EXCLUDED.investigated, resolved = EXCLUDED.resolved, updated_at = EXCLUDED.updated_at
        """, (*cat, now, now))

    logger.info(f"  Inserted {len(categories)} threat hunting categories")


def seed_kpis(cur, schema):
    """Update the Active Alerts KPI."""
    logger.info("Updating KPIs...")
    now = datetime.now()

    # Update the Active Alerts KPI to show the spike
    cur.execute(f"""
        UPDATE {schema}.kpis
        SET value = '1,247', change = '+47%', description = 'Volt Typhoon campaign spike', updated_at = %s
        WHERE title = 'Active Alerts'
    """, (now,))

    # If the KPI doesn't exist, insert it
    cur.execute(f"""
        INSERT INTO {schema}.kpis (id, title, value, change, description, color, category, created_at, updated_at)
        VALUES ('kpi-vt-alerts', 'Active Alerts', '1,247', '+47%', 'Volt Typhoon campaign spike', '#FF3621', 'dashboard', %s, %s)
        ON CONFLICT (id) DO UPDATE SET value = EXCLUDED.value, change = EXCLUDED.change, updated_at = EXCLUDED.updated_at
    """, (now, now))

    logger.info("  Updated Active Alerts KPI")


def main():
    logger.info("=" * 60)
    logger.info("Seeding Volt Typhoon / ERCOT demo data into Lakebase")
    logger.info("=" * 60)

    conn = get_connection()
    cur = conn.cursor()
    schema = get_schema()

    logger.info(f"Using schema: {schema}")
    logger.info("")

    seeders = [
        seed_alerts,
        seed_iocs,
        seed_threat_actors,
        seed_notable_events,
        seed_investigations,
        seed_intelligence_feeds,
        seed_threat_hunting,
        seed_kpis,
    ]

    success = 0
    skipped = 0
    for seeder in seeders:
        try:
            seeder(cur, schema)
            success += 1
        except Exception as e:
            logger.warning(f"  Skipped {seeder.__name__}: {e}")
            skipped += 1

    logger.info("")
    logger.info("=" * 60)
    logger.info(f"Seeding complete: {success} succeeded, {skipped} skipped")
    logger.info("=" * 60)

    cur.close()
    conn.close()


if __name__ == '__main__':
    main()
