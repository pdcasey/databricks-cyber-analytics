# Databricks notebook source
# MAGIC %md
# MAGIC # Refresh Volt Typhoon / ERCOT scenario to today
# MAGIC
# MAGIC Brings the Postgres demo data into structural alignment with the reference
# MAGIC original cyberanalytics deployment (per the in-app Demo Talk Track),
# MAGIC while shifting all dates so the scenario reads as "happening today"
# MAGIC instead of "14 days ago".
# MAGIC
# MAGIC Talk Track references:
# MAGIC - Critical Volt Typhoon alerts in Recent Alerts → kept (already today-relative)
# MAGIC - "INV-2026-0428: Volt Typhoon Campaign — ERCOT Grid Targeting" — 1,247 events, 45% progress, DOE-CISA JTF
# MAGIC - "SCADA Credential Compromise on the ERCOT EMS — 342 events, Alice Chen" (INV-2026-0427)
# MAGIC - IOCs (Chinese IPs, C2 domains, file hashes) — last_seen = today, first_seen ≈ last week

# COMMAND ----------

# MAGIC %pip install psycopg[binary] databricks-sdk>=0.74.0 -q
# COMMAND ----------
# MAGIC %restart_python

# COMMAND ----------

import json
import uuid
import random
from datetime import datetime, date, timedelta
import psycopg
from databricks.sdk import WorkspaceClient

LAKEBASE_INSTANCE = "<LAKEBASE_INSTANCE>"
LAKEBASE_HOST = "<LAKEBASE_HOST>"
LAKEBASE_DB = "databricks_postgres"
SCHEMA = "cyberanalytics"

w = WorkspaceClient()
user = w.current_user.me().user_name
cred = w.database.generate_database_credential(
    request_id=str(uuid.uuid4()), instance_names=[LAKEBASE_INSTANCE]
)
conn = psycopg.connect(
    host=LAKEBASE_HOST, port=5432, dbname=LAKEBASE_DB,
    user=user, password=cred.token, sslmode="require", autocommit=False,
)
cur = conn.cursor()
now = datetime.now()
today = now.date()

# COMMAND ----------

# 1. IOCs — set last_seen = today, first_seen = last week (3-7 days ago).
# UPSERT for the 9 known Volt Typhoon IOCs.
ioc_rows = [
    ('ioc-vt-1', 'IP Address', '223.71.167.42',                                                            'Critical', 98, 'CISA Advisory AA24-038A', ['Volt Typhoon', 'ICS', 'ERCOT', 'C2'], 456),
    ('ioc-vt-2', 'IP Address', '116.62.139.201',                                                           'Critical', 96, 'CISA Advisory AA24-038A', ['Volt Typhoon', 'ICS', 'Relay'], 312),
    ('ioc-vt-3', 'IP Address', '39.108.218.95',                                                            'Critical', 95, 'CISA Advisory AA24-038A', ['Volt Typhoon', 'Staging'], 234),
    ('ioc-vt-4', 'IP Address', '47.93.52.170',                                                             'Critical', 97, 'CISA Advisory AA24-038A', ['Volt Typhoon', 'Exfiltration'], 189),
    ('ioc-vt-5', 'Domain',     'update-service.ercot-grid.com',                                            'Critical', 99, 'DOE Threat Intel',         ['Volt Typhoon', 'C2', 'Typosquat'], 567),
    ('ioc-vt-6', 'Domain',     'scada-monitor.energy-tx.net',                                              'Critical', 97, 'DOE Threat Intel',         ['Volt Typhoon', 'C2', 'SCADA'], 342),
    ('ioc-vt-7', 'Domain',     'api.volt-sync.io',                                                         'Critical', 95, 'CISA Advisory AA24-038A', ['Volt Typhoon', 'Exfiltration'], 198),
    ('ioc-vt-8', 'File Hash',  'a3b8c9d2e4f5678901234567890abcdef12345678',                               'Critical', 96, 'CISA Advisory AA24-038A', ['Volt Typhoon', 'KV Botnet'], 45),
    ('ioc-vt-9', 'File Hash',  'e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8',     'Critical', 94, 'DOE Threat Intel',         ['Volt Typhoon', 'LOTL Proxy'], 23),
]
for ioc_id, ioc_type, value, threat, conf, source, tags, hits in ioc_rows:
    first_seen = today - timedelta(days=random.randint(3, 7))
    cur.execute(f"""
        INSERT INTO {SCHEMA}.iocs (id, ioc_type, value, threat_level, confidence, source, first_seen, last_seen, tags, hits, created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (id) DO UPDATE SET
            first_seen = EXCLUDED.first_seen,
            last_seen = EXCLUDED.last_seen,
            hits = EXCLUDED.hits,
            updated_at = EXCLUDED.updated_at
    """, (ioc_id, ioc_type, value, threat, conf, source, first_seen, today, json.dumps(tags), hits, now, now))
print(f"Upserted {len(ioc_rows)} Volt Typhoon IOCs with last_seen=today, first_seen=last week")

# COMMAND ----------

# 2. Investigations — match the reference original (INV-2026-0427, INV-2026-0428) plus the
# generic ones the original app exposes (INV-004, INV-006, INV-007).
# Delete our placeholder inv-vt-1.
cur.execute(f"DELETE FROM {SCHEMA}.investigations WHERE id = 'inv-vt-1'")

investigations = [
    # id, title, status, priority, lead, created_date_offset, updated_date_offset, events_count, progress, description, tags
    ('INV-2026-0427', 'SCADA Credential Compromise — ERCOT EMS', 'in_progress', 'Critical', 'Alice Chen',
     1, 0, 342, 30,
     'Credential dumping detected on ERCOT EMS Historian. LSASS extraction observed from 10.200.2.30 (10.200.2.30). Suspected initial foothold for Volt Typhoon campaign.',
     ['Volt Typhoon', 'Credential Access', 'ERCOT', 'EMS']),
    ('INV-2026-0428', 'Volt Typhoon Campaign — ERCOT Grid Targeting', 'in_progress', 'Critical', 'DOE-CISA Joint Task Force',
     1, 0, 1247, 45,
     'Joint DOE-CISA investigation following CISA Advisory AA24-038A. Active C2 beaconing and data staging observed against ERCOT SCADA infrastructure. Multi-agency response coordinated.',
     ['Volt Typhoon', 'ICS', 'ERCOT', 'CISA-AA24-038A', 'DOE-CISA-JTF']),
    ('INV-004', 'Phishing Campaign Investigation', 'in_progress', 'High', 'Sarah Williams',
     3, 0, 234, 25,
     'Targeted phishing campaign against engineering staff. Investigation into credential harvesting attempt.',
     ['Phishing', 'Credential Harvesting']),
    ('INV-006', 'Supply Chain Compromise', 'in_progress', 'High', 'John Smith',
     5, 1, 567, 15,
     'Investigation into possible supply chain compromise via third-party update mechanism.',
     ['Supply Chain', 'Persistence']),
    ('INV-007', 'Data Exfiltration Attempt', 'in_progress', 'High', 'Jane Doe',
     2, 0, 345, 10,
     'Large file transfers to external IP detected. Investigating possible data exfiltration.',
     ['Data Exfiltration', 'DLP']),
]
for inv_id, title, status, priority, lead, created_off, updated_off, events_count, progress, description, tags in investigations:
    cur.execute(f"""
        INSERT INTO {SCHEMA}.investigations
            (id, title, status, priority, lead, created_date, updated_date, events_count, progress, description, tags, created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (id) DO UPDATE SET
            title = EXCLUDED.title, status = EXCLUDED.status, priority = EXCLUDED.priority,
            lead = EXCLUDED.lead, created_date = EXCLUDED.created_date, updated_date = EXCLUDED.updated_date,
            events_count = EXCLUDED.events_count, progress = EXCLUDED.progress,
            description = EXCLUDED.description, tags = EXCLUDED.tags, updated_at = EXCLUDED.updated_at
    """, (inv_id, title, status, priority, lead,
          today - timedelta(days=created_off), today - timedelta(days=updated_off),
          events_count, progress, description, json.dumps(tags), now, now))
print(f"Upserted {len(investigations)} investigations (INV-2026-0427 / 0428 + 3 generic)")

# COMMAND ----------

# 3. KPIs — match original's 4 generic KPIs + keep the Volt-specific Active Alerts KPI
kpis = [
    ('kpi-vt-alerts',   'Active Alerts',        '1,247',     '+47%',      'Volt Typhoon campaign spike',                            '#FF3621', 'dashboard'),
    ('kpi-ingestion',   'Data Ingestion Rate',  '500 TB/day', '+12%',     'Full-fidelity security telemetry from 200+ sources',     '#00A972', 'dashboard'),
    ('kpi-cost',        'Cost Savings',         '$24M+',     'YTD',       'Overall cost avoidance vs traditional SIEM',             '#00A972', 'dashboard'),
    ('kpi-perf',        'Query Performance',    '100B+',     'events/sec','Endpoint events queried in seconds',                     '#00A972', 'dashboard'),
    ('kpi-coverage',    'Threat Coverage',      '1M+',       'assets',    'Active assets monitored across 60+ countries',           '#00A972', 'dashboard'),
]
for kpi_id, title, value, change, description, color, category in kpis:
    cur.execute(f"""
        INSERT INTO {SCHEMA}.kpis (id, title, value, change, description, color, category, created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (id) DO UPDATE SET
            title = EXCLUDED.title, value = EXCLUDED.value, change = EXCLUDED.change,
            description = EXCLUDED.description, color = EXCLUDED.color, category = EXCLUDED.category,
            updated_at = EXCLUDED.updated_at
    """, (kpi_id, title, value, change, description, color, category, now, now))
print(f"Upserted {len(kpis)} KPIs")

# COMMAND ----------

# 4. Refresh Volt Typhoon alert event_time / notable_event event_time so the
# scenario clusters within the last 6 hours (today). Re-upsert with current `now`.
alerts = [
    (90001, 'APT',              'Critical', 'CISA Alert: Volt Typhoon APT activity targeting ERCOT SCADA network from 223.71.167.42', 'ICS Monitor', now - timedelta(hours=3),               'in_progress'),
    (90002, 'C2 Beacon',        'Critical', 'Active C2 beaconing to scada-monitor.energy-tx.net from ERCOT Control Center',           'Firewall',    now - timedelta(hours=4),               'new'),
    (90003, 'Data Exfil',       'Critical', 'Data exfiltration attempt to api.volt-sync.io — 2.3 GB staged for transfer',             'DLP',         now - timedelta(hours=5),               'new'),
    (90004, 'ICS Anomaly',      'Critical', 'Unauthorized Modbus command to ERCOT Substation RTU from 116.62.139.201',                'ICS Monitor', now - timedelta(hours=4, minutes=30),   'in_progress'),
    (90005, 'Credential Theft', 'High',     'LSASS credential dumping detected on ERCOT EMS Historian (10.200.2.30)',                 'EDR',         now - timedelta(hours=5, minutes=30),   'new'),
]
for aid, atype, urgency, msg, src, etime, status in alerts:
    cur.execute(f"""
        INSERT INTO {SCHEMA}.alerts (id, alert_type, urgency, message, source, event_time, status, created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (id) DO UPDATE SET
            alert_type = EXCLUDED.alert_type, urgency = EXCLUDED.urgency,
            message = EXCLUDED.message, source = EXCLUDED.source, event_time = EXCLUDED.event_time,
            status = EXCLUDED.status, updated_at = EXCLUDED.updated_at
    """, (aid, atype, urgency, msg, src, etime, status, now, now))
print(f"Refreshed {len(alerts)} Volt Typhoon alerts to today (3-6h ago)")

# COMMAND ----------

# 5. Refresh Volt Typhoon notable events to today
notable_events = [
    (90001, now - timedelta(hours=3),                'Critical', 'In Progress', 'DOE-CISA Joint Task Force', 'CISA Alert: Volt Typhoon Activity on ERCOT SCADA Network',                  '223.71.167.42', '10.200.1.15',  'Threat',   1247),
    (90002, now - timedelta(hours=4),                'Critical', 'In Progress', 'Threat Hunter',             'ICS Protocol Anomaly — Unauthorized Modbus Command to Substation RTU',     '116.62.139.201','10.200.3.45',  'Network',   456),
    (90003, now - timedelta(hours=5),                'Critical', 'New',         'Incident Responder',        'Data Exfiltration Attempt to api.volt-sync.io',                            '10.200.2.30',   '47.93.52.170', 'Threat',    234),
    (90004, now - timedelta(hours=5, minutes=30),    'High',     'In Progress', 'SOC Analyst',               'Credential Dumping Detected on ERCOT EMS Historian',                       '39.108.218.95', '10.200.2.30',  'Endpoint',   89),
    (90005, now - timedelta(hours=6),                'High',     'New',         'SOC Analyst',               'Suspicious DNS Query to scada-monitor.energy-tx.net',                      '10.200.4.60',   '116.62.139.201','Network',    67),
    (90006, now - timedelta(hours=6, minutes=15),    'High',     'New',         'Threat Hunter',             'Living-off-the-Land Binary Execution on ERCOT Control Server',             '10.200.1.15',   '10.200.2.30',  'Endpoint',   34),
]
for nid, etime, urg, status, owner, title, src, dst, dom, count in notable_events:
    cur.execute(f"""
        INSERT INTO {SCHEMA}.notable_events (id, event_time, urgency, status, owner, title, source, destination, security_domain, event_count, created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (id) DO UPDATE SET
            event_time = EXCLUDED.event_time, urgency = EXCLUDED.urgency, status = EXCLUDED.status,
            owner = EXCLUDED.owner, title = EXCLUDED.title, source = EXCLUDED.source,
            destination = EXCLUDED.destination, security_domain = EXCLUDED.security_domain,
            event_count = EXCLUDED.event_count, updated_at = EXCLUDED.updated_at
    """, (nid, etime, urg, status, owner, title, src, dst, dom, count, now, now))
print(f"Refreshed {len(notable_events)} Volt Typhoon notable events to today (3-6h ago)")

# COMMAND ----------

# 6. Refresh Volt Typhoon threat actor + intel feeds last_activity / last_sync
cur.execute(f"""
    UPDATE {SCHEMA}.threat_actors
    SET last_activity = %s, updated_at = %s
    WHERE id = 'ta-vt-1'
""", (today, now))

cur.execute(f"""
    UPDATE {SCHEMA}.intelligence_feeds
    SET last_sync = %s, updated_at = %s
    WHERE id IN ('feed-cisa', 'feed-doe')
""", (now - timedelta(minutes=2), now))
print("Refreshed threat actor last_activity + intel feeds last_sync to today")

# COMMAND ----------

conn.commit()
cur.close()

# Verify
with conn.cursor() as cur2:
    cur2.execute(f"SELECT id, value, first_seen, last_seen FROM {SCHEMA}.iocs WHERE id LIKE 'ioc-vt-%' ORDER BY id")
    print("\nIOCs (Volt):")
    for r in cur2.fetchall(): print(f"  {r[0]} {r[1]:45s} first={r[2]} last={r[3]}")
    cur2.execute(f"SELECT id, lead, events_count, progress, title FROM {SCHEMA}.investigations ORDER BY id")
    print("\nInvestigations:")
    for r in cur2.fetchall(): print(f"  {r[0]:15s} lead={r[1]:30s} events={r[2]:>4} prog={r[3]:>3}%  {r[4]}")
    cur2.execute(f"SELECT id, title, value, change FROM {SCHEMA}.kpis ORDER BY id")
    print("\nKPIs:")
    for r in cur2.fetchall(): print(f"  {r[0]:18s} {r[1]:25s} {r[2]:>12} {r[3]}")

conn.close()
print("\nVolt Typhoon scenario refreshed.")
