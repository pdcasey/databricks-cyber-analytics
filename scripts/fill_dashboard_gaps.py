# Databricks notebook source
# MAGIC %md
# MAGIC # Fill remaining dashboard gaps vs the reference deployment
# MAGIC
# MAGIC Three endpoints return 200 + empty arrays in our app where the reference
# MAGIC returns populated data:
# MAGIC 1. `/api/v1/security/posture` → `keyIndicators` (reads KPIs WHERE category='posture')
# MAGIC 2. `/api/v1/security/ai-detection` → `aiPerformance` (reads security_metrics
# MAGIC    WHERE category='ai_detection', metric_name in traditional_detection /
# MAGIC    ai_detection / false_positive, grouped by month)
# MAGIC 3. `/api/v1/mitre/data-sources` (reads cyberanalytics.mitre_data_sources —
# MAGIC    table exists but row count = 0; parser dropped them silently)

# COMMAND ----------

# MAGIC %pip install -q "psycopg[binary]" "databricks-sdk>=0.74.0" requests
# COMMAND ----------
# MAGIC %restart_python

# COMMAND ----------

import json, uuid, requests, psycopg
from datetime import datetime, date, timedelta
from databricks.sdk import WorkspaceClient

LAKEBASE_INSTANCE = "<LAKEBASE_INSTANCE>"
LAKEBASE_HOST = "<LAKEBASE_HOST>"
SCHEMA = "cyberanalytics"

w = WorkspaceClient()
user = w.current_user.me().user_name
cred = w.database.generate_database_credential(
    request_id=str(uuid.uuid4()), instance_names=[LAKEBASE_INSTANCE]
)
conn = psycopg.connect(
    host=LAKEBASE_HOST, port=5432, dbname="databricks_postgres",
    user=user, password=cred.token, sslmode="require", autocommit=True,
)
print(f"Connected as {user}")

# COMMAND ----------

# 1) MITRE data sources — re-fetch STIX and insert directly with verbose counting.
print("Fetching MITRE STIX bundle…")
stix = requests.get(
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    timeout=120
).json()
ds_objs = [o for o in stix["objects"] if o.get("type") == "x-mitre-data-source"]
print(f"  found {len(ds_objs)} x-mitre-data-source objects")

def mitre_id(o):
    for ref in o.get("external_references", []) or []:
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None

active = [o for o in ds_objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
print(f"  active (non-revoked, non-deprecated): {len(active)}")
rows = []
for o in active:
    ds_id = mitre_id(o)
    if not ds_id: continue
    rows.append((ds_id, o.get("name"), o.get("description",""), o.get("x_mitre_platforms") or []))
print(f"  with mitre_id: {len(rows)}")
with conn.cursor() as cur:
    cur.execute(f"TRUNCATE {SCHEMA}.mitre_data_sources")
    cur.executemany(
        f"INSERT INTO {SCHEMA}.mitre_data_sources (data_source_id, name, description, platforms) VALUES (%s,%s,%s,%s)",
        rows
    )
    cur.execute(f"SELECT COUNT(*) FROM {SCHEMA}.mitre_data_sources")
    print(f"  mitre_data_sources row count after insert: {cur.fetchone()[0]}")

# COMMAND ----------

# 2) Posture KPIs — 7 tiles (matches the reference count). Title/value/change/color fields.
now = datetime.now()
posture_kpis = [
    ('kpi-posture-mttd',    'Mean Time to Detect',      '4.2 min',   '-18%', 'Faster anomaly identification vs Q4',           '#00A972', 'posture'),
    ('kpi-posture-mttr',    'Mean Time to Respond',     '23 min',    '-12%', 'Containment latency on critical alerts',        '#00A972', 'posture'),
    ('kpi-posture-coverage','Detection Coverage',       '87%',        '+5%', 'MITRE ATT&CK techniques covered',               '#00A972', 'posture'),
    ('kpi-posture-fp',      'False Positive Rate',      '3.2%',      '-1.4pp','ML-tuned detection rules',                       '#00A972', 'posture'),
    ('kpi-posture-saturation','Analyst Saturation',     '62%',        '-9%', 'SOC queue depth vs capacity',                   '#FBBF24', 'posture'),
    ('kpi-posture-soc-load','SOC Workload',             '189 alerts','+47%',  'Open alerts past 24h — Volt Typhoon spike',     '#FF3621', 'posture'),
    ('kpi-posture-uptime',  'Platform Availability',    '99.97%',     '0%',  'Detection & response infrastructure SLA',       '#00A972', 'posture'),
]
with conn.cursor() as cur:
    for k in posture_kpis:
        cur.execute(f"""
            INSERT INTO {SCHEMA}.kpis (id, title, value, change, description, color, category, created_at, updated_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (id) DO UPDATE SET
                title=EXCLUDED.title, value=EXCLUDED.value, change=EXCLUDED.change,
                description=EXCLUDED.description, color=EXCLUDED.color, category=EXCLUDED.category,
                updated_at=EXCLUDED.updated_at
        """, (*k, now, now))
    cur.execute(f"SELECT COUNT(*) FROM {SCHEMA}.kpis WHERE category='posture'")
    print(f"posture KPIs: {cur.fetchone()[0]}")

# COMMAND ----------

# 3) ai_detection security_metrics — 6 months of traditional vs AI detection vs false-positive.
# Endpoint groups by YYYY-MM and emits 3 series per month.
ai_rows = []
# Last 6 calendar months including current month
import calendar
today = date.today()
months = []
m = today.replace(day=1)
for _ in range(6):
    months.append(m)
    # step back one month
    if m.month == 1: m = m.replace(year=m.year - 1, month=12)
    else: m = m.replace(month=m.month - 1)
months.reverse()  # chronological

base_t, base_ai, base_fp = 62, 78, 8
for i, mdate in enumerate(months):
    t  = base_t  + i * 1.5
    ai = base_ai + i * 2.0
    fp = max(2.0, base_fp - i * 0.8)
    ai_rows.append((f"aidet-{mdate.isoformat()}-trad", mdate, 'traditional_detection', round(t, 1), 'ai_detection'))
    ai_rows.append((f"aidet-{mdate.isoformat()}-ai",   mdate, 'ai_detection',         round(ai, 1), 'ai_detection'))
    ai_rows.append((f"aidet-{mdate.isoformat()}-fp",   mdate, 'false_positive',       round(fp, 1), 'ai_detection'))

with conn.cursor() as cur:
    # Clean existing ai_detection rows to keep this idempotent
    cur.execute(f"DELETE FROM {SCHEMA}.security_metrics WHERE category='ai_detection'")
    for r in ai_rows:
        cur.execute(f"""
            INSERT INTO {SCHEMA}.security_metrics (id, metric_date, metric_name, metric_value, category, created_at)
            VALUES (%s,%s,%s,%s,%s,%s)
            ON CONFLICT (id) DO NOTHING
        """, (*r, now))
    cur.execute(f"SELECT COUNT(*) FROM {SCHEMA}.security_metrics WHERE category='ai_detection'")
    print(f"ai_detection security_metrics: {cur.fetchone()[0]} ({len(months)} months x 3 series)")

# COMMAND ----------

# Grant fresh GRANT in case the new rows landed before any default-privilege took effect.
SP = "266f633e-edfc-4326-8d82-e2ac85e1f374"
with conn.cursor() as cur:
    cur.execute(f'GRANT SELECT ON ALL TABLES IN SCHEMA {SCHEMA} TO "{SP}"')
print(f"Re-granted SELECT to app SP {SP}")

conn.close()
print("\nDashboard gaps filled.")
