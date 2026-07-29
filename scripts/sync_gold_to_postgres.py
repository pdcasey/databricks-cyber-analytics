# Databricks notebook source
# MAGIC %md
# MAGIC # Sync ice_cyber.cyberanalytics gold staging → <LAKEBASE_INSTANCE> Postgres
# MAGIC
# MAGIC Reads from UC gold staging tables (Lakeflow Declarative Pipeline output) and writes into
# MAGIC the Lakebase Postgres UI tables with schemas matching the FastAPI app's
# MAGIC SELECTs (`app/services/database.py`).
# MAGIC
# MAGIC Uses `INSERT ... ON CONFLICT DO NOTHING` so it never overwrites the
# MAGIC Volt Typhoon scenario rows seeded by `run_seed_volt_typhoon.py`.

# COMMAND ----------

# MAGIC %pip install psycopg[binary] databricks-sdk>=0.74.0 -q
# COMMAND ----------
# MAGIC %restart_python

# COMMAND ----------

import json
import uuid
import logging
import psycopg
from datetime import datetime
from databricks.sdk import WorkspaceClient

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
log = logging.getLogger(__name__)

LAKEBASE_INSTANCE = "<LAKEBASE_INSTANCE>"
LAKEBASE_HOST = "<LAKEBASE_HOST>"
LAKEBASE_DB = "databricks_postgres"
CATALOG = "ice_cyber"
UC_SCHEMA = "cyberanalytics"
PG_SCHEMA = "cyberanalytics"

w = WorkspaceClient()
user = w.current_user.me().user_name
cred = w.database.generate_database_credential(
    request_id=str(uuid.uuid4()), instance_names=[LAKEBASE_INSTANCE]
)
conn = psycopg.connect(
    host=LAKEBASE_HOST, port=5432, dbname=LAKEBASE_DB,
    user=user, password=cred.token, sslmode="require", autocommit=False,
)
log.info(f"Connected to {LAKEBASE_HOST} as {user}")

# COMMAND ----------

# Helper: collect a Spark DataFrame to driver and batch-insert into Postgres.
def fetch_gold(query: str):
    df = spark.sql(query)
    rows = df.collect()
    log.info(f"  fetched {len(rows)} rows")
    return rows

def batch_insert(table: str, columns: list, rows, on_conflict: str = "DO NOTHING", batch_size: int = 1000):
    if not rows:
        log.info(f"  {table}: nothing to insert")
        return
    placeholders = ",".join(["%s"] * len(columns))
    col_list = ",".join(f'"{c}"' for c in columns)
    sql = f'INSERT INTO {PG_SCHEMA}."{table}" ({col_list}) VALUES ({placeholders}) ON CONFLICT {on_conflict}'
    cur = conn.cursor()
    inserted = 0
    for i in range(0, len(rows), batch_size):
        batch = rows[i:i + batch_size]
        cur.executemany(sql, batch)
        inserted += cur.rowcount if cur.rowcount >= 0 else len(batch)
    conn.commit()
    cur.close()
    log.info(f"  {table}: insert sent, conflicts skipped")

# COMMAND ----------

# 1. alerts: gold *_alerts_staging → BIGINT id via ABS(HASH(id))
log.info("Syncing alerts...")
rows = fetch_gold(f"""
    SELECT ABS(HASH(id)) AS id,
           alert_type, urgency, message, source, event_time, status,
           created_at, CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT id, alert_type, urgency, message, source, event_time, status, created_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_alerts_staging
        UNION ALL
        SELECT id, alert_type, urgency, message, source, event_time, status, created_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_alerts_staging
    )
""")
batch_insert(
    "alerts",
    ["id", "alert_type", "urgency", "message", "source", "event_time", "status", "created_at", "updated_at"],
    [(r.id, r.alert_type, r.urgency, r.message, r.source, r.event_time, r.status, r.created_at, r.updated_at) for r in rows],
)

# COMMAND ----------

# 2. iocs: gold *_iocs_staging → VARCHAR id (cast). Standards stores tags as STRING,
# vendor as ARRAY<STRING>; normalize to JSON string via to_json on the vendor side.
log.info("Syncing IOCs...")
rows = fetch_gold(f"""
    SELECT CAST(id AS STRING) AS id,
           ioc_type, value, threat_level, confidence, source,
           DATE(first_seen) AS first_seen,
           DATE(last_seen)  AS last_seen,
           tags, hits, created_at, CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT CAST(id AS STRING) AS id, ioc_type, value, threat_level, confidence, source,
               first_seen, last_seen, CAST(tags AS STRING) AS tags, hits, created_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_iocs_staging
        UNION ALL
        SELECT id, ioc_type, value, threat_level, confidence, source,
               first_seen, last_seen, to_json(tags) AS tags, hits, created_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_iocs_staging
    )
""")
def coerce_tags(t):
    if t is None: return None
    if isinstance(t, str):
        try:
            json.loads(t)
            return t
        except Exception:
            return json.dumps([t])
    return json.dumps(list(t))
batch_insert(
    "iocs",
    ["id", "ioc_type", "value", "threat_level", "confidence", "source", "first_seen", "last_seen", "tags", "hits", "created_at", "updated_at"],
    [(r.id, r.ioc_type, r.value, r.threat_level, r.confidence, r.source, r.first_seen, r.last_seen, coerce_tags(r.tags), r.hits, r.created_at, r.updated_at) for r in rows],
)

# COMMAND ----------

# 3. notable_events: gold *_notable_events_staging → BIGINT id
log.info("Syncing notable events...")
rows = fetch_gold(f"""
    SELECT ABS(HASH(id)) AS id,
           event_time, urgency, status, owner, title, source, destination,
           security_domain, event_count, created_at,
           CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT id, event_time, urgency, status, owner, title, source, destination,
               security_domain, event_count, created_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_notable_events_staging
        UNION ALL
        SELECT id, event_time, urgency, status, owner, title, source, destination,
               security_domain, event_count, created_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_notable_events_staging
    )
""")
batch_insert(
    "notable_events",
    ["id", "event_time", "urgency", "status", "owner", "title", "source", "destination", "security_domain", "event_count", "created_at", "updated_at"],
    [(r.id, r.event_time, r.urgency, r.status, r.owner, r.title, r.source, r.destination, r.security_domain, r.event_count, r.created_at, r.updated_at) for r in rows],
)

# COMMAND ----------

# 4. threat_actors: schema mismatch — map gold (active, techniques, target_sectors)
# to Postgres (is_active, techniques, target_sectors); standards stores arrays
# as STRING and vendor as ARRAY<STRING>, normalize via to_json.
log.info("Syncing threat actors...")
rows = fetch_gold(f"""
    SELECT CAST(id AS STRING) AS id,
           name, origin,
           CAST('' AS STRING) AS motivation,
           target_sectors, techniques,
           active AS is_active,
           threat_level,
           DATE(last_activity) AS last_activity,
           created_at, updated_at
    FROM (
        SELECT CAST(id AS STRING) AS id, name, origin, threat_level, active,
               CAST(techniques AS STRING) AS techniques,
               CAST(target_sectors AS STRING) AS target_sectors,
               last_activity, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_threat_actors_staging
        UNION ALL
        SELECT id, name, origin, threat_level, active,
               to_json(techniques) AS techniques,
               to_json(target_sectors) AS target_sectors,
               last_activity, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_threat_actors_staging
    )
""")
def to_json_array(s):
    if s is None: return json.dumps([])
    if isinstance(s, str):
        try:
            v = json.loads(s)
            if isinstance(v, list): return json.dumps(v)
        except Exception:
            pass
        return json.dumps([p.strip() for p in s.split(",") if p.strip()])
    return json.dumps(list(s))
batch_insert(
    "threat_actors",
    ["id", "name", "aliases", "origin", "motivation", "target_sectors", "techniques", "is_active", "threat_level", "last_activity", "created_at", "updated_at"],
    [(r.id, r.name, json.dumps([]), r.origin, r.motivation, to_json_array(r.target_sectors), to_json_array(r.techniques), r.is_active, r.threat_level, r.last_activity, r.created_at, r.updated_at) for r in rows],
)

# COMMAND ----------

# 5. data_sources: gold has (type, events_per_day, health_score); Postgres expects
# (category, status, volume_tb_per_day, latency_seconds, color). Standards id is INT,
# vendor id is STRING; normalize.
log.info("Syncing data sources...")
rows = fetch_gold(f"""
    SELECT CAST(id AS STRING) AS id,
           name,
           type AS category,
           status,
           CAST(events_per_day AS DOUBLE) / 1e9 AS volume_tb_per_day,
           CAST(0 AS INT) AS latency_seconds,
           CAST('#3B82F6' AS STRING) AS color,
           created_at, updated_at
    FROM (
        SELECT CAST(id AS STRING) AS id, name, type, status, events_per_day, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_data_sources_staging
        UNION ALL
        SELECT id, name, type, status, events_per_day, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_data_sources_staging
    )
""")
batch_insert(
    "data_sources",
    ["id", "name", "category", "status", "volume_tb_per_day", "latency_seconds", "color", "created_at", "updated_at"],
    [(r.id, r.name, r.category, r.status, r.volume_tb_per_day, r.latency_seconds, r.color, r.created_at, r.updated_at) for r in rows],
)

# COMMAND ----------

# 6. security_metrics: schemas match
log.info("Syncing security metrics...")
rows = fetch_gold(f"""
    SELECT id, metric_date, metric_name, metric_value, category, created_at
    FROM (
        SELECT id, metric_date, metric_name, metric_value, category, created_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_security_metrics_staging
        UNION ALL
        SELECT id, metric_date, metric_name, metric_value, category, created_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_security_metrics_staging
    )
""")
batch_insert(
    "security_metrics",
    ["id", "metric_date", "metric_name", "metric_value", "category", "created_at"],
    [(r.id, r.metric_date, r.metric_name, r.metric_value, r.category, r.created_at) for r in rows],
)

# COMMAND ----------

# 7. intelligence_feeds: gold (feed_type, last_updated, confidence_score, categories);
# Postgres (status, last_sync, indicator_count). Standards id INT, vendor id STRING.
log.info("Syncing intelligence feeds...")
rows = fetch_gold(f"""
    SELECT CAST(id AS STRING) AS id,
           name, status,
           last_updated AS last_sync,
           CAST(indicator_count AS INT) AS indicator_count,
           created_at, updated_at
    FROM (
        SELECT CAST(id AS STRING) AS id, name, status, last_updated, indicator_count, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_intelligence_feeds_staging
        UNION ALL
        SELECT id, name, status, last_updated, indicator_count, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_intelligence_feeds_staging
    )
""")
batch_insert(
    "intelligence_feeds",
    ["id", "name", "status", "last_sync", "indicator_count", "created_at", "updated_at"],
    [(r.id, r.name, r.status, r.last_sync, r.indicator_count, r.created_at, r.updated_at) for r in rows],
)

# COMMAND ----------

# 8. kpis: gold (name, value DOUBLE, target, unit); Postgres (title, value VARCHAR, change,
# description, color). Standards id INT, vendor id STRING.
log.info("Syncing KPIs...")
rows = fetch_gold(f"""
    SELECT CAST(id AS STRING) AS id,
           name AS title,
           CAST(value AS STRING) AS value,
           '' AS change,
           CONCAT('Target: ', CAST(target AS STRING), ' ', COALESCE(unit, '')) AS description,
           '#3B82F6' AS color,
           category, created_at, updated_at
    FROM (
        SELECT CAST(id AS STRING) AS id, name, value, target, unit, category, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_kpis_staging
        UNION ALL
        SELECT id, name, value, target, unit, category, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_kpis_staging
    )
""")
batch_insert(
    "kpis",
    ["id", "title", "value", "change", "description", "color", "category", "created_at", "updated_at"],
    [(r.id, r.title, r.value, r.change, r.description, r.color, r.category, r.created_at, r.updated_at) for r in rows],
)

# COMMAND ----------

# 9-11. threat_hunting, network_segments, risk_profile: explicit columns to handle
# bigint-vs-int and _processed_at differences between standards and vendor tables.

log.info("Syncing threat_hunting...")
rows = fetch_gold(f"""
    SELECT category,
           CAST(detected AS INT) AS detected,
           CAST(investigated AS INT) AS investigated,
           CAST(resolved AS INT) AS resolved,
           created_at, updated_at
    FROM (
        SELECT category, detected, investigated, resolved, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_threat_hunting_staging
        UNION ALL
        SELECT category, detected, investigated, resolved, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_threat_hunting_staging
    )
""")
batch_insert(
    "threat_hunting",
    ["category", "detected", "investigated", "resolved", "created_at", "updated_at"],
    [(r.category, r.detected, r.investigated, r.resolved, r.created_at, r.updated_at) for r in rows],
)

log.info("Syncing network_segments...")
rows = fetch_gold(f"""
    SELECT name, risk, compliance, traffic, created_at, updated_at
    FROM (
        SELECT name, risk, compliance, traffic, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_network_segments_staging
        UNION ALL
        SELECT name, risk, compliance, traffic, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_network_segments_staging
    )
""")
batch_insert(
    "network_segments",
    ["name", "risk", "compliance", "traffic", "created_at", "updated_at"],
    [(r.name, r.risk, r.compliance, r.traffic, r.created_at, r.updated_at) for r in rows],
)

log.info("Syncing risk_profile...")
rows = fetch_gold(f"""
    SELECT subject,
           CAST(score AS INT) AS score,
           CAST(fullMark AS INT) AS fullMark,
           created_at, updated_at
    FROM (
        SELECT subject, score, fullMark, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_standards_risk_profile_staging
        UNION ALL
        SELECT subject, score, fullMark, created_at, updated_at
        FROM {CATALOG}.{UC_SCHEMA}.gold_vendor_risk_profile_staging
    )
""")
batch_insert(
    "risk_profile",
    ["subject", "score", "fullMark", "created_at", "updated_at"],
    [(r.subject, r.score, r.fullMark, r.created_at, r.updated_at) for r in rows],
)

# COMMAND ----------

# Row counts per UI table
with conn.cursor() as cur:
    for t in ["alerts", "iocs", "notable_events", "threat_actors", "data_sources",
              "security_metrics", "intelligence_feeds", "kpis", "threat_hunting",
              "network_segments", "risk_profile", "investigations"]:
        cur.execute(f'SELECT COUNT(*) FROM {PG_SCHEMA}."{t}"')
        n = cur.fetchone()[0]
        print(f"  {t:25s} {n:>8} rows")
conn.close()
print("\nGold → Postgres sync complete.")
