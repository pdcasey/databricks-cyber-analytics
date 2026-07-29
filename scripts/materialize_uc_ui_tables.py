# Databricks notebook source
# MAGIC %md
# MAGIC # Materialize UC UI tables from gold staging
# MAGIC
# MAGIC Mosaic AI agents (`agents/01-03`) query UC tables via SQL Functions, e.g.
# MAGIC `ice_cyber.cyberanalytics.alerts`. The gold pipeline only produces
# MAGIC `gold_*_staging` tables, so we create the UI tables here from those
# MAGIC stagings. The Volt Typhoon scenario rows (which live in Lakebase Postgres
# MAGIC only) are mirrored into UC too so agents can reason about them.

# COMMAND ----------

CATALOG = "ice_cyber"
SCHEMA = "cyberanalytics"

# COMMAND ----------

# 1. alerts
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.alerts")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.alerts AS
SELECT id, alert_type, urgency, message, source, event_time, status, created_at,
       current_timestamp() AS updated_at
FROM (
    SELECT CAST(ABS(HASH(id)) AS BIGINT) AS id, alert_type, urgency, message, source, event_time, status, created_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_alerts_staging
    UNION ALL
    SELECT CAST(ABS(HASH(id)) AS BIGINT) AS id, alert_type, urgency, message, source, event_time, status, created_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_alerts_staging
)
""")
n = spark.sql(f"SELECT COUNT(*) FROM {CATALOG}.{SCHEMA}.alerts").collect()[0][0]
print(f"alerts: {n} rows")

# COMMAND ----------

# 2. notable_events
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.notable_events")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.notable_events AS
SELECT CAST(ABS(HASH(id)) AS BIGINT) AS id, event_time, urgency, status, owner, title,
       source, destination, security_domain, event_count, created_at,
       current_timestamp() AS updated_at
FROM (
    SELECT id, event_time, urgency, status, owner, title, source, destination,
           security_domain, event_count, created_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_notable_events_staging
    UNION ALL
    SELECT id, event_time, urgency, status, owner, title, source, destination,
           security_domain, event_count, created_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_notable_events_staging
)
""")
n = spark.sql(f"SELECT COUNT(*) FROM {CATALOG}.{SCHEMA}.notable_events").collect()[0][0]
print(f"notable_events: {n} rows")

# COMMAND ----------

# 3. investigations — no UC source; seed the Volt Typhoon scenario row
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.investigations")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.investigations (
    id STRING,
    title STRING,
    status STRING,
    priority STRING,
    lead STRING,
    created_date DATE,
    updated_date DATE,
    events_count INT,
    progress INT,
    description STRING,
    tags ARRAY<STRING>,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
) USING DELTA
""")
spark.sql(f"""
INSERT INTO {CATALOG}.{SCHEMA}.investigations VALUES
('inv-vt-1',
 'DOE-CISA Joint Investigation: Volt Typhoon Activity in ERCOT Grid',
 'in_progress', 'Critical', 'Alice Chen',
 current_date() - INTERVAL 1 DAY, current_date(),
 342, 30,
 'Joint DOE-CISA investigation following CISA Advisory AA24-038A. Active C2 beaconing and data staging observed.',
 ARRAY('Volt Typhoon', 'ICS', 'ERCOT', 'CISA-AA24-038A'),
 current_timestamp(), current_timestamp())
""")
n = spark.sql(f"SELECT COUNT(*) FROM {CATALOG}.{SCHEMA}.investigations").collect()[0][0]
print(f"investigations: {n} rows")

# COMMAND ----------

# 4. iocs (used by threat_intelligence_agent)
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.iocs")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.iocs AS
SELECT CAST(id AS STRING) AS id, ioc_type, value, threat_level, confidence, source,
       first_seen, last_seen, tags, hits, created_at, current_timestamp() AS updated_at
FROM (
    SELECT CAST(id AS STRING) AS id, ioc_type, value, threat_level, confidence, source,
           first_seen, last_seen, CAST(tags AS STRING) AS tags, hits, created_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_iocs_staging
    UNION ALL
    SELECT id, ioc_type, value, threat_level, confidence, source,
           first_seen, last_seen, to_json(tags) AS tags, hits, created_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_iocs_staging
)
""")
n = spark.sql(f"SELECT COUNT(*) FROM {CATALOG}.{SCHEMA}.iocs").collect()[0][0]
print(f"iocs: {n} rows")

# COMMAND ----------

# 5. threat_actors
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.threat_actors")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.threat_actors AS
SELECT CAST(id AS STRING) AS id, name, origin, CAST('' AS STRING) AS motivation,
       target_sectors, techniques, active AS is_active, threat_level,
       last_activity, created_at, updated_at
FROM (
    SELECT CAST(id AS STRING) AS id, name, origin, threat_level, active,
           CAST(techniques AS STRING) AS techniques,
           CAST(target_sectors AS STRING) AS target_sectors,
           last_activity, created_at, updated_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_threat_actors_staging
    UNION ALL
    SELECT id, name, origin, threat_level, active,
           to_json(techniques) AS techniques,
           to_json(target_sectors) AS target_sectors,
           last_activity, created_at, updated_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_threat_actors_staging
)
""")
n = spark.sql(f"SELECT COUNT(*) FROM {CATALOG}.{SCHEMA}.threat_actors").collect()[0][0]
print(f"threat_actors: {n} rows")

# COMMAND ----------

# 6. intelligence_feeds (used by threat_intelligence_agent)
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.intelligence_feeds")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.intelligence_feeds AS
SELECT CAST(id AS STRING) AS id, name, status, last_updated AS last_sync,
       CAST(indicator_count AS INT) AS indicator_count, created_at, updated_at
FROM (
    SELECT CAST(id AS STRING) AS id, name, status, last_updated, indicator_count, created_at, updated_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_intelligence_feeds_staging
    UNION ALL
    SELECT id, name, status, last_updated, indicator_count, created_at, updated_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_intelligence_feeds_staging
)
""")
n = spark.sql(f"SELECT COUNT(*) FROM {CATALOG}.{SCHEMA}.intelligence_feeds").collect()[0][0]
print(f"intelligence_feeds: {n} rows")

# COMMAND ----------

# 7. security_metrics (used by compliance_metrics_agent)
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.security_metrics")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.security_metrics AS
SELECT id, metric_date, metric_name, metric_value, category, created_at
FROM (
    SELECT id, metric_date, metric_name, metric_value, category, created_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_security_metrics_staging
    UNION ALL
    SELECT id, metric_date, metric_name, metric_value, category, created_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_security_metrics_staging
)
""")
n = spark.sql(f"SELECT COUNT(*) FROM {CATALOG}.{SCHEMA}.security_metrics").collect()[0][0]
print(f"security_metrics: {n} rows")

# COMMAND ----------

# 8. data_sources, kpis, threat_hunting, network_segments, risk_profile —
# unused by the deployed security_operations agent but the *_agents may reference them.
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.kpis")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.kpis AS
SELECT CAST(id AS STRING) AS id, name AS title, CAST(value AS STRING) AS value,
       '' AS change,
       CONCAT('Target: ', CAST(target AS STRING), ' ', COALESCE(unit, '')) AS description,
       '#3B82F6' AS color, category, created_at, updated_at
FROM (
    SELECT CAST(id AS STRING) AS id, name, value, target, unit, category, created_at, updated_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_kpis_staging
    UNION ALL
    SELECT id, name, value, target, unit, category, created_at, updated_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_kpis_staging
)
""")
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.threat_hunting")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.threat_hunting AS
SELECT category, CAST(detected AS INT) AS detected, CAST(investigated AS INT) AS investigated,
       CAST(resolved AS INT) AS resolved, created_at, updated_at
FROM (
    SELECT category, detected, investigated, resolved, created_at, updated_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_threat_hunting_staging
    UNION ALL
    SELECT category, detected, investigated, resolved, created_at, updated_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_threat_hunting_staging
)
""")
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.network_segments")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.network_segments AS
SELECT name, risk, compliance, traffic, created_at, updated_at
FROM {CATALOG}.{SCHEMA}.gold_standards_network_segments_staging
UNION ALL
SELECT name, risk, compliance, traffic, created_at, updated_at
FROM {CATALOG}.{SCHEMA}.gold_vendor_network_segments_staging
""")
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.risk_profile")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.risk_profile AS
SELECT subject, CAST(score AS INT) AS score, CAST(fullMark AS INT) AS fullMark, created_at, updated_at
FROM {CATALOG}.{SCHEMA}.gold_standards_risk_profile_staging
UNION ALL
SELECT subject, CAST(score AS INT) AS score, CAST(fullMark AS INT) AS fullMark, created_at, updated_at
FROM {CATALOG}.{SCHEMA}.gold_vendor_risk_profile_staging
""")
spark.sql(f"DROP TABLE IF EXISTS {CATALOG}.{SCHEMA}.data_sources")
spark.sql(f"""
CREATE TABLE {CATALOG}.{SCHEMA}.data_sources AS
SELECT CAST(id AS STRING) AS id, name, type AS category, status,
       CAST(events_per_day AS DOUBLE) / 1e9 AS volume_tb_per_day,
       CAST(0 AS INT) AS latency_seconds, '#3B82F6' AS color, created_at, updated_at
FROM (
    SELECT CAST(id AS STRING) AS id, name, type, status, events_per_day, created_at, updated_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_data_sources_staging
    UNION ALL
    SELECT id, name, type, status, events_per_day, created_at, updated_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_data_sources_staging
)
""")
print("All UC UI tables materialized.")
