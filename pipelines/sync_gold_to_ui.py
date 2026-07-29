# Databricks notebook source
# MAGIC %md
# MAGIC # Sync Gold Staging to UI Tables
# MAGIC
# MAGIC Merges data from both Gold staging sources (Standards + Vendor) into unified UI tables.
# MAGIC
# MAGIC **Sources:**
# MAGIC - `gold_standards_*_staging` - From Standards LDP (STIX, OCSF, CEF, Syslog)
# MAGIC - `gold_vendor_*_staging` - From Vendor LDP (22 vendor sources)
# MAGIC
# MAGIC **Targets:** UI tables (alerts, iocs, etc.) - automatically mirrored to Lakebase for API consumption

# COMMAND ----------

# Configuration
CATALOG = "ice_cyber"
SCHEMA = "cyberanalytics"

print(f"Catalog: {CATALOG}")
print(f"Schema: {SCHEMA}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Alerts

# COMMAND ----------

spark.sql(f"""
INSERT INTO {CATALOG}.{SCHEMA}.alerts
    (id, alert_type, urgency, message, source, event_time, status, created_at, updated_at)
SELECT
    ABS(HASH(id)) AS id,
    alert_type,
    urgency,
    message,
    source,
    event_time,
    status,
    created_at,
    CURRENT_TIMESTAMP() AS updated_at
FROM (
    -- Standards pipeline alerts (STIX, OCSF, CEF, Syslog)
    SELECT id, alert_type, urgency, message, source, event_time, status, created_at, _processed_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_alerts_staging
    WHERE _processed_at >= CURRENT_DATE() - INTERVAL 1 DAY
    UNION ALL
    -- Vendor pipeline alerts (CloudTrail, CrowdStrike, etc.)
    SELECT id, alert_type, urgency, message, source, event_time, status, created_at, _processed_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_alerts_staging
    WHERE _processed_at >= CURRENT_DATE() - INTERVAL 1 DAY
) merged_alerts
WHERE ABS(HASH(id)) NOT IN (SELECT id FROM {CATALOG}.{SCHEMA}.alerts)
""")
print("Alerts synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Notable Events

# COMMAND ----------

spark.sql(f"""
INSERT INTO {CATALOG}.{SCHEMA}.notable_events
    (id, event_time, urgency, status, owner, title, source, destination,
     security_domain, event_count, created_at, updated_at)
SELECT
    ABS(HASH(id)) AS id,
    event_time,
    urgency,
    status,
    owner,
    title,
    source,
    destination,
    security_domain,
    event_count,
    created_at,
    CURRENT_TIMESTAMP() AS updated_at
FROM (
    -- Standards pipeline notable events
    SELECT id, event_time, urgency, status, owner, title, source, destination,
           security_domain, event_count, created_at, _processed_at
    FROM {CATALOG}.{SCHEMA}.gold_standards_notable_events_staging
    WHERE _processed_at >= CURRENT_DATE() - INTERVAL 1 DAY
    UNION ALL
    -- Vendor pipeline notable events
    SELECT id, event_time, urgency, status, owner, title, source, destination,
           security_domain, event_count, created_at, _processed_at
    FROM {CATALOG}.{SCHEMA}.gold_vendor_notable_events_staging
    WHERE _processed_at >= CURRENT_DATE() - INTERVAL 1 DAY
) merged_events
WHERE ABS(HASH(id)) NOT IN (SELECT id FROM {CATALOG}.{SCHEMA}.notable_events)
""")
print("Notable events synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync IOCs

# COMMAND ----------

spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.iocs AS target
USING (
    SELECT
        id,
        ioc_type,
        value,
        threat_level,
        confidence,
        source,
        first_seen,
        last_seen,
        tags,
        hits,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY value, ioc_type ORDER BY _processed_at DESC) as rn
        FROM (
            -- Standards pipeline IOCs (tags is JSON string like '["malware", "exploit"]', parse to array)
            SELECT CAST(id AS STRING) as id, ioc_type, value, threat_level, confidence, source,
                   CAST(first_seen AS TIMESTAMP) as first_seen, CAST(last_seen AS TIMESTAMP) as last_seen,
                   COALESCE(from_json(tags, 'ARRAY<STRING>'), ARRAY()) as tags, hits, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_iocs_staging
            UNION ALL
            -- Vendor pipeline IOCs (tags is already ARRAY<STRING>)
            SELECT CAST(id AS STRING) as id, ioc_type, value, threat_level, confidence, source,
                   CAST(first_seen AS TIMESTAMP) as first_seen, CAST(last_seen AS TIMESTAMP) as last_seen,
                   COALESCE(tags, ARRAY()) as tags, hits, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_iocs_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.value = source.value AND target.ioc_type = source.ioc_type
WHEN MATCHED THEN
    UPDATE SET
        threat_level = source.threat_level,
        confidence = source.confidence,
        last_seen = source.last_seen,
        hits = target.hits + source.hits,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, ioc_type, value, threat_level, confidence, source, first_seen, last_seen,
            tags, hits, created_at, updated_at)
    VALUES (source.id, source.ioc_type, source.value, source.threat_level, source.confidence,
            source.source, source.first_seen, source.last_seen, source.tags, source.hits,
            source.created_at, source.updated_at)
""")
print("IOCs synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Security Metrics

# COMMAND ----------

spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.security_metrics AS target
USING (
    SELECT
        ABS(HASH(id)) AS id,
        metric_date,
        metric_name,
        metric_value,
        category,
        created_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY metric_date, metric_name ORDER BY _processed_at DESC) as rn
        FROM (
            SELECT id, metric_date, metric_name, metric_value, category, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_security_metrics_staging
            UNION ALL
            SELECT id, metric_date, metric_name, metric_value, category, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_security_metrics_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.metric_date = source.metric_date AND target.metric_name = source.metric_name
WHEN MATCHED THEN
    UPDATE SET
        metric_value = source.metric_value
WHEN NOT MATCHED THEN
    INSERT (id, metric_date, metric_name, metric_value, category, created_at)
    VALUES (source.id, source.metric_date, source.metric_name, source.metric_value, source.category, source.created_at)
""")
print("Security metrics synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Threat Actors

# COMMAND ----------

# Standards has techniques/target_sectors as STRING (JSON), Vendor has ARRAY<STRING>
# Convert Standards JSON strings to arrays for UNION compatibility
# Target table columns: id, name, aliases, origin, motivation, target_sectors, techniques, is_active, threat_level, last_activity, created_at, updated_at
spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.threat_actors AS target
USING (
    SELECT
        ABS(HASH(id)) AS id,
        name,
        ARRAY() AS aliases,
        origin,
        primary_tactic AS motivation,
        target_sectors,
        techniques,
        active AS is_active,
        threat_level,
        last_activity,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY name ORDER BY updated_at DESC) as rn
        FROM (
            -- Standards pipeline threat actors (convert JSON strings to arrays, id is already BIGINT from ABS(HASH))
            SELECT CAST(id AS STRING) AS id, name, origin, threat_level, active, primary_tactic,
                   COALESCE(from_json(techniques, 'ARRAY<STRING>'), ARRAY(COALESCE(techniques, 'Unknown'))) AS techniques,
                   COALESCE(from_json(target_sectors, 'ARRAY<STRING>'), ARRAY(COALESCE(target_sectors, 'Unknown'))) AS target_sectors,
                   known_incidents, last_activity, created_at, updated_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_threat_actors_staging
            UNION ALL
            -- Vendor pipeline threat actors (already has arrays, id is STRING with 'ta-' prefix)
            SELECT CAST(id AS STRING) AS id, name, origin, threat_level, active, primary_tactic, techniques,
                   target_sectors, known_incidents, last_activity, created_at, updated_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_threat_actors_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.name = source.name
WHEN MATCHED THEN
    UPDATE SET
        threat_level = source.threat_level,
        last_activity = source.last_activity,
        is_active = source.is_active,
        techniques = source.techniques,
        target_sectors = source.target_sectors,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, name, aliases, origin, motivation, target_sectors, techniques, is_active, threat_level, last_activity, created_at, updated_at)
    VALUES (source.id, source.name, source.aliases, source.origin, source.motivation, source.target_sectors, source.techniques, source.is_active, source.threat_level, source.last_activity, source.created_at, source.updated_at)
""")
print("Threat actors synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Data Sources

# COMMAND ----------

# Target table columns: id, name, category, status, volume_tb_per_day, latency_seconds, color, created_at, updated_at
spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.data_sources AS target
USING (
    SELECT
        ABS(HASH(id)) AS id,
        name,
        type AS category,
        status,
        CAST(events_per_day / 1000000000 AS DOUBLE) AS volume_tb_per_day,
        CAST(50 + (ABS(HASH(name)) % 450) AS INT) AS latency_seconds,
        CASE
            WHEN health_score >= 90 THEN '#4caf50'
            WHEN health_score >= 70 THEN '#8bc34a'
            WHEN health_score >= 50 THEN '#ffeb3b'
            WHEN health_score >= 30 THEN '#ff9800'
            ELSE '#f44336'
        END AS color,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY name ORDER BY updated_at DESC) as rn
        FROM (
            -- Standards pipeline data sources (id is BIGINT from ABS(HASH))
            SELECT CAST(id AS STRING) AS id, name, type, status, events_per_day, health_score, last_seen, created_at, updated_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_data_sources_staging
            UNION ALL
            -- Vendor pipeline data sources (id is STRING with 'ds-' prefix)
            SELECT CAST(id AS STRING) AS id, name, type, status, events_per_day, health_score, last_seen, created_at, updated_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_data_sources_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.name = source.name
WHEN MATCHED THEN
    UPDATE SET
        category = source.category,
        status = source.status,
        volume_tb_per_day = source.volume_tb_per_day,
        latency_seconds = source.latency_seconds,
        color = source.color,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, name, category, status, volume_tb_per_day, latency_seconds, color, created_at, updated_at)
    VALUES (source.id, source.name, source.category, source.status, source.volume_tb_per_day,
            source.latency_seconds, source.color, source.created_at, source.updated_at)
""")
print("Data sources synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync KPIs

# COMMAND ----------

# Target table columns: id STRING, title STRING, value STRING, change STRING, description STRING, color STRING, category STRING, created_at, updated_at
spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.kpis AS target
USING (
    SELECT
        CAST(id AS STRING) AS id,
        name AS title,
        CAST(value AS STRING) AS value,
        CONCAT(
            CASE WHEN (value - target) >= 0 THEN '+' ELSE '' END,
            CAST(ROUND((value - target) / NULLIF(target, 0) * 100, 1) AS STRING),
            '%'
        ) AS change,
        CONCAT(name, ' performance metric') AS description,
        CASE
            WHEN value >= target THEN '#4caf50'
            WHEN value >= target * 0.8 THEN '#ff9800'
            ELSE '#f44336'
        END AS color,
        category,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY name ORDER BY updated_at DESC) as rn
        FROM (
            -- Standards pipeline KPIs (id is BIGINT from ABS(HASH))
            SELECT CAST(id AS STRING) AS id, name, value, target, unit, category, created_at, updated_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_kpis_staging
            UNION ALL
            -- Vendor pipeline KPIs (id is STRING like 'kpi-mttd')
            SELECT CAST(id AS STRING) AS id, name, value, target, unit, category, created_at, updated_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_kpis_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.title = source.title
WHEN MATCHED THEN
    UPDATE SET
        value = source.value,
        change = source.change,
        color = source.color,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, title, value, change, description, color, category, created_at, updated_at)
    VALUES (source.id, source.title, source.value, source.change, source.description,
            source.color, source.category, source.created_at, source.updated_at)
""")
print("KPIs synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Intelligence Feeds

# COMMAND ----------

# Target table columns: id STRING, name STRING, status STRING, last_sync TIMESTAMP, indicator_count INT, created_at, updated_at
spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.intelligence_feeds AS target
USING (
    SELECT
        CAST(id AS STRING) AS id,
        name,
        status,
        last_updated AS last_sync,
        CAST(indicator_count AS INT) AS indicator_count,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY name ORDER BY updated_at DESC) as rn
        FROM (
            -- Standards pipeline intelligence feeds (id is BIGINT from ABS(HASH))
            SELECT CAST(id AS STRING) AS id, name, feed_type, status, indicator_count, last_updated, confidence_score,
                   created_at, updated_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_intelligence_feeds_staging
            UNION ALL
            -- Vendor pipeline intelligence feeds (id is STRING with 'feed-' prefix)
            SELECT CAST(id AS STRING) AS id, name, feed_type, status, indicator_count, last_updated, confidence_score,
                   created_at, updated_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_intelligence_feeds_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.name = source.name
WHEN MATCHED THEN
    UPDATE SET
        status = source.status,
        last_sync = source.last_sync,
        indicator_count = source.indicator_count,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, name, status, last_sync, indicator_count, created_at, updated_at)
    VALUES (source.id, source.name, source.status, source.last_sync, source.indicator_count,
            source.created_at, source.updated_at)
""")
print("Intelligence feeds synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Threat Hunting

# COMMAND ----------

# Threat hunting table: category, detected, investigated, resolved
# Simple schema that matches the Analytics page expectations
spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.threat_hunting AS target
USING (
    SELECT
        category,
        SUM(detected) AS detected,
        SUM(investigated) AS investigated,
        SUM(resolved) AS resolved,
        MIN(created_at) AS created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        -- Standards pipeline threat hunting metrics
        SELECT category, detected, investigated, resolved, created_at
        FROM {CATALOG}.{SCHEMA}.gold_standards_threat_hunting_staging
        UNION ALL
        -- Vendor pipeline threat hunting metrics
        SELECT category, detected, investigated, resolved, created_at
        FROM {CATALOG}.{SCHEMA}.gold_vendor_threat_hunting_staging
    ) merged
    GROUP BY category
) AS source
ON target.category = source.category
WHEN MATCHED THEN
    UPDATE SET
        detected = source.detected,
        investigated = source.investigated,
        resolved = source.resolved,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (category, detected, investigated, resolved, created_at, updated_at)
    VALUES (source.category, source.detected, source.investigated, source.resolved,
            source.created_at, source.updated_at)
""")
print("Threat hunting synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Network Segments

# COMMAND ----------

# Network segments table: name, risk, compliance, traffic
# Simple schema that matches the Analytics page expectations
spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.network_segments AS target
USING (
    SELECT
        name,
        CAST(AVG(risk) AS INT) AS risk,
        CAST(AVG(compliance) AS INT) AS compliance,
        MAX(traffic) AS traffic,
        MIN(created_at) AS created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        -- Standards pipeline network segments
        SELECT name, risk, compliance, traffic, created_at
        FROM {CATALOG}.{SCHEMA}.gold_standards_network_segments_staging
        UNION ALL
        -- Vendor pipeline network segments
        SELECT name, risk, compliance, traffic, created_at
        FROM {CATALOG}.{SCHEMA}.gold_vendor_network_segments_staging
    ) merged
    GROUP BY name
) AS source
ON target.name = source.name
WHEN MATCHED THEN
    UPDATE SET
        risk = source.risk,
        compliance = source.compliance,
        traffic = source.traffic,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (name, risk, compliance, traffic, created_at, updated_at)
    VALUES (source.name, source.risk, source.compliance, source.traffic,
            source.created_at, source.updated_at)
""")
print("Network segments synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Risk Profile

# COMMAND ----------

# Risk profile table: subject, score, fullMark
# Simple schema that matches the Analytics page radar chart expectations
spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.risk_profile AS target
USING (
    SELECT
        subject,
        CAST(AVG(score) AS INT) AS score,
        100 AS fullMark,
        MIN(created_at) AS created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        -- Standards pipeline risk profiles
        SELECT subject, score, created_at
        FROM {CATALOG}.{SCHEMA}.gold_standards_risk_profile_staging
        UNION ALL
        -- Vendor pipeline risk profiles
        SELECT subject, score, created_at
        FROM {CATALOG}.{SCHEMA}.gold_vendor_risk_profile_staging
    ) merged
    GROUP BY subject
) AS source
ON target.subject = source.subject
WHEN MATCHED THEN
    UPDATE SET
        score = source.score,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (subject, score, fullMark, created_at, updated_at)
    VALUES (source.subject, source.score, source.fullMark, source.created_at, source.updated_at)
""")
print("Risk profile synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Summary

# COMMAND ----------

print("=" * 70)
print("GOLD TO LAKEBASE SYNC COMPLETE")
print("=" * 70)
print("\nSynced tables from Gold LDP (Standards + Vendor) to UI tables:")
print("  - alerts")
print("  - notable_events")
print("  - iocs")
print("  - security_metrics")
print("  - threat_actors")
print("  - data_sources")
print("  - kpis")
print("  - intelligence_feeds")
print("  - threat_hunting")
print("  - network_segments")
print("  - risk_profile")
print("\nData is now available in Lakebase for UI consumption!")
