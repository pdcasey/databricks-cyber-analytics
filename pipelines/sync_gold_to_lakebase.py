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

spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.threat_actors AS target
USING (
    SELECT
        id,
        name,
        aliases,
        threat_level,
        origin,
        motivation,
        first_seen,
        last_seen,
        active,
        ttps,
        targets,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY name ORDER BY _processed_at DESC) as rn
        FROM (
            SELECT id, name, aliases, threat_level, origin, motivation, first_seen, last_seen,
                   active, ttps, targets, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_threat_actors_staging
            UNION ALL
            SELECT id, name, aliases, threat_level, origin, motivation, first_seen, last_seen,
                   active, ttps, targets, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_threat_actors_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.name = source.name
WHEN MATCHED THEN
    UPDATE SET
        aliases = source.aliases,
        threat_level = source.threat_level,
        last_seen = source.last_seen,
        active = source.active,
        ttps = source.ttps,
        targets = source.targets,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, name, aliases, threat_level, origin, motivation, first_seen, last_seen,
            active, ttps, targets, created_at, updated_at)
    VALUES (source.id, source.name, source.aliases, source.threat_level, source.origin,
            source.motivation, source.first_seen, source.last_seen, source.active,
            source.ttps, source.targets, source.created_at, source.updated_at)
""")
print("Threat actors synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Data Sources

# COMMAND ----------

spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.data_sources AS target
USING (
    SELECT
        id,
        name,
        source_type,
        status,
        events_per_day,
        last_event,
        data_quality,
        latency_ms,
        format,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY name ORDER BY _processed_at DESC) as rn
        FROM (
            SELECT id, name, source_type, status, events_per_day, last_event, data_quality,
                   latency_ms, format, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_data_sources_staging
            UNION ALL
            SELECT id, name, source_type, status, events_per_day, last_event, data_quality,
                   latency_ms, format, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_data_sources_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.name = source.name
WHEN MATCHED THEN
    UPDATE SET
        status = source.status,
        events_per_day = source.events_per_day,
        last_event = source.last_event,
        data_quality = source.data_quality,
        latency_ms = source.latency_ms,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, name, source_type, status, events_per_day, last_event, data_quality,
            latency_ms, format, created_at, updated_at)
    VALUES (source.id, source.name, source.source_type, source.status, source.events_per_day,
            source.last_event, source.data_quality, source.latency_ms, source.format,
            source.created_at, source.updated_at)
""")
print("Data sources synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync KPIs

# COMMAND ----------

spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.kpis AS target
USING (
    SELECT
        id,
        name,
        current_value,
        target_value,
        trend,
        unit,
        category,
        period,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY name, period ORDER BY _processed_at DESC) as rn
        FROM (
            SELECT id, name, current_value, target_value, trend, unit, category, period,
                   created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_kpis_staging
            UNION ALL
            SELECT id, name, current_value, target_value, trend, unit, category, period,
                   created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_kpis_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.name = source.name AND target.period = source.period
WHEN MATCHED THEN
    UPDATE SET
        current_value = source.current_value,
        target_value = source.target_value,
        trend = source.trend,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, name, current_value, target_value, trend, unit, category, period, created_at, updated_at)
    VALUES (source.id, source.name, source.current_value, source.target_value, source.trend,
            source.unit, source.category, source.period, source.created_at, source.updated_at)
""")
print("KPIs synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Intelligence Feeds

# COMMAND ----------

spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.intelligence_feeds AS target
USING (
    SELECT
        id,
        name,
        feed_type,
        provider,
        status,
        last_update,
        indicators_count,
        confidence,
        refresh_rate,
        format,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY name ORDER BY _processed_at DESC) as rn
        FROM (
            SELECT id, name, feed_type, provider, status, last_update, indicators_count,
                   confidence, refresh_rate, format, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_intelligence_feeds_staging
            UNION ALL
            SELECT id, name, feed_type, provider, status, last_update, indicators_count,
                   confidence, refresh_rate, format, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_intelligence_feeds_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.name = source.name
WHEN MATCHED THEN
    UPDATE SET
        status = source.status,
        last_update = source.last_update,
        indicators_count = source.indicators_count,
        confidence = source.confidence,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, name, feed_type, provider, status, last_update, indicators_count,
            confidence, refresh_rate, format, created_at, updated_at)
    VALUES (source.id, source.name, source.feed_type, source.provider, source.status,
            source.last_update, source.indicators_count, source.confidence, source.refresh_rate,
            source.format, source.created_at, source.updated_at)
""")
print("Intelligence feeds synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Threat Hunting

# COMMAND ----------

spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.threat_hunting AS target
USING (
    SELECT
        id,
        hunt_name,
        hypothesis,
        data_sources,
        techniques,
        status,
        findings,
        created_by,
        start_time,
        end_time,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY hunt_name ORDER BY _processed_at DESC) as rn
        FROM (
            SELECT id, hunt_name, hypothesis, data_sources, techniques, status, findings,
                   created_by, start_time, end_time, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_threat_hunting_staging
            UNION ALL
            SELECT id, hunt_name, hypothesis, data_sources, techniques, status, findings,
                   created_by, start_time, end_time, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_threat_hunting_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.hunt_name = source.hunt_name
WHEN MATCHED THEN
    UPDATE SET
        status = source.status,
        findings = source.findings,
        end_time = source.end_time,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, hunt_name, hypothesis, data_sources, techniques, status, findings,
            created_by, start_time, end_time, created_at, updated_at)
    VALUES (source.id, source.hunt_name, source.hypothesis, source.data_sources, source.techniques,
            source.status, source.findings, source.created_by, source.start_time, source.end_time,
            source.created_at, source.updated_at)
""")
print("Threat hunting synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Network Segments

# COMMAND ----------

spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.network_segments AS target
USING (
    SELECT
        id,
        segment_name,
        cidr,
        vlan,
        zone,
        asset_count,
        risk_score,
        traffic_volume,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY segment_name ORDER BY _processed_at DESC) as rn
        FROM (
            SELECT id, segment_name, cidr, vlan, zone, asset_count, risk_score, traffic_volume,
                   created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_network_segments_staging
            UNION ALL
            SELECT id, segment_name, cidr, vlan, zone, asset_count, risk_score, traffic_volume,
                   created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_network_segments_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.segment_name = source.segment_name
WHEN MATCHED THEN
    UPDATE SET
        asset_count = source.asset_count,
        risk_score = source.risk_score,
        traffic_volume = source.traffic_volume,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, segment_name, cidr, vlan, zone, asset_count, risk_score, traffic_volume, created_at, updated_at)
    VALUES (source.id, source.segment_name, source.cidr, source.vlan, source.zone,
            source.asset_count, source.risk_score, source.traffic_volume, source.created_at, source.updated_at)
""")
print("Network segments synced successfully")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Sync Risk Profile

# COMMAND ----------

spark.sql(f"""
MERGE INTO {CATALOG}.{SCHEMA}.risk_profile AS target
USING (
    SELECT
        id,
        profile_date,
        overall_score,
        vulnerability_score,
        threat_score,
        compliance_score,
        factors,
        recommendations,
        created_at,
        CURRENT_TIMESTAMP() AS updated_at
    FROM (
        SELECT *,
            ROW_NUMBER() OVER (PARTITION BY profile_date ORDER BY _processed_at DESC) as rn
        FROM (
            SELECT id, profile_date, overall_score, vulnerability_score, threat_score,
                   compliance_score, factors, recommendations, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_standards_risk_profile_staging
            UNION ALL
            SELECT id, profile_date, overall_score, vulnerability_score, threat_score,
                   compliance_score, factors, recommendations, created_at, _processed_at
            FROM {CATALOG}.{SCHEMA}.gold_vendor_risk_profile_staging
        ) merged
    )
    WHERE rn = 1
) AS source
ON target.profile_date = source.profile_date
WHEN MATCHED THEN
    UPDATE SET
        overall_score = source.overall_score,
        vulnerability_score = source.vulnerability_score,
        threat_score = source.threat_score,
        compliance_score = source.compliance_score,
        factors = source.factors,
        recommendations = source.recommendations,
        updated_at = source.updated_at
WHEN NOT MATCHED THEN
    INSERT (id, profile_date, overall_score, vulnerability_score, threat_score, compliance_score,
            factors, recommendations, created_at, updated_at)
    VALUES (source.id, source.profile_date, source.overall_score, source.vulnerability_score,
            source.threat_score, source.compliance_score, source.factors, source.recommendations,
            source.created_at, source.updated_at)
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
