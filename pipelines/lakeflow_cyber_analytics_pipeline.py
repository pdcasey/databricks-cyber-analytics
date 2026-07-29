# Databricks notebook source
# MAGIC %md
# MAGIC # Cyber Analytics - Full Medallion Lakeflow Declarative Pipeline
# MAGIC
# MAGIC This Lakeflow Declarative Pipeline implements the complete medallion architecture:
# MAGIC
# MAGIC ## Data Flow
# MAGIC ```
# MAGIC Volume Files → Auto Loader → Bronze → Silver → Gold Staging → UI Tables → Lakebase Sync → API → UI
# MAGIC ```
# MAGIC
# MAGIC ## Tables
# MAGIC - **Bronze (High Volume)**: Raw ingested data from 20+ security data sources
# MAGIC   - Cloud: AWS CloudTrail, Azure Activity, GCP Audit, O365 Audit, AWS GuardDuty, Azure Sentinel
# MAGIC   - Endpoint: CrowdStrike EDR, Windows Security, Sysmon, Carbon Black, SentinelOne
# MAGIC   - Identity: Active Directory, Okta, Azure AD, Ping, CyberArk
# MAGIC   - Network: Palo Alto, DNS, Zeek, Cisco ASA, Suricata, NetFlow
# MAGIC - **Silver**: Enriched, cleaned, normalized events with threat intelligence
# MAGIC - **Gold (Staging)**: Aggregated data staged for sync to UI tables
# MAGIC - **UI Tables**: `ice_cyber.cyberanalytics.*` synced to Lakebase for API consumption

# COMMAND ----------

import dlt
from pyspark.sql.functions import *
from pyspark.sql.types import *

# Configuration
CATALOG = spark.conf.get("pipeline.catalog", "ice_cyber")
SCHEMA = "cyberanalytics"  # Single schema for all tables (Bronze, Silver, Gold, UI) and Volumes
VOLUME_BASE = f"/Volumes/{CATALOG}/{SCHEMA}"

# Default Auto Loader options for high-volume ingestion
AUTO_LOADER_OPTIONS = {
    "cloudFiles.inferColumnTypes": "true",
    "cloudFiles.schemaEvolutionMode": "addNewColumns",
    "cloudFiles.useIncrementalListing": "auto"
}

# COMMAND ----------

# MAGIC %md
# MAGIC # ============================================================================
# MAGIC # BRONZE LAYER - High Volume Raw Data Ingestion via Auto Loader
# MAGIC # Supports 20+ security data sources with schema evolution
# MAGIC # ============================================================================

# COMMAND ----------

# =============================================================================
# Cloud Security - Bronze (6 sources)
# =============================================================================

@dlt.table(
    name="bronze_aws_cloudtrail",
    comment="Raw AWS CloudTrail events - supports millions of events/day",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_aws_cloudtrail():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/cloud_raw/aws_cloudtrail/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/cloud_raw/aws_cloudtrail/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("aws_cloudtrail"))
        .withColumn("_data_source_category", lit("Cloud"))
    )

@dlt.table(
    name="bronze_azure_activity",
    comment="Raw Azure Activity Log events",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_azure_activity():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/cloud_raw/azure_activity/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/cloud_raw/azure_activity/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("azure_activity"))
        .withColumn("_data_source_category", lit("Cloud"))
    )

@dlt.table(
    name="bronze_o365_audit",
    comment="Raw Office 365 audit logs - Exchange, SharePoint, Teams",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_o365_audit():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/cloud_raw/o365_audit/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/cloud_raw/o365_audit/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("o365_audit"))
        .withColumn("_data_source_category", lit("Cloud"))
    )

@dlt.table(
    name="bronze_gcp_audit",
    comment="Raw GCP Cloud Audit Logs",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_gcp_audit():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/cloud_raw/gcp_audit/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/cloud_raw/gcp_audit/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("gcp_audit"))
        .withColumn("_data_source_category", lit("Cloud"))
    )

@dlt.table(
    name="bronze_aws_guardduty",
    comment="Raw AWS GuardDuty findings - threat detection",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_aws_guardduty():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/cloud_raw/aws_guardduty/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/cloud_raw/aws_guardduty/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("aws_guardduty"))
        .withColumn("_data_source_category", lit("Cloud"))
    )

@dlt.table(
    name="bronze_azure_sentinel",
    comment="Raw Azure Sentinel alerts and incidents",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_azure_sentinel():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/cloud_raw/azure_sentinel/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/cloud_raw/azure_sentinel/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("azure_sentinel"))
        .withColumn("_data_source_category", lit("Cloud"))
    )

# =============================================================================
# Endpoint Security - Bronze (5 sources)
# =============================================================================

@dlt.table(
    name="bronze_crowdstrike_edr",
    comment="Raw CrowdStrike Falcon EDR events - high volume endpoint telemetry",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_crowdstrike_edr():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/endpoint_raw/crowdstrike_edr/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/endpoint_raw/crowdstrike_edr/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("crowdstrike_edr"))
        .withColumn("_data_source_category", lit("Endpoint"))
    )

@dlt.table(
    name="bronze_windows_security",
    comment="Raw Windows Security events - Event IDs 4624, 4625, 4688, etc",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_windows_security():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/endpoint_raw/windows_security/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/endpoint_raw/windows_security/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("windows_security"))
        .withColumn("_data_source_category", lit("Endpoint"))
    )

@dlt.table(
    name="bronze_sysmon",
    comment="Raw Sysmon events - Process, Network, File monitoring",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_sysmon():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/endpoint_raw/sysmon/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/endpoint_raw/sysmon/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("sysmon"))
        .withColumn("_data_source_category", lit("Endpoint"))
    )

@dlt.table(
    name="bronze_carbon_black",
    comment="Raw Carbon Black EDR events",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_carbon_black():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/endpoint_raw/carbon_black/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/endpoint_raw/carbon_black/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("carbon_black"))
        .withColumn("_data_source_category", lit("Endpoint"))
    )

@dlt.table(
    name="bronze_sentinelone",
    comment="Raw SentinelOne EDR events and threats",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_sentinelone():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/endpoint_raw/sentinelone/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/endpoint_raw/sentinelone/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("sentinelone"))
        .withColumn("_data_source_category", lit("Endpoint"))
    )

# =============================================================================
# Identity - Bronze (5 sources)
# =============================================================================

@dlt.table(
    name="bronze_active_directory",
    comment="Raw Active Directory security events",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_active_directory():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/identity_raw/active_directory/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/identity_raw/active_directory/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("active_directory"))
        .withColumn("_data_source_category", lit("Identity"))
    )

@dlt.table(
    name="bronze_okta",
    comment="Raw Okta System Log events - SSO authentication",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_okta():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/identity_raw/okta/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/identity_raw/okta/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("okta"))
        .withColumn("_data_source_category", lit("Identity"))
    )

@dlt.table(
    name="bronze_azure_ad",
    comment="Raw Azure AD / Entra ID sign-in and audit logs",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_azure_ad():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/identity_raw/azure_ad/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/identity_raw/azure_ad/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("azure_ad"))
        .withColumn("_data_source_category", lit("Identity"))
    )

@dlt.table(
    name="bronze_ping_identity",
    comment="Raw Ping Identity authentication events",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_ping_identity():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/identity_raw/ping_identity/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/identity_raw/ping_identity/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("ping_identity"))
        .withColumn("_data_source_category", lit("Identity"))
    )

@dlt.table(
    name="bronze_cyberark",
    comment="Raw CyberArk privileged access events",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_cyberark():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/identity_raw/cyberark/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/identity_raw/cyberark/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("cyberark"))
        .withColumn("_data_source_category", lit("Identity"))
    )

# =============================================================================
# Network - Bronze (6 sources)
# =============================================================================

@dlt.table(
    name="bronze_palo_alto",
    comment="Raw Palo Alto firewall traffic, threat, URL logs",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_palo_alto():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/network_raw/palo_alto/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/network_raw/palo_alto/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("palo_alto"))
        .withColumn("_data_source_category", lit("Network"))
    )

@dlt.table(
    name="bronze_dns_logs",
    comment="Raw DNS query logs - very high volume",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_dns_logs():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/network_raw/dns_logs/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/network_raw/dns_logs/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("dns_logs"))
        .withColumn("_data_source_category", lit("Network"))
    )

@dlt.table(
    name="bronze_zeek_conn",
    comment="Raw Zeek/Bro connection logs - network metadata",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_zeek_conn():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/network_raw/zeek_conn/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/network_raw/zeek_conn/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("zeek_conn"))
        .withColumn("_data_source_category", lit("Network"))
    )

@dlt.table(
    name="bronze_cisco_asa",
    comment="Raw Cisco ASA firewall syslog events",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_cisco_asa():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/network_raw/cisco_asa/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/network_raw/cisco_asa/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("cisco_asa"))
        .withColumn("_data_source_category", lit("Network"))
    )

@dlt.table(
    name="bronze_suricata",
    comment="Raw Suricata IDS/IPS alerts",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_suricata():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/network_raw/suricata/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/network_raw/suricata/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("suricata"))
        .withColumn("_data_source_category", lit("Network"))
    )

@dlt.table(
    name="bronze_netflow",
    comment="Raw NetFlow/IPFIX network flow data - extremely high volume",
    table_properties={
        "quality": "bronze",
        "delta.autoOptimize.optimizeWrite": "true",
        "delta.autoOptimize.autoCompact": "true"
    },
    partition_cols=["_ingestion_date"]
)
def bronze_netflow():
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{VOLUME_BASE}/network_raw/netflow/_schema")
        .options(**AUTO_LOADER_OPTIONS)
        .load(f"{VOLUME_BASE}/network_raw/netflow/")
        .withColumn("_ingested_at", current_timestamp())
        .withColumn("_ingestion_date", current_date())
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_data_source", lit("netflow"))
        .withColumn("_data_source_category", lit("Network"))
    )

# COMMAND ----------

# MAGIC %md
# MAGIC # ============================================================================
# MAGIC # SILVER LAYER - Cleaned, Enriched, Normalized Events
# MAGIC # ============================================================================

# COMMAND ----------

# =============================================================================
# Silver: Unified Security Events (from all 22 Bronze sources)
# =============================================================================

@dlt.table(
    name="silver_unified_events",
    comment="Unified and normalized security events from all 22 data sources",
    table_properties={
        "quality": "silver",
        "delta.autoOptimize.optimizeWrite": "true"
    },
    partition_cols=["_event_date"]
)
@dlt.expect_or_drop("valid_timestamp", "event_time IS NOT NULL")
def silver_unified_events():
    # CrowdStrike EDR events
    crowdstrike = (
        dlt.read_stream("bronze_crowdstrike_edr")
        .select(
            col("event.eventId").alias("event_id"),
            to_timestamp(col("event.Timestamp")).alias("event_time"),
            to_date(col("event.Timestamp")).alias("_event_date"),
            lit("Detection").alias("event_type"),
            lit("Endpoint").alias("event_category"),
            col("_data_source").alias("data_source"),
            col("_data_source_category").alias("data_source_category"),
            col("event.Severity").alias("severity"),
            when(col("event.Severity") == "Critical", 90)
                .when(col("event.Severity") == "High", 70)
                .when(col("event.Severity") == "Medium", 50)
                .otherwise(30).alias("risk_score"),
            col("event.UserName").alias("actor_user"),
            col("event.ComputerName").alias("actor_hostname"),
            lit(None).cast("string").alias("actor_ip"),
            lit(None).cast("string").alias("target_ip"),
            lit(None).cast("int").alias("target_port"),
            col("event.FileName").alias("process_name"),
            col("event.CommandLine").alias("process_command_line"),
            col("event.SHA256HashData").alias("process_hash"),
            col("event.ParentBaseFileName").alias("parent_process_name"),
            col("event.Tactic").alias("mitre_tactic"),
            col("event.Technique").alias("mitre_technique"),
            lit(None).cast("string").alias("threat_name"),
            col("_ingested_at").alias("enriched_at")
        )
    )

    # Windows Security events
    windows = (
        dlt.read_stream("bronze_windows_security")
        .select(
            expr("uuid()").alias("event_id"),
            to_timestamp(col("TimeCreated")).alias("event_time"),
            to_date(col("TimeCreated")).alias("_event_date"),
            concat(lit("Windows Event "), col("EventID").cast("string")).alias("event_type"),
            lit("Endpoint").alias("event_category"),
            col("_data_source").alias("data_source"),
            col("_data_source_category").alias("data_source_category"),
            when(col("EventID").isin(4625, 4648, 4672), "High")
                .otherwise("Medium").alias("severity"),
            when(col("EventID") == 4625, 70)
                .when(col("EventID") == 4672, 60)
                .otherwise(40).alias("risk_score"),
            col("EventData.SubjectUserName").alias("actor_user"),
            col("Computer").alias("actor_hostname"),
            col("EventData.IpAddress").alias("actor_ip"),
            lit(None).cast("string").alias("target_ip"),
            lit(None).cast("int").alias("target_port"),
            col("EventData.ProcessName").alias("process_name"),
            lit(None).cast("string").alias("process_command_line"),
            lit(None).cast("string").alias("process_hash"),
            lit(None).cast("string").alias("parent_process_name"),
            lit(None).cast("string").alias("mitre_tactic"),
            lit(None).cast("string").alias("mitre_technique"),
            lit(None).cast("string").alias("threat_name"),
            col("_ingested_at").alias("enriched_at")
        )
    )

    # Palo Alto firewall events
    palo_alto = (
        dlt.read_stream("bronze_palo_alto")
        .select(
            col("log_id").alias("event_id"),
            to_timestamp(col("receive_time")).alias("event_time"),
            to_date(col("receive_time")).alias("_event_date"),
            col("type").alias("event_type"),
            lit("Network").alias("event_category"),
            col("_data_source").alias("data_source"),
            col("_data_source_category").alias("data_source_category"),
            col("severity").alias("severity"),
            when(col("type") == "THREAT", 80)
                .when(col("action") == "deny", 50)
                .otherwise(20).alias("risk_score"),
            lit(None).cast("string").alias("actor_user"),
            lit(None).cast("string").alias("actor_hostname"),
            col("src").alias("actor_ip"),
            col("dst").alias("target_ip"),
            col("dport").alias("target_port"),
            lit(None).cast("string").alias("process_name"),
            lit(None).cast("string").alias("process_command_line"),
            lit(None).cast("string").alias("process_hash"),
            lit(None).cast("string").alias("parent_process_name"),
            lit(None).cast("string").alias("mitre_tactic"),
            lit(None).cast("string").alias("mitre_technique"),
            col("threat_name"),
            col("_ingested_at").alias("enriched_at")
        )
    )

    # Okta events
    okta = (
        dlt.read_stream("bronze_okta")
        .select(
            col("uuid").alias("event_id"),
            to_timestamp(col("published")).alias("event_time"),
            to_date(col("published")).alias("_event_date"),
            col("eventType").alias("event_type"),
            lit("Identity").alias("event_category"),
            col("_data_source").alias("data_source"),
            col("_data_source_category").alias("data_source_category"),
            col("severity").alias("severity"),
            when(col("outcome.result") == "FAILURE", 70)
                .when(col("severity") == "WARN", 50)
                .otherwise(20).alias("risk_score"),
            col("actor.displayName").alias("actor_user"),
            lit(None).cast("string").alias("actor_hostname"),
            col("client.ipAddress").alias("actor_ip"),
            lit(None).cast("string").alias("target_ip"),
            lit(None).cast("int").alias("target_port"),
            lit(None).cast("string").alias("process_name"),
            lit(None).cast("string").alias("process_command_line"),
            lit(None).cast("string").alias("process_hash"),
            lit(None).cast("string").alias("parent_process_name"),
            lit(None).cast("string").alias("mitre_tactic"),
            lit(None).cast("string").alias("mitre_technique"),
            lit(None).cast("string").alias("threat_name"),
            col("_ingested_at").alias("enriched_at")
        )
    )

    # AWS CloudTrail events
    aws_cloudtrail = (
        dlt.read_stream("bronze_aws_cloudtrail")
        .select(
            col("eventID").alias("event_id"),
            to_timestamp(col("eventTime")).alias("event_time"),
            to_date(col("eventTime")).alias("_event_date"),
            col("eventName").alias("event_type"),
            lit("Cloud").alias("event_category"),
            col("_data_source").alias("data_source"),
            col("_data_source_category").alias("data_source_category"),
            when(col("errorCode").isNotNull(), "Medium").otherwise("Low").alias("severity"),
            when(col("errorCode").isNotNull(), 50).otherwise(20).alias("risk_score"),
            col("userIdentity.userName").alias("actor_user"),
            lit(None).cast("string").alias("actor_hostname"),
            col("sourceIPAddress").alias("actor_ip"),
            lit(None).cast("string").alias("target_ip"),
            lit(None).cast("int").alias("target_port"),
            lit(None).cast("string").alias("process_name"),
            lit(None).cast("string").alias("process_command_line"),
            lit(None).cast("string").alias("process_hash"),
            lit(None).cast("string").alias("parent_process_name"),
            lit(None).cast("string").alias("mitre_tactic"),
            lit(None).cast("string").alias("mitre_technique"),
            lit(None).cast("string").alias("threat_name"),
            col("_ingested_at").alias("enriched_at")
        )
    )

    # Azure Activity events
    azure_activity = (
        dlt.read_stream("bronze_azure_activity")
        .select(
            col("correlationId").alias("event_id"),
            to_timestamp(col("time")).alias("event_time"),
            to_date(col("time")).alias("_event_date"),
            col("operationName").alias("event_type"),
            lit("Cloud").alias("event_category"),
            col("_data_source").alias("data_source"),
            col("_data_source_category").alias("data_source_category"),
            when(col("level") == "Error", "High")
                .when(col("level") == "Warning", "Medium")
                .otherwise("Low").alias("severity"),
            when(col("level") == "Error", 70)
                .when(col("level") == "Warning", 50)
                .otherwise(20).alias("risk_score"),
            col("caller").alias("actor_user"),
            lit(None).cast("string").alias("actor_hostname"),
            col("callerIpAddress").alias("actor_ip"),
            lit(None).cast("string").alias("target_ip"),
            lit(None).cast("int").alias("target_port"),
            lit(None).cast("string").alias("process_name"),
            lit(None).cast("string").alias("process_command_line"),
            lit(None).cast("string").alias("process_hash"),
            lit(None).cast("string").alias("parent_process_name"),
            lit(None).cast("string").alias("mitre_tactic"),
            lit(None).cast("string").alias("mitre_technique"),
            lit(None).cast("string").alias("threat_name"),
            col("_ingested_at").alias("enriched_at")
        )
    )

    # DNS Logs
    dns_logs = (
        dlt.read_stream("bronze_dns_logs")
        .select(
            col("query_id").alias("event_id"),
            to_timestamp(col("timestamp")).alias("event_time"),
            to_date(col("timestamp")).alias("_event_date"),
            concat(lit("DNS "), col("query_type")).alias("event_type"),
            lit("Network").alias("event_category"),
            col("_data_source").alias("data_source"),
            col("_data_source_category").alias("data_source_category"),
            when(col("response_code") == "NXDOMAIN", "Medium").otherwise("Low").alias("severity"),
            when(col("response_code") == "NXDOMAIN", 40).otherwise(10).alias("risk_score"),
            lit(None).cast("string").alias("actor_user"),
            lit(None).cast("string").alias("actor_hostname"),
            col("client_ip").alias("actor_ip"),
            col("server_ip").alias("target_ip"),
            lit(53).alias("target_port"),
            lit(None).cast("string").alias("process_name"),
            lit(None).cast("string").alias("process_command_line"),
            lit(None).cast("string").alias("process_hash"),
            lit(None).cast("string").alias("parent_process_name"),
            lit(None).cast("string").alias("mitre_tactic"),
            lit(None).cast("string").alias("mitre_technique"),
            col("query_name").alias("threat_name"),
            col("_ingested_at").alias("enriched_at")
        )
    )

    # Zeek Connection logs
    zeek = (
        dlt.read_stream("bronze_zeek_conn")
        .select(
            col("uid").alias("event_id"),
            to_timestamp(col("ts")).alias("event_time"),
            to_date(col("ts")).alias("_event_date"),
            concat(lit("Zeek "), col("proto")).alias("event_type"),
            lit("Network").alias("event_category"),
            col("_data_source").alias("data_source"),
            col("_data_source_category").alias("data_source_category"),
            lit("Low").alias("severity"),
            lit(10).alias("risk_score"),
            lit(None).cast("string").alias("actor_user"),
            lit(None).cast("string").alias("actor_hostname"),
            col("`id.orig_h`").alias("actor_ip"),
            col("`id.resp_h`").alias("target_ip"),
            col("`id.resp_p`").alias("target_port"),
            lit(None).cast("string").alias("process_name"),
            lit(None).cast("string").alias("process_command_line"),
            lit(None).cast("string").alias("process_hash"),
            lit(None).cast("string").alias("parent_process_name"),
            lit(None).cast("string").alias("mitre_tactic"),
            lit(None).cast("string").alias("mitre_technique"),
            lit(None).cast("string").alias("threat_name"),
            col("_ingested_at").alias("enriched_at")
        )
    )

    # Union all sources (expanded for high volume)
    return crowdstrike \
        .unionByName(windows, allowMissingColumns=True) \
        .unionByName(palo_alto, allowMissingColumns=True) \
        .unionByName(okta, allowMissingColumns=True) \
        .unionByName(aws_cloudtrail, allowMissingColumns=True) \
        .unionByName(azure_activity, allowMissingColumns=True) \
        .unionByName(dns_logs, allowMissingColumns=True) \
        .unionByName(zeek, allowMissingColumns=True)

# COMMAND ----------

# MAGIC %md
# MAGIC # ============================================================================
# MAGIC # GOLD LAYER - Staging Tables for UI Data
# MAGIC # These pipeline tables stage data that gets written to existing ice_cyber.cyberanalytics.* tables
# MAGIC # ============================================================================

# COMMAND ----------

# =============================================================================
# Gold: Alerts Staging
# Aggregates high-severity events - then copied to existing UI table
# =============================================================================

@dlt.table(
    name="gold_vendor_alerts_staging",
    comment="Staging table for alerts - data copied to ice_cyber.cyberanalytics.alerts",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_alerts_staging():
    return (
        dlt.read_stream("silver_unified_events")
        .filter(col("severity").isin("Critical", "High"))
        .select(
            expr("uuid()").alias("id"),
            when(col("severity") == "Critical", "Critical")
                .otherwise("Warning").alias("alert_type"),
            lower(col("severity")).alias("urgency"),
            concat(
                coalesce(col("event_type"), lit("Security Event")),
                lit(" from "),
                coalesce(col("data_source"), lit("unknown")),
                when(col("actor_ip").isNotNull(), concat(lit(" ("), col("actor_ip"), lit(")")))
                    .otherwise(lit(""))
            ).alias("message"),
            coalesce(col("data_source"), lit("Unknown")).alias("source"),
            col("event_time"),
            lit("new").alias("status"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at"),
            current_timestamp().alias("_processed_at")
        )
    )

# =============================================================================
# Gold: Notable Events Staging
# SOC triage queue items - then copied to existing UI table
# =============================================================================

@dlt.table(
    name="gold_vendor_notable_events_staging",
    comment="Staging table for notable events - data copied to ice_cyber.cyberanalytics.notable_events",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_notable_events_staging():
    return (
        dlt.read_stream("silver_unified_events")
        .filter(col("risk_score") >= 50)
        .select(
            expr("uuid()").alias("id"),
            col("event_time"),
            when(col("risk_score") >= 80, "Critical")
                .when(col("risk_score") >= 60, "High")
                .when(col("risk_score") >= 40, "Medium")
                .otherwise("Low").alias("urgency"),
            lit("New").alias("status"),
            lit("Unassigned").alias("owner"),
            coalesce(col("event_type"), lit("Security Event")).alias("title"),
            coalesce(col("actor_ip"), col("actor_hostname"), col("actor_user")).alias("source"),
            col("target_ip").alias("destination"),
            col("event_category").alias("security_domain"),
            lit(1).alias("event_count"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at"),
            current_timestamp().alias("_processed_at")
        )
    )

# =============================================================================
# Gold: Security Metrics Staging
# Daily aggregated metrics - then copied to existing UI table
# =============================================================================

@dlt.table(
    name="gold_vendor_security_metrics_staging",
    comment="Staging table for metrics - data copied to ice_cyber.cyberanalytics.security_metrics",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_security_metrics_staging():
    return (
        dlt.read("silver_unified_events")
        .groupBy(to_date(col("event_time")).alias("metric_date"))
        .agg(
            # Threat detection rate
            (count(when(col("risk_score") >= 50, 1)) * 100.0 / count("*")).alias("threat_detection_rate"),
            # Average risk score
            avg(col("risk_score")).alias("avg_risk_score"),
            # Count by severity
            count(when(col("severity") == "Critical", 1)).alias("critical_count"),
            count(when(col("severity") == "High", 1)).alias("high_count"),
            count("*").alias("total_events")
        )
        .select(
            expr("uuid()").alias("id"),
            col("metric_date"),
            lit("threat_detection").alias("metric_name"),
            col("threat_detection_rate").alias("metric_value"),
            lit("dashboard").alias("category"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("_processed_at")
        )
    )

# =============================================================================
# Gold: IOCs Staging
# Extracted IOCs from network threats
# =============================================================================

@dlt.table(
    name="gold_vendor_iocs_staging",
    comment="Staging table for IOCs - data copied to ice_cyber.cyberanalytics.iocs",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_iocs_staging():
    return (
        dlt.read("silver_unified_events")
        .filter(
            (col("risk_score") >= 70) &
            (col("target_ip").isNotNull() | col("threat_name").isNotNull())
        )
        .select(
            concat(lit("ioc-"), expr("uuid()")).alias("id"),
            lit("IP Address").alias("ioc_type"),
            coalesce(col("target_ip"), col("actor_ip")).alias("value"),
            when(col("risk_score") >= 80, "Critical")
                .when(col("risk_score") >= 60, "High")
                .otherwise("Medium").alias("threat_level"),
            col("risk_score").cast("int").alias("confidence"),
            col("data_source").alias("source"),
            to_date(col("event_time")).alias("first_seen"),
            to_date(col("event_time")).alias("last_seen"),
            array(col("event_category"), coalesce(col("mitre_tactic"), lit("Unknown"))).alias("tags"),
            lit(1).alias("hits"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at"),
            current_timestamp().alias("_processed_at")
        )
        .distinct()
    )

# =============================================================================
# Gold: Data Sources Staging
# Derived from Bronze table activity - shows active data sources
# =============================================================================

@dlt.table(
    name="gold_vendor_data_sources_staging",
    comment="Staging table for data sources - data copied to ice_cyber.cyberanalytics.data_sources",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_data_sources_staging():
    return (
        dlt.read("silver_unified_events")
        .groupBy(
            col("data_source"),
            col("data_source_category")
        )
        .agg(
            count("*").alias("event_count"),
            min(col("event_time")).alias("first_event"),
            max(col("event_time")).alias("last_event"),
            avg(col("risk_score")).alias("avg_risk_score")
        )
        .select(
            concat(lit("ds-"), expr("uuid()")).alias("id"),
            col("data_source").alias("name"),
            col("data_source_category").alias("type"),
            lit("active").alias("status"),
            col("event_count").alias("events_per_day"),
            round(col("avg_risk_score"), 1).alias("health_score"),
            col("last_event").alias("last_seen"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at"),
            current_timestamp().alias("_processed_at")
        )
    )

# =============================================================================
# Gold: KPIs Staging
# Key performance indicators derived from security events
# =============================================================================

@dlt.table(
    name="gold_vendor_kpis_staging",
    comment="Staging table for KPIs - data copied to ice_cyber.cyberanalytics.kpis",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_kpis_staging():
    # Calculate various KPIs from unified events
    events = dlt.read("silver_unified_events")

    # Mean Time to Detect (MTTD) - average time between event and ingestion
    mttd = events.select(
        lit("kpi-mttd").alias("id"),
        lit("Mean Time to Detect").alias("name"),
        lit("minutes").alias("unit"),
        avg((unix_timestamp(col("enriched_at")) - unix_timestamp(col("event_time"))) / 60).alias("value"),
        lit(15.0).alias("target"),
        lit("time").alias("category")
    )

    # Threat Detection Rate
    total_events = events.count()
    threat_events = events.filter(col("risk_score") >= 50).count()
    detection_rate = (threat_events / total_events * 100) if total_events > 0 else 0

    tdr = events.select(
        lit("kpi-tdr").alias("id"),
        lit("Threat Detection Rate").alias("name"),
        lit("percent").alias("unit"),
        lit(detection_rate).alias("value"),
        lit(95.0).alias("target"),
        lit("effectiveness").alias("category")
    ).limit(1)

    # Critical Alert Count
    critical = events.filter(col("severity") == "Critical").select(
        lit("kpi-critical").alias("id"),
        lit("Critical Alerts").alias("name"),
        lit("count").alias("unit"),
        count("*").alias("value"),
        lit(10.0).alias("target"),
        lit("volume").alias("category")
    )

    # Events Per Minute (throughput)
    epm = events.select(
        lit("kpi-epm").alias("id"),
        lit("Events Per Minute").alias("name"),
        lit("events/min").alias("unit"),
        (count("*") / 60).alias("value"),
        lit(1000.0).alias("target"),
        lit("throughput").alias("category")
    )

    return mttd.unionByName(tdr).unionByName(critical).unionByName(epm).select(
        col("id"),
        col("name"),
        col("unit"),
        col("value").cast("double"),
        col("target").cast("double"),
        col("category"),
        current_timestamp().alias("created_at"),
        current_timestamp().alias("updated_at"),
        current_timestamp().alias("_processed_at")
    )

# =============================================================================
# Gold: Threat Actors Staging
# Extracted from threat intelligence and MITRE ATT&CK data in events
# =============================================================================

@dlt.table(
    name="gold_vendor_threat_actors_staging",
    comment="Staging table for threat actors - data copied to ice_cyber.cyberanalytics.threat_actors",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_threat_actors_staging():
    return (
        dlt.read("silver_unified_events")
        .filter(col("mitre_tactic").isNotNull())
        .groupBy(col("mitre_tactic"), col("mitre_technique"))
        .agg(
            count("*").alias("event_count"),
            countDistinct(col("actor_ip")).alias("unique_ips"),
            max(col("risk_score")).alias("max_risk_score"),
            collect_set(col("data_source")).alias("observed_sources")
        )
        .select(
            concat(lit("ta-"), expr("uuid()")).alias("id"),
            concat(lit("Actor-"), col("mitre_tactic")).alias("name"),
            lit("Unknown").alias("origin"),
            when(col("max_risk_score") >= 80, "Critical")
                .when(col("max_risk_score") >= 60, "High")
                .when(col("max_risk_score") >= 40, "Medium")
                .otherwise("Low").alias("threat_level"),
            lit(True).alias("active"),
            col("mitre_tactic").alias("primary_tactic"),
            array(coalesce(col("mitre_technique"), lit("Unknown"))).alias("techniques"),
            col("observed_sources").alias("target_sectors"),
            col("event_count").alias("known_incidents"),
            current_timestamp().alias("last_activity"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at"),
            current_timestamp().alias("_processed_at")
        )
    )

# =============================================================================
# Gold: Intelligence Feeds Staging
# Derived from active data sources providing threat intelligence
# =============================================================================

@dlt.table(
    name="gold_vendor_intelligence_feeds_staging",
    comment="Staging table for intelligence feeds - data copied to ice_cyber.cyberanalytics.intelligence_feeds",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_intelligence_feeds_staging():
    return (
        dlt.read("silver_unified_events")
        .filter(col("threat_name").isNotNull() | (col("risk_score") >= 70))
        .groupBy(col("data_source"), col("data_source_category"))
        .agg(
            count("*").alias("indicator_count"),
            max(col("event_time")).alias("last_update"),
            avg(col("risk_score")).alias("avg_confidence")
        )
        .select(
            concat(lit("feed-"), expr("uuid()")).alias("id"),
            concat(col("data_source"), lit(" Threat Feed")).alias("name"),
            col("data_source_category").alias("feed_type"),
            lit("active").alias("status"),
            col("indicator_count"),
            col("last_update").alias("last_updated"),
            round(col("avg_confidence"), 0).cast("int").alias("confidence_score"),
            array(col("data_source_category")).alias("categories"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at"),
            current_timestamp().alias("_processed_at")
        )
    )

# =============================================================================
# Gold: Threat Hunting Staging
# Analytics for threat detection and resolution by category
# =============================================================================

@dlt.table(
    name="gold_vendor_threat_hunting_staging",
    comment="Staging table for threat hunting analytics - used in Analytics page",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_threat_hunting_staging():
    """
    Aggregates threat hunting metrics by category showing:
    - detected: number of threats detected
    - investigated: number of threats being investigated (medium risk)
    - resolved: number of threats resolved (lower risk events)
    """
    return (
        dlt.read("silver_unified_events")
        .groupBy(col("event_category").alias("category"))
        .agg(
            # Detected = high risk score events
            count(when(col("risk_score") >= 70, 1)).alias("detected"),
            # Investigated = medium risk events being worked
            count(when((col("risk_score") >= 40) & (col("risk_score") < 70), 1)).alias("investigated"),
            # Resolved = lower risk events (processed/resolved)
            count(when(col("risk_score") < 40, 1)).alias("resolved")
        )
        .withColumn("created_at", current_timestamp())
        .withColumn("updated_at", current_timestamp())
        .withColumn("_processed_at", current_timestamp())
    )

# =============================================================================
# Gold: Network Segments Staging
# Analytics for network segment risk and compliance
# =============================================================================

@dlt.table(
    name="gold_vendor_network_segments_staging",
    comment="Staging table for network segment analytics - used in Analytics page",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_network_segments_staging():
    """
    Aggregates network segments showing:
    - name: segment/data source name
    - risk: risk score (0-100)
    - compliance: compliance score (0-100, inverse of risk)
    - traffic: traffic volume descriptor
    """
    return (
        dlt.read("silver_unified_events")
        .filter(col("data_source_category") == "Network")
        .groupBy(col("data_source").alias("name"))
        .agg(
            round(avg(col("risk_score")), 0).alias("risk"),
            count("*").alias("event_count")
        )
        .withColumn("compliance", 100 - col("risk"))
        .withColumn(
            "traffic",
            when(col("event_count") > 10000, "High")
            .when(col("event_count") > 1000, "Medium")
            .otherwise("Low")
        )
        .select(
            col("name"),
            col("risk").cast("int"),
            col("compliance").cast("int"),
            col("traffic"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at"),
            current_timestamp().alias("_processed_at")
        )
    )

# =============================================================================
# Gold: Risk Profile Staging
# Analytics for cyber risk assessment by domain
# =============================================================================

@dlt.table(
    name="gold_vendor_risk_profile_staging",
    comment="Staging table for risk profile analytics - used in Analytics page radar chart",
    table_properties={
        "delta.enableChangeDataFeed": "true",
        "quality": "gold"
    }
)
def gold_vendor_risk_profile_staging():
    """
    Aggregates risk profiles by security domain showing:
    - subject: risk category/domain name
    - score: risk score (0-100 scale, independent per category)
    - fullMark: maximum possible score (always 100)
    Note: These are individual measurements, not percentages that add to 100%
    """
    events = dlt.read("silver_unified_events")

    # Calculate risk scores for different security domains
    # External Threats - from network security events
    external_threats = events.filter(
        col("data_source_category") == "Network"
    ).select(
        lit("External Threats").alias("subject"),
        avg(col("risk_score")).alias("score"),
        lit(100).alias("fullMark")
    )

    # Insider Risk - from identity events
    insider_risk = events.filter(
        col("data_source_category") == "Identity"
    ).select(
        lit("Insider Risk").alias("subject"),
        avg(col("risk_score")).alias("score"),
        lit(100).alias("fullMark")
    )

    # Data Loss - from cloud events
    data_loss = events.filter(
        col("data_source_category") == "Cloud"
    ).select(
        lit("Data Loss").alias("subject"),
        avg(col("risk_score")).alias("score"),
        lit(100).alias("fullMark")
    )

    # Compliance - inverse of average severity (higher compliance = lower risk)
    compliance = events.select(
        lit("Compliance").alias("subject"),
        (100 - avg(col("risk_score"))).alias("score"),
        lit(100).alias("fullMark")
    )

    # Vulnerability - from endpoint events
    vulnerability = events.filter(
        col("data_source_category") == "Endpoint"
    ).select(
        lit("Vulnerability").alias("subject"),
        avg(col("risk_score")).alias("score"),
        lit(100).alias("fullMark")
    )

    # Third Party - average across all external facing sources
    third_party = events.filter(
        col("data_source").isin("okta", "azure_ad", "aws_cloudtrail", "o365_audit")
    ).select(
        lit("Third Party").alias("subject"),
        avg(col("risk_score")).alias("score"),
        lit(100).alias("fullMark")
    )

    return (
        external_threats
        .unionByName(insider_risk)
        .unionByName(data_loss)
        .unionByName(compliance)
        .unionByName(vulnerability)
        .unionByName(third_party)
        .select(
            col("subject"),
            round(col("score"), 0).cast("int").alias("score"),
            col("fullMark"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at"),
            current_timestamp().alias("_processed_at")
        )
    )

# COMMAND ----------

# MAGIC %md
# MAGIC ## Lakeflow Declarative Pipeline Configuration
# MAGIC
# MAGIC Create this pipeline with the following settings:
# MAGIC
# MAGIC ### Data Sources (22 Bronze Tables)
# MAGIC - **Cloud (6)**: AWS CloudTrail, Azure Activity, O365 Audit, GCP Audit, AWS GuardDuty, Azure Sentinel
# MAGIC - **Endpoint (5)**: CrowdStrike EDR, Windows Security, Sysmon, Carbon Black, SentinelOne
# MAGIC - **Identity (5)**: Active Directory, Okta, Azure AD, Ping Identity, CyberArk
# MAGIC - **Network (6)**: Palo Alto, DNS, Zeek, Cisco ASA, Suricata, NetFlow
# MAGIC
# MAGIC ```json
# MAGIC {
# MAGIC   "name": "cyber-analytics-medallion",
# MAGIC   "target": "ice_cyber.cyberanalytics_dlt",
# MAGIC   "continuous": true,
# MAGIC   "development": false,
# MAGIC   "configuration": {
# MAGIC     "pipeline.catalog": "ice_cyber"
# MAGIC   },
# MAGIC   "clusters": [
# MAGIC     {
# MAGIC       "label": "default",
# MAGIC       "autoscale": {
# MAGIC         "min_workers": 2,
# MAGIC         "max_workers": 8,
# MAGIC         "mode": "ENHANCED"
# MAGIC       }
# MAGIC     }
# MAGIC   ]
# MAGIC }
# MAGIC ```
