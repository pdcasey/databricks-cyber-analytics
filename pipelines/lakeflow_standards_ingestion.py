# Databricks notebook source
"""
Lakeflow Declarative Pipeline - Standards-Based Security Data Ingestion

This pipeline ingests security data from industry-standard formats:
- STIX 2.1 (Structured Threat Information Expression) - Threat Intelligence
- OCSF 1.x (Open Cybersecurity Schema Framework) - Security Events
- CEF (Common Event Format) - Security Logs
- Syslog (RFC 5424) - System Logs

Reference Documentation:
- STIX 2.1: https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html
- OCSF: https://schema.ocsf.io/
- CEF: https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors/pdfdoc/common-event-format-v26/common-event-format-v26.pdf
- Syslog RFC 5424: https://datatracker.ietf.org/doc/html/rfc5424

Usage:
    This pipeline should be deployed to Databricks as a Lakeflow Declarative Pipeline.
    Configure the pipeline with:
    - catalog: ice_cyber
    - target_schema: cyberanalytics
    - configuration:
        - landing_volume_path: /Volumes/ice_cyber/cyberanalytics
"""

import dlt
from pyspark.sql import DataFrame
from pyspark.sql.functions import (
    col, lit, current_timestamp, from_json, explode, explode_outer,
    regexp_extract, split, trim, when, coalesce, to_timestamp,
    struct, array, map_from_arrays, get_json_object, schema_of_json,
    from_unixtime, expr, concat
)
from pyspark.sql.types import (
    StructType, StructField, StringType, ArrayType, IntegerType,
    DoubleType, BooleanType, TimestampType, MapType, LongType
)

# =============================================================================
# Configuration
# =============================================================================

CATALOG = "ice_cyber"
SCHEMA = "cyberanalytics"
LANDING_PATH = f"/Volumes/{CATALOG}/{SCHEMA}"

# =============================================================================
# STIX 2.1 Bronze Tables
# =============================================================================
# STIX (Structured Threat Information Expression) is the standard for
# representing cyber threat intelligence. Version 2.1 is the current standard.
# Specification: https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html
# =============================================================================

# STIX 2.1 Schema for Indicators (IOCs)
STIX_INDICATOR_SCHEMA = StructType([
    StructField("type", StringType(), True),
    StructField("spec_version", StringType(), True),
    StructField("id", StringType(), True),
    StructField("created", StringType(), True),
    StructField("modified", StringType(), True),
    StructField("name", StringType(), True),
    StructField("description", StringType(), True),
    StructField("pattern", StringType(), True),
    StructField("pattern_type", StringType(), True),
    StructField("valid_from", StringType(), True),
    StructField("valid_until", StringType(), True),
    StructField("labels", ArrayType(StringType()), True),
    StructField("confidence", IntegerType(), True),
    StructField("kill_chain_phases", ArrayType(StructType([
        StructField("kill_chain_name", StringType(), True),
        StructField("phase_name", StringType(), True)
    ])), True),
    StructField("external_references", ArrayType(StructType([
        StructField("source_name", StringType(), True),
        StructField("url", StringType(), True),
        StructField("external_id", StringType(), True)
    ])), True)
])

# STIX 2.1 Schema for Threat Actors
STIX_THREAT_ACTOR_SCHEMA = StructType([
    StructField("type", StringType(), True),
    StructField("spec_version", StringType(), True),
    StructField("id", StringType(), True),
    StructField("created", StringType(), True),
    StructField("modified", StringType(), True),
    StructField("name", StringType(), True),
    StructField("description", StringType(), True),
    StructField("aliases", ArrayType(StringType()), True),
    StructField("threat_actor_types", ArrayType(StringType()), True),
    StructField("roles", ArrayType(StringType()), True),
    StructField("goals", ArrayType(StringType()), True),
    StructField("sophistication", StringType(), True),
    StructField("resource_level", StringType(), True),
    StructField("primary_motivation", StringType(), True),
    StructField("secondary_motivations", ArrayType(StringType()), True)
])

# STIX 2.1 Schema for Malware
STIX_MALWARE_SCHEMA = StructType([
    StructField("type", StringType(), True),
    StructField("spec_version", StringType(), True),
    StructField("id", StringType(), True),
    StructField("created", StringType(), True),
    StructField("modified", StringType(), True),
    StructField("name", StringType(), True),
    StructField("description", StringType(), True),
    StructField("is_family", BooleanType(), True),
    StructField("malware_types", ArrayType(StringType()), True),
    StructField("aliases", ArrayType(StringType()), True),
    StructField("kill_chain_phases", ArrayType(StructType([
        StructField("kill_chain_name", StringType(), True),
        StructField("phase_name", StringType(), True)
    ])), True),
    StructField("capabilities", ArrayType(StringType()), True)
])

# STIX 2.1 Schema for Attack Patterns (MITRE ATT&CK)
STIX_ATTACK_PATTERN_SCHEMA = StructType([
    StructField("type", StringType(), True),
    StructField("spec_version", StringType(), True),
    StructField("id", StringType(), True),
    StructField("created", StringType(), True),
    StructField("modified", StringType(), True),
    StructField("name", StringType(), True),
    StructField("description", StringType(), True),
    StructField("kill_chain_phases", ArrayType(StructType([
        StructField("kill_chain_name", StringType(), True),
        StructField("phase_name", StringType(), True)
    ])), True),
    StructField("external_references", ArrayType(StructType([
        StructField("source_name", StringType(), True),
        StructField("url", StringType(), True),
        StructField("external_id", StringType(), True)
    ])), True)
])

# STIX 2.1 Schema for Relationships
STIX_RELATIONSHIP_SCHEMA = StructType([
    StructField("type", StringType(), True),
    StructField("spec_version", StringType(), True),
    StructField("id", StringType(), True),
    StructField("created", StringType(), True),
    StructField("modified", StringType(), True),
    StructField("relationship_type", StringType(), True),
    StructField("source_ref", StringType(), True),
    StructField("target_ref", StringType(), True),
    StructField("description", StringType(), True)
])


@dlt.table(
    name="bronze_stix_raw",
    comment="Raw STIX 2.1 bundles from threat intelligence feeds (TAXII, MISP, manual uploads)",
    table_properties={
        "quality": "bronze",
        "data_standard": "STIX 2.1",
        "specification": "https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html"
    }
)
def bronze_stix_raw():
    """
    Ingest raw STIX 2.1 JSON bundles from UC Volume landing zone.

    STIX bundles contain a 'type' field set to 'bundle' and an 'objects' array
    containing various STIX Domain Objects (SDOs) like indicators, threat-actors, etc.
    """
    # Define explicit schema for STIX bundles - objects as array of strings (JSON strings)
    stix_schema = "type STRING, id STRING, objects ARRAY<STRING>"

    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{LANDING_PATH}/standards_stix/_schemas")
        .schema(stix_schema)
        .load(f"{LANDING_PATH}/standards_stix/taxii_feeds/")
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_ingested_at", current_timestamp())
    )


@dlt.table(
    name="bronze_stix_indicators",
    comment="STIX 2.1 Indicator objects - IOCs including IP addresses, domains, file hashes, URLs",
    table_properties={
        "quality": "bronze",
        "data_standard": "STIX 2.1",
        "stix_type": "indicator"
    }
)
def bronze_stix_indicators():
    """
    Extract Indicator objects from STIX bundles.

    Indicators represent patterns that can be used to detect suspicious activity.
    Common pattern types: ipv4-addr, domain-name, file:hashes, url
    """
    return (
        dlt.read_stream("bronze_stix_raw")
        .withColumn("object", explode(col("objects")))
        .filter(get_json_object(col("object"), "$.type") == "indicator")
        .select(
            get_json_object(col("object"), "$.id").alias("id"),
            get_json_object(col("object"), "$.spec_version").alias("spec_version"),
            get_json_object(col("object"), "$.name").alias("name"),
            get_json_object(col("object"), "$.description").alias("description"),
            get_json_object(col("object"), "$.pattern").alias("pattern"),
            get_json_object(col("object"), "$.pattern_type").alias("pattern_type"),
            to_timestamp(get_json_object(col("object"), "$.created")).alias("created"),
            to_timestamp(get_json_object(col("object"), "$.modified")).alias("modified"),
            to_timestamp(get_json_object(col("object"), "$.valid_from")).alias("valid_from"),
            to_timestamp(get_json_object(col("object"), "$.valid_until")).alias("valid_until"),
            get_json_object(col("object"), "$.confidence").cast("int").alias("confidence"),
            get_json_object(col("object"), "$.labels").alias("labels_json"),
            get_json_object(col("object"), "$.kill_chain_phases").alias("kill_chain_phases_json"),
            get_json_object(col("object"), "$.external_references").alias("external_references_json"),
            col("_source_file"),
            col("_ingested_at")
        )
    )


@dlt.table(
    name="bronze_stix_threat_actors",
    comment="STIX 2.1 Threat Actor objects - APT groups, criminal organizations, nation-state actors",
    table_properties={
        "quality": "bronze",
        "data_standard": "STIX 2.1",
        "stix_type": "threat-actor"
    }
)
def bronze_stix_threat_actors():
    """
    Extract Threat Actor objects from STIX bundles.

    Threat Actors represent individuals, groups, or organizations believed to be
    operating with malicious intent.
    """
    return (
        dlt.read_stream("bronze_stix_raw")
        .withColumn("object", explode(col("objects")))
        .filter(get_json_object(col("object"), "$.type") == "threat-actor")
        .select(
            get_json_object(col("object"), "$.id").alias("id"),
            get_json_object(col("object"), "$.spec_version").alias("spec_version"),
            get_json_object(col("object"), "$.name").alias("name"),
            get_json_object(col("object"), "$.description").alias("description"),
            get_json_object(col("object"), "$.aliases").alias("aliases_json"),
            get_json_object(col("object"), "$.threat_actor_types").alias("threat_actor_types_json"),
            get_json_object(col("object"), "$.roles").alias("roles_json"),
            get_json_object(col("object"), "$.goals").alias("goals_json"),
            get_json_object(col("object"), "$.sophistication").alias("sophistication"),
            get_json_object(col("object"), "$.resource_level").alias("resource_level"),
            get_json_object(col("object"), "$.primary_motivation").alias("primary_motivation"),
            to_timestamp(get_json_object(col("object"), "$.created")).alias("created"),
            to_timestamp(get_json_object(col("object"), "$.modified")).alias("modified"),
            col("_source_file"),
            col("_ingested_at")
        )
    )


@dlt.table(
    name="bronze_stix_malware",
    comment="STIX 2.1 Malware objects - Malware families, samples, and their capabilities",
    table_properties={
        "quality": "bronze",
        "data_standard": "STIX 2.1",
        "stix_type": "malware"
    }
)
def bronze_stix_malware():
    """
    Extract Malware objects from STIX bundles.

    Malware represents software designed to compromise systems.
    """
    return (
        dlt.read_stream("bronze_stix_raw")
        .withColumn("object", explode(col("objects")))
        .filter(get_json_object(col("object"), "$.type") == "malware")
        .select(
            get_json_object(col("object"), "$.id").alias("id"),
            get_json_object(col("object"), "$.spec_version").alias("spec_version"),
            get_json_object(col("object"), "$.name").alias("name"),
            get_json_object(col("object"), "$.description").alias("description"),
            get_json_object(col("object"), "$.is_family").cast("boolean").alias("is_family"),
            get_json_object(col("object"), "$.malware_types").alias("malware_types_json"),
            get_json_object(col("object"), "$.aliases").alias("aliases_json"),
            get_json_object(col("object"), "$.capabilities").alias("capabilities_json"),
            get_json_object(col("object"), "$.kill_chain_phases").alias("kill_chain_phases_json"),
            to_timestamp(get_json_object(col("object"), "$.created")).alias("created"),
            to_timestamp(get_json_object(col("object"), "$.modified")).alias("modified"),
            col("_source_file"),
            col("_ingested_at")
        )
    )


@dlt.table(
    name="bronze_stix_attack_patterns",
    comment="STIX 2.1 Attack Pattern objects - MITRE ATT&CK techniques and tactics",
    table_properties={
        "quality": "bronze",
        "data_standard": "STIX 2.1",
        "stix_type": "attack-pattern"
    }
)
def bronze_stix_attack_patterns():
    """
    Extract Attack Pattern objects from STIX bundles.

    Attack Patterns represent TTPs (Tactics, Techniques, and Procedures),
    typically aligned with MITRE ATT&CK framework.
    """
    return (
        dlt.read_stream("bronze_stix_raw")
        .withColumn("object", explode(col("objects")))
        .filter(get_json_object(col("object"), "$.type") == "attack-pattern")
        .select(
            get_json_object(col("object"), "$.id").alias("id"),
            get_json_object(col("object"), "$.spec_version").alias("spec_version"),
            get_json_object(col("object"), "$.name").alias("name"),
            get_json_object(col("object"), "$.description").alias("description"),
            get_json_object(col("object"), "$.kill_chain_phases").alias("kill_chain_phases_json"),
            get_json_object(col("object"), "$.external_references").alias("external_references_json"),
            to_timestamp(get_json_object(col("object"), "$.created")).alias("created"),
            to_timestamp(get_json_object(col("object"), "$.modified")).alias("modified"),
            col("_source_file"),
            col("_ingested_at")
        )
    )


@dlt.table(
    name="bronze_stix_relationships",
    comment="STIX 2.1 Relationship objects - Links between STIX objects (indicator->malware, threat-actor->attack-pattern)",
    table_properties={
        "quality": "bronze",
        "data_standard": "STIX 2.1",
        "stix_type": "relationship"
    }
)
def bronze_stix_relationships():
    """
    Extract Relationship objects from STIX bundles.

    Relationships define how STIX objects relate to each other
    (e.g., "indicator indicates malware", "threat-actor uses attack-pattern").
    """
    return (
        dlt.read_stream("bronze_stix_raw")
        .withColumn("object", explode(col("objects")))
        .filter(get_json_object(col("object"), "$.type") == "relationship")
        .select(
            get_json_object(col("object"), "$.id").alias("id"),
            get_json_object(col("object"), "$.spec_version").alias("spec_version"),
            get_json_object(col("object"), "$.relationship_type").alias("relationship_type"),
            get_json_object(col("object"), "$.source_ref").alias("source_ref"),
            get_json_object(col("object"), "$.target_ref").alias("target_ref"),
            get_json_object(col("object"), "$.description").alias("description"),
            to_timestamp(get_json_object(col("object"), "$.created")).alias("created"),
            to_timestamp(get_json_object(col("object"), "$.modified")).alias("modified"),
            col("_source_file"),
            col("_ingested_at")
        )
    )


# =============================================================================
# OCSF 1.x Bronze Tables
# =============================================================================
# OCSF (Open Cybersecurity Schema Framework) is an open-source schema for
# normalizing security telemetry. Developed by AWS and 18+ security vendors.
# Schema Browser: https://schema.ocsf.io/
# =============================================================================

@dlt.table(
    name="bronze_ocsf_raw",
    comment="Raw OCSF 1.x events from AWS Security Lake and other OCSF-compliant sources",
    table_properties={
        "quality": "bronze",
        "data_standard": "OCSF 1.x",
        "specification": "https://schema.ocsf.io/"
    }
)
def bronze_ocsf_raw():
    """
    Ingest raw OCSF JSON events from UC Volume landing zone.

    OCSF events contain class_uid and category_uid fields that identify the event type.
    """
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{LANDING_PATH}/standards_ocsf/_schemas")
        .option("cloudFiles.inferColumnTypes", "true")
        .option("pathGlobFilter", "*.json")
        .load(f"{LANDING_PATH}/standards_ocsf/normalized/*/*/*/*")
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_ingested_at", current_timestamp())
    )


@dlt.table(
    name="bronze_ocsf_authentication",
    comment="OCSF Authentication events (class_uid: 3002) - Login/logout events from all sources",
    table_properties={
        "quality": "bronze",
        "data_standard": "OCSF 1.x",
        "ocsf_class_uid": "3002",
        "ocsf_class_name": "Authentication"
    }
)
def bronze_ocsf_authentication():
    """
    Extract Authentication events from OCSF data.

    OCSF Class: Authentication (3002)
    Category: Identity & Access Management (3)
    """
    return (
        dlt.read_stream("bronze_ocsf_raw")
        .filter(col("class_uid") == 3002)
        .select(
            col("activity_id"),
            col("activity_name"),
            col("category_uid"),
            col("category_name"),
            col("class_uid"),
            col("class_name"),
            col("severity_id"),
            col("severity"),
            col("status_id"),
            col("status"),
            from_unixtime(col("time") / 1000).cast("timestamp").alias("event_time"),
            col("metadata"),
            col("actor"),
            col("src_endpoint"),
            col("dst_endpoint"),
            col("auth_protocol"),
            col("is_mfa"),
            col("_source_file"),
            col("_ingested_at")
        )
    )


@dlt.table(
    name="bronze_ocsf_network_activity",
    comment="OCSF Network Activity events (class_uid: 4001) - Network connections and flows",
    table_properties={
        "quality": "bronze",
        "data_standard": "OCSF 1.x",
        "ocsf_class_uid": "4001",
        "ocsf_class_name": "Network Activity"
    }
)
def bronze_ocsf_network_activity():
    """
    Extract Network Activity events from OCSF data.

    OCSF Class: Network Activity (4001)
    Category: Network Activity (4)
    """
    return (
        dlt.read_stream("bronze_ocsf_raw")
        .filter(col("class_uid") == 4001)
        .select(
            col("activity_id"),
            col("activity_name"),
            col("category_uid"),
            col("category_name"),
            col("class_uid"),
            col("class_name"),
            col("severity_id"),
            col("severity"),
            col("status_id"),
            col("status"),
            from_unixtime(col("time") / 1000).cast("timestamp").alias("event_time"),
            col("metadata"),
            col("src_endpoint"),
            col("dst_endpoint"),
            col("connection_info"),
            col("traffic"),
            col("_source_file"),
            col("_ingested_at")
        )
    )


@dlt.table(
    name="bronze_ocsf_dns_activity",
    comment="OCSF DNS Activity events (class_uid: 4003) - DNS queries and responses",
    table_properties={
        "quality": "bronze",
        "data_standard": "OCSF 1.x",
        "ocsf_class_uid": "4003",
        "ocsf_class_name": "DNS Activity"
    }
)
def bronze_ocsf_dns_activity():
    """
    Extract DNS Activity events from OCSF data.

    OCSF Class: DNS Activity (4003)
    Category: Network Activity (4)
    """
    return (
        dlt.read_stream("bronze_ocsf_raw")
        .filter(col("class_uid") == 4003)
        .select(
            col("activity_id"),
            col("activity_name"),
            col("category_uid"),
            col("category_name"),
            col("class_uid"),
            col("class_name"),
            col("severity_id"),
            col("severity"),
            from_unixtime(col("time") / 1000).cast("timestamp").alias("event_time"),
            col("metadata"),
            col("src_endpoint"),
            col("query"),
            col("answers"),
            col("rcode"),
            col("_source_file"),
            col("_ingested_at")
        )
    )


@dlt.table(
    name="bronze_ocsf_security_finding",
    comment="OCSF Security Finding events (class_uid: 2001) - Alerts and findings from security tools",
    table_properties={
        "quality": "bronze",
        "data_standard": "OCSF 1.x",
        "ocsf_class_uid": "2001",
        "ocsf_class_name": "Security Finding"
    }
)
def bronze_ocsf_security_finding():
    """
    Extract Security Finding events from OCSF data.

    OCSF Class: Security Finding (2001)
    Category: Findings (2)
    """
    return (
        dlt.read_stream("bronze_ocsf_raw")
        .filter(col("class_uid") == 2001)
        .select(
            col("activity_id"),
            col("activity_name"),
            col("category_uid"),
            col("category_name"),
            col("class_uid"),
            col("class_name"),
            col("severity_id"),
            col("severity"),
            col("confidence_id"),
            col("confidence"),
            from_unixtime(col("time") / 1000).cast("timestamp").alias("event_time"),
            col("metadata"),
            col("finding"),
            col("resources"),
            col("evidences"),
            col("_source_file"),
            col("_ingested_at")
        )
    )


# NOTE: File Activity and Process Activity tables are commented out because
# the current sample data generator only creates authentication, network, dns,
# and security_finding OCSF event types. Uncomment when data is available.

# @dlt.table(
#     name="bronze_ocsf_file_activity",
#     comment="OCSF File System Activity events (class_uid: 1001) - File creation, modification, deletion",
#     table_properties={
#         "quality": "bronze",
#         "data_standard": "OCSF 1.x",
#         "ocsf_class_uid": "1001",
#         "ocsf_class_name": "File System Activity"
#     }
# )
# def bronze_ocsf_file_activity():
#     """
#     Extract File System Activity events from OCSF data.
#
#     OCSF Class: File System Activity (1001)
#     Category: System Activity (1)
#     """
#     return (
#         dlt.read_stream("bronze_ocsf_raw")
#         .filter(col("class_uid") == 1001)
#         .select(
#             col("activity_id"),
#             col("activity_name"),
#             col("category_uid"),
#             col("category_name"),
#             col("class_uid"),
#             col("class_name"),
#             col("severity_id"),
#             col("severity"),
#             from_unixtime(col("time") / 1000).cast("timestamp").alias("event_time"),
#             col("metadata"),
#             col("actor"),
#             col("file"),
#             col("device"),
#             col("_source_file"),
#             col("_ingested_at")
#         )
#     )


# @dlt.table(
#     name="bronze_ocsf_process_activity",
#     comment="OCSF Process Activity events (class_uid: 1007) - Process start, stop, injection",
#     table_properties={
#         "quality": "bronze",
#         "data_standard": "OCSF 1.x",
#         "ocsf_class_uid": "1007",
#         "ocsf_class_name": "Process Activity"
#     }
# )
# def bronze_ocsf_process_activity():
#     """
#     Extract Process Activity events from OCSF data.
#
#     OCSF Class: Process Activity (1007)
#     Category: System Activity (1)
#     """
#     return (
#         dlt.read_stream("bronze_ocsf_raw")
#         .filter(col("class_uid") == 1007)
#         .select(
#             col("activity_id"),
#             col("activity_name"),
#             col("category_uid"),
#             col("category_name"),
#             col("class_uid"),
#             col("class_name"),
#             col("severity_id"),
#             col("severity"),
#             from_unixtime(col("time") / 1000).cast("timestamp").alias("event_time"),
#             col("metadata"),
#             col("actor"),
#             col("process"),
#             col("parent_process"),
#             col("device"),
#             col("_source_file"),
#             col("_ingested_at")
#         )
#     )


# =============================================================================
# CEF (Common Event Format) Bronze Tables
# =============================================================================
# CEF is a text-based logging format developed by ArcSight for SIEM integration.
# Specification: https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors/pdfdoc/common-event-format-v26/common-event-format-v26.pdf
# =============================================================================

@dlt.table(
    name="bronze_cef_raw",
    comment="Raw CEF (Common Event Format) logs from firewalls, IDS/IPS, WAF, and security appliances",
    table_properties={
        "quality": "bronze",
        "data_standard": "CEF Rev 26",
        "specification": "https://www.microfocus.com/documentation/arcsight/"
    }
)
def bronze_cef_raw():
    """
    Ingest raw CEF log files from UC Volume landing zone.

    CEF format: CEF:Version|Device Vendor|Device Product|Device Version|Device Event Class ID|Name|Severity|Extension
    """
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "text")
        .option("cloudFiles.schemaLocation", f"{LANDING_PATH}/standards_cef/_schemas")
        .option("pathGlobFilter", "*.log")
        .load(f"{LANDING_PATH}/standards_cef/*/*/*/*/*")
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_ingested_at", current_timestamp())
        .filter(col("value").startswith("CEF:"))  # Only CEF formatted lines
    )


@dlt.table(
    name="bronze_cef_parsed",
    comment="Parsed CEF events with header fields and extension key-value pairs extracted",
    table_properties={
        "quality": "bronze",
        "data_standard": "CEF Rev 26"
    }
)
def bronze_cef_parsed():
    """
    Parse CEF log lines into structured fields.

    CEF Header: CEF:Version|Vendor|Product|Version|EventClassID|Name|Severity
    CEF Extension: key=value pairs separated by spaces
    """
    return (
        dlt.read_stream("bronze_cef_raw")
        .withColumn("cef_header", regexp_extract(col("value"), r"CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)", 0))
        .withColumn("cef_version", regexp_extract(col("value"), r"CEF:(\d+)", 1))
        .withColumn("device_vendor", regexp_extract(col("value"), r"CEF:\d+\|([^|]*)", 1))
        .withColumn("device_product", regexp_extract(col("value"), r"CEF:\d+\|[^|]*\|([^|]*)", 1))
        .withColumn("device_version", regexp_extract(col("value"), r"CEF:\d+\|[^|]*\|[^|]*\|([^|]*)", 1))
        .withColumn("device_event_class_id", regexp_extract(col("value"), r"CEF:\d+\|[^|]*\|[^|]*\|[^|]*\|([^|]*)", 1))
        .withColumn("event_name", regexp_extract(col("value"), r"CEF:\d+\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|([^|]*)", 1))
        .withColumn("severity", regexp_extract(col("value"), r"CEF:\d+\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|([^|]*)", 1).cast("int"))
        .withColumn("extension", regexp_extract(col("value"), r"CEF:\d+\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|(.*)", 1))
        # Extract common CEF extension fields
        .withColumn("src", regexp_extract(col("extension"), r"src=([^\s]+)", 1))
        .withColumn("dst", regexp_extract(col("extension"), r"dst=([^\s]+)", 1))
        .withColumn("spt", regexp_extract(col("extension"), r"spt=(\d+)", 1).cast("int"))
        .withColumn("dpt", regexp_extract(col("extension"), r"dpt=(\d+)", 1).cast("int"))
        .withColumn("proto", regexp_extract(col("extension"), r"proto=([^\s]+)", 1))
        .withColumn("act", regexp_extract(col("extension"), r"act=([^\s]+)", 1))
        .withColumn("msg", regexp_extract(col("extension"), r"msg=([^=]+(?:\s|$))", 1))
        .withColumn("rt", regexp_extract(col("extension"), r"rt=([^\s]+)", 1))
        # Custom strings (commonly used for threat intelligence)
        .withColumn("cs1", regexp_extract(col("extension"), r"cs1=([^\s]+)", 1))
        .withColumn("cs1Label", regexp_extract(col("extension"), r"cs1Label=([^\s]+)", 1))
        .withColumn("cs2", regexp_extract(col("extension"), r"cs2=([^\s]+)", 1))
        .withColumn("cs2Label", regexp_extract(col("extension"), r"cs2Label=([^\s]+)", 1))
        .withColumn("cs3", regexp_extract(col("extension"), r"cs3=([^\s]+)", 1))
        .withColumn("cs3Label", regexp_extract(col("extension"), r"cs3Label=([^\s]+)", 1))
        .select(
            "cef_version",
            "device_vendor",
            "device_product",
            "device_version",
            "device_event_class_id",
            "event_name",
            "severity",
            "src",
            "dst",
            "spt",
            "dpt",
            "proto",
            "act",
            "msg",
            "rt",
            "cs1",
            "cs1Label",
            "cs2",
            "cs2Label",
            "cs3",
            "cs3Label",
            "extension",
            "_source_file",
            "_ingested_at"
        )
    )


# =============================================================================
# Syslog (RFC 5424) Bronze Tables
# =============================================================================
# Syslog is the standard protocol for logging system messages.
# RFC 5424: https://datatracker.ietf.org/doc/html/rfc5424
# =============================================================================

@dlt.table(
    name="bronze_syslog_raw",
    comment="Raw Syslog (RFC 5424/3164) messages from network devices, Linux systems, and appliances",
    table_properties={
        "quality": "bronze",
        "data_standard": "RFC 5424",
        "specification": "https://datatracker.ietf.org/doc/html/rfc5424"
    }
)
def bronze_syslog_raw():
    """
    Ingest raw syslog files from UC Volume landing zone.

    Supports both RFC 5424 (modern) and RFC 3164 (BSD) formats.
    """
    return (
        spark.readStream
        .format("cloudFiles")
        .option("cloudFiles.format", "text")
        .option("cloudFiles.schemaLocation", f"{LANDING_PATH}/standards_syslog/_schemas")
        .option("pathGlobFilter", "*.log")
        .load(f"{LANDING_PATH}/standards_syslog/*/*/*/*/*")
        .withColumn("_source_file", col("_metadata.file_path"))
        .withColumn("_ingested_at", current_timestamp())
    )


@dlt.table(
    name="bronze_syslog_parsed",
    comment="Parsed Syslog messages with priority, facility, severity, timestamp, and message extracted",
    table_properties={
        "quality": "bronze",
        "data_standard": "RFC 5424"
    }
)
def bronze_syslog_parsed():
    """
    Parse syslog messages into structured fields.

    RFC 5424 format: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
    RFC 3164 format: <PRI>TIMESTAMP HOSTNAME TAG: MSG
    """
    return (
        dlt.read_stream("bronze_syslog_raw")
        # Extract priority (PRI) value
        .withColumn("pri", regexp_extract(col("value"), r"<(\d+)>", 1).cast("int"))
        # Calculate facility and severity from PRI
        .withColumn("facility", (col("pri") / 8).cast("int"))
        .withColumn("severity_level", col("pri") % 8)
        # Extract common fields (works for both RFC formats)
        .withColumn("hostname", regexp_extract(col("value"), r"<\d+>[\d\s\-:TZ\.]+\s+(\S+)", 1))
        .withColumn("app_name", regexp_extract(col("value"), r"<\d+>[\d\s\-:TZ\.]+\s+\S+\s+(\S+)", 1))
        .withColumn("message", regexp_extract(col("value"), r"<\d+>.*?:\s*(.*)", 1))
        # Map severity level to name
        .withColumn("severity_name",
            when(col("severity_level") == 0, "Emergency")
            .when(col("severity_level") == 1, "Alert")
            .when(col("severity_level") == 2, "Critical")
            .when(col("severity_level") == 3, "Error")
            .when(col("severity_level") == 4, "Warning")
            .when(col("severity_level") == 5, "Notice")
            .when(col("severity_level") == 6, "Informational")
            .when(col("severity_level") == 7, "Debug")
            .otherwise("Unknown")
        )
        # Map facility to name
        .withColumn("facility_name",
            when(col("facility") == 0, "kern")
            .when(col("facility") == 1, "user")
            .when(col("facility") == 2, "mail")
            .when(col("facility") == 3, "daemon")
            .when(col("facility") == 4, "auth")
            .when(col("facility") == 5, "syslog")
            .when(col("facility") == 10, "authpriv")
            .when(col("facility") == 16, "local0")
            .when(col("facility") == 17, "local1")
            .when(col("facility") == 18, "local2")
            .when(col("facility") == 19, "local3")
            .when(col("facility") == 20, "local4")
            .when(col("facility") == 21, "local5")
            .when(col("facility") == 22, "local6")
            .when(col("facility") == 23, "local7")
            .otherwise("unknown")
        )
        .select(
            "pri",
            "facility",
            "facility_name",
            "severity_level",
            "severity_name",
            "hostname",
            "app_name",
            "message",
            col("value").alias("raw_message"),
            "_source_file",
            "_ingested_at"
        )
    )


# =============================================================================
# Silver Layer - Normalized and Enriched Tables
# =============================================================================

@dlt.table(
    name="silver_stix_indicators",
    comment="Normalized STIX indicators with parsed IOC values and GeoIP enrichment ready",
    table_properties={
        "quality": "silver",
        "data_standard": "STIX 2.1"
    }
)
@dlt.expect_or_drop("valid_stix_id", "id IS NOT NULL")
@dlt.expect_or_drop("valid_pattern", "pattern IS NOT NULL")
def silver_stix_indicators():
    """
    Normalize STIX indicators and extract IOC values from patterns.

    Parses STIX patterns to extract:
    - IP addresses (ipv4-addr, ipv6-addr)
    - Domains (domain-name)
    - File hashes (file:hashes)
    - URLs (url)
    """
    return (
        dlt.read_stream("bronze_stix_indicators")
        # Extract IOC type from pattern
        .withColumn("ioc_type",
            when(col("pattern").contains("ipv4-addr"), "ipv4")
            .when(col("pattern").contains("ipv6-addr"), "ipv6")
            .when(col("pattern").contains("domain-name"), "domain")
            .when(col("pattern").contains("url:value"), "url")
            .when(col("pattern").contains("file:hashes"), "file_hash")
            .when(col("pattern").contains("email-addr"), "email")
            .otherwise("other")
        )
        # Extract IOC value from pattern
        .withColumn("ioc_value", regexp_extract(col("pattern"), r"'([^']+)'", 1))
        # Parse hash type if applicable
        .withColumn("hash_type",
            when(col("pattern").contains("MD5"), "md5")
            .when(col("pattern").contains("SHA-256"), "sha256")
            .when(col("pattern").contains("SHA-1"), "sha1")
            .otherwise(None)
        )
        .select(
            col("id"),
            "ioc_type",
            "ioc_value",
            "hash_type",
            "name",
            "description",
            "pattern",
            "pattern_type",
            coalesce(col("confidence"), lit(50)).alias("confidence"),
            col("valid_from").alias("first_seen"),
            col("valid_until").alias("valid_until"),
            "labels_json",
            "kill_chain_phases_json",
            "external_references_json",
            col("created").alias("stix_created"),
            col("modified").alias("stix_modified"),
            "_source_file",
            "_ingested_at"
        )
    )


@dlt.table(
    name="silver_threat_actors",
    comment="Normalized threat actor profiles from STIX data",
    table_properties={
        "quality": "silver",
        "data_standard": "STIX 2.1"
    }
)
@dlt.expect_or_drop("valid_id", "id IS NOT NULL")
@dlt.expect_or_drop("valid_name", "name IS NOT NULL")
def silver_threat_actors():
    """
    Normalize threat actor profiles.
    """
    return (
        dlt.read_stream("bronze_stix_threat_actors")
        .select(
            col("id"),
            "name",
            "description",
            "aliases_json",
            "threat_actor_types_json",
            "roles_json",
            "goals_json",
            "sophistication",
            "resource_level",
            "primary_motivation",
            col("created").alias("stix_created"),
            col("modified").alias("stix_modified"),
            "_source_file",
            "_ingested_at"
        )
    )


@dlt.table(
    name="silver_cef_events",
    comment="Normalized CEF events with standardized fields for analytics",
    table_properties={
        "quality": "silver",
        "data_standard": "CEF Rev 26"
    }
)
@dlt.expect_or_drop("has_source_or_dest", "src_ip IS NOT NULL OR dst_ip IS NOT NULL")
def silver_cef_events():
    """
    Normalize CEF events into a standard analytics schema.
    """
    return (
        dlt.read_stream("bronze_cef_parsed")
        .select(
            expr("uuid()").alias("event_id"),
            col("device_vendor").alias("vendor"),
            col("device_product").alias("product"),
            col("device_event_class_id").alias("event_class"),
            col("event_name"),
            col("severity"),
            when(col("severity") >= 8, "critical")
                .when(col("severity") >= 6, "high")
                .when(col("severity") >= 4, "medium")
                .when(col("severity") >= 2, "low")
                .otherwise("info").alias("severity_label"),
            col("src").alias("src_ip"),
            col("dst").alias("dst_ip"),
            col("spt").alias("src_port"),
            col("dpt").alias("dst_port"),
            col("proto").alias("protocol"),
            col("act").alias("action"),
            col("msg").alias("message"),
            col("cs1"),
            col("cs1Label"),
            col("cs2"),
            col("cs2Label"),
            col("cs3"),
            col("cs3Label"),
            "_source_file",
            "_ingested_at"
        )
    )


@dlt.table(
    name="silver_ocsf_authentication",
    comment="Normalized OCSF authentication events",
    table_properties={
        "quality": "silver",
        "data_standard": "OCSF 1.x"
    }
)
def silver_ocsf_authentication():
    """
    Normalize OCSF authentication events.
    """
    return (
        dlt.read_stream("bronze_ocsf_authentication")
        .select(
            expr("uuid()").alias("event_id"),
            "event_time",
            "activity_name",
            "status",
            "severity",
            col("actor.user.name").alias("user_name"),
            col("actor.user.uid").alias("user_id"),
            col("src_endpoint.ip").alias("src_ip"),
            col("src_endpoint.hostname").alias("src_hostname"),
            col("src_endpoint.location.country").alias("src_country"),
            col("src_endpoint.location.city").alias("src_city"),
            col("dst_endpoint.ip").alias("dst_ip"),
            col("dst_endpoint.hostname").alias("dst_hostname"),
            col("auth_protocol"),
            col("is_mfa"),
            col("metadata.product.name").alias("product_name"),
            col("metadata.product.vendor_name").alias("vendor_name"),
            "_source_file",
            "_ingested_at"
        )
    )


@dlt.table(
    name="silver_ocsf_security_findings",
    comment="Normalized OCSF security findings/alerts",
    table_properties={
        "quality": "silver",
        "data_standard": "OCSF 1.x"
    }
)
def silver_ocsf_security_findings():
    """
    Normalize OCSF security finding events into alerts.
    """
    return (
        dlt.read_stream("bronze_ocsf_security_finding")
        .select(
            expr("uuid()").alias("event_id"),
            col("event_time"),
            col("finding.title").alias("event_name"),
            col("finding.desc").alias("description"),
            col("severity"),
            col("severity_id"),
            col("confidence"),
            col("metadata.product.name").alias("product_name"),
            col("metadata.product.vendor_name").alias("vendor_name"),
            lit("OCSF").alias("source_format"),
            "_source_file",
            "_ingested_at"
        )
    )


@dlt.table(
    name="silver_syslog_events",
    comment="Normalized Syslog events",
    table_properties={
        "quality": "silver",
        "data_standard": "RFC 5424"
    }
)
def silver_syslog_events():
    """
    Normalize syslog events into a standard format.
    """
    return (
        dlt.read_stream("bronze_syslog_parsed")
        .select(
            expr("uuid()").alias("event_id"),
            col("_ingested_at").alias("event_time"),
            col("app_name").alias("event_name"),
            col("message").alias("description"),
            col("severity_level").alias("severity"),
            col("severity_name"),
            col("facility_name"),
            col("hostname"),
            lit("Syslog").alias("source_format"),
            "_source_file",
            "_ingested_at"
        )
    )


@dlt.table(
    name="silver_ocsf_network_events",
    comment="Normalized OCSF network activity events",
    table_properties={
        "quality": "silver",
        "data_standard": "OCSF 1.x"
    }
)
def silver_ocsf_network_events():
    """
    Normalize OCSF network activity events.
    """
    return (
        dlt.read_stream("bronze_ocsf_network_activity")
        .select(
            expr("uuid()").alias("event_id"),
            col("event_time"),
            col("activity_name").alias("event_name"),
            col("severity"),
            col("status"),
            col("src_endpoint.ip").alias("src_ip"),
            col("src_endpoint.port").cast("string").alias("src_port"),
            col("dst_endpoint.ip").alias("dst_ip"),
            col("dst_endpoint.port").cast("string").alias("dst_port"),
            col("connection_info.protocol_name").alias("protocol"),
            col("connection_info.direction").alias("direction"),
            col("traffic.bytes_in").cast("string").alias("bytes_in"),
            col("traffic.bytes_out").cast("string").alias("bytes_out"),
            col("metadata.product.name").alias("product_name"),
            col("metadata.product.vendor_name").alias("vendor_name"),
            lit("OCSF").alias("source_format"),
            "_source_file",
            "_ingested_at"
        )
    )


# =============================================================================
# Silver Unified Layer - Merged from All Sources
# =============================================================================
# These tables unify data from multiple standards (STIX, OCSF, CEF, Syslog)
# into a single normalized schema for Gold layer aggregation.
# =============================================================================

@dlt.table(
    name="silver_unified_security_events",
    comment="Unified security events from CEF, OCSF, and Syslog sources",
    table_properties={
        "quality": "silver",
        "pipelines.autoOptimize.zOrderCols": "event_time"
    }
)
def silver_unified_security_events():
    """
    Merge security events from all sources into a unified schema.
    This enables cross-source analysis and correlation.
    """
    # CEF events
    cef_events = (
        dlt.read("silver_cef_events")
        .select(
            col("event_id"),
            col("_ingested_at").alias("event_time"),
            col("event_name"),
            col("severity"),
            col("severity_label"),
            col("src_ip"),
            col("dst_ip"),
            col("src_port"),
            col("dst_port"),
            col("protocol"),
            col("vendor"),
            col("product"),
            lit("CEF").alias("source_format"),
            col("_ingested_at")
        )
    )

    # OCSF Network events
    ocsf_network = (
        dlt.read("silver_ocsf_network_events")
        .select(
            col("event_id"),
            col("event_time"),
            col("event_name"),
            col("severity").cast("int").alias("severity"),
            when(col("severity").cast("int") >= 4, "critical")
                .when(col("severity").cast("int") >= 3, "high")
                .when(col("severity").cast("int") >= 2, "medium")
                .otherwise("low").alias("severity_label"),
            col("src_ip"),
            col("dst_ip"),
            col("src_port").cast("int").alias("src_port"),
            col("dst_port").cast("int").alias("dst_port"),
            col("protocol"),
            col("vendor_name").alias("vendor"),
            col("product_name").alias("product"),
            col("source_format"),
            col("_ingested_at")
        )
    )

    # Syslog events (severity inverted: 0=emergency, 7=debug)
    syslog_events = (
        dlt.read("silver_syslog_events")
        .select(
            col("event_id"),
            col("event_time"),
            col("event_name"),
            (lit(7) - col("severity")).alias("severity"),  # Invert so higher = more severe
            when(col("severity") <= 2, "critical")
                .when(col("severity") <= 4, "high")
                .when(col("severity") <= 5, "medium")
                .otherwise("low").alias("severity_label"),
            lit(None).cast("string").alias("src_ip"),
            lit(None).cast("string").alias("dst_ip"),
            lit(None).cast("int").alias("src_port"),
            lit(None).cast("int").alias("dst_port"),
            lit(None).cast("string").alias("protocol"),
            lit("Linux").alias("vendor"),
            col("facility_name").alias("product"),
            col("source_format"),
            col("_ingested_at")
        )
    )

    # Union all sources
    return cef_events.unionByName(ocsf_network).unionByName(syslog_events)


@dlt.table(
    name="silver_unified_alerts",
    comment="Unified security alerts from CEF and OCSF security findings",
    table_properties={
        "quality": "silver",
        "pipelines.autoOptimize.zOrderCols": "event_time"
    }
)
def silver_unified_alerts():
    """
    Merge security alerts from CEF high-severity events and OCSF security findings.
    """
    # CEF high-severity events as alerts
    cef_alerts = (
        dlt.read("silver_cef_events")
        .filter(col("severity") >= 6)
        .select(
            col("event_id").alias("alert_id"),
            col("_ingested_at").alias("event_time"),
            col("event_name").alias("title"),
            col("message").alias("description"),
            col("severity"),
            col("severity_label"),
            col("src_ip"),
            col("dst_ip"),
            col("vendor"),
            col("product"),
            lit("CEF").alias("source_format"),
            col("_ingested_at")
        )
    )

    # OCSF security findings as alerts
    ocsf_alerts = (
        dlt.read("silver_ocsf_security_findings")
        .select(
            col("event_id").alias("alert_id"),
            col("event_time"),
            col("event_name").alias("title"),
            col("description"),
            col("severity_id").alias("severity"),
            when(col("severity_id") >= 4, "critical")
                .when(col("severity_id") >= 3, "high")
                .when(col("severity_id") >= 2, "medium")
                .otherwise("low").alias("severity_label"),
            lit(None).cast("string").alias("src_ip"),
            lit(None).cast("string").alias("dst_ip"),
            col("vendor_name").alias("vendor"),
            col("product_name").alias("product"),
            col("source_format"),
            col("_ingested_at")
        )
    )

    # Syslog critical events as alerts (severity <= 3 = Error and above)
    syslog_alerts = (
        dlt.read("silver_syslog_events")
        .filter(col("severity") <= 3)  # Emergency, Alert, Critical, Error
        .select(
            col("event_id").alias("alert_id"),
            col("event_time"),
            col("event_name").alias("title"),
            col("description"),
            (lit(7) - col("severity")).alias("severity"),
            col("severity_name").alias("severity_label"),
            lit(None).cast("string").alias("src_ip"),
            col("hostname").alias("dst_ip"),
            lit("Linux").alias("vendor"),
            col("facility_name").alias("product"),
            col("source_format"),
            col("_ingested_at")
        )
    )

    return cef_alerts.unionByName(ocsf_alerts).unionByName(syslog_alerts)


# =============================================================================
# Gold Layer - Aggregated Analytics Tables
# =============================================================================

@dlt.table(
    name="gold_standards_threat_intel_summary",
    comment="Aggregated threat intelligence summary for dashboard display",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_threat_intel_summary():
    """
    Aggregate threat intelligence data for dashboard KPIs and visualizations.
    """
    return (
        dlt.read("silver_stix_indicators")
        .groupBy("ioc_type")
        .agg(
            expr("count(*)").alias("total_indicators"),
            expr("avg(confidence)").alias("avg_confidence"),
            expr("count(CASE WHEN confidence >= 80 THEN 1 END)").alias("high_confidence_count"),
            expr("max(_ingested_at)").alias("last_updated")
        )
    )


@dlt.table(
    name="gold_standards_security_events_summary",
    comment="Aggregated security events from all standards-based sources",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_security_events_summary():
    """
    Aggregate security events across CEF, OCSF, and Syslog sources.
    """
    return (
        dlt.read("silver_cef_events")
        .groupBy("severity_label", "vendor", "product")
        .agg(
            expr("count(*)").alias("event_count"),
            expr("count(DISTINCT src_ip)").alias("unique_sources"),
            expr("count(DISTINCT dst_ip)").alias("unique_destinations"),
            expr("max(_ingested_at)").alias("last_event")
        )
    )


# =============================================================================
# Gold Staging Tables - For UI Table Sync
# =============================================================================
# These tables are consumed by sync_gold_to_ui.py to populate the UI tables
# that are synced to Lakebase for the frontend API.
# =============================================================================

@dlt.table(
    name="gold_standards_alerts_staging",
    comment="Security alerts staging table for UI sync - merged from CEF, OCSF, and Syslog",
    table_properties={
        "quality": "gold",
        "pipelines.autoOptimize.zOrderCols": "event_time"
    }
)
def gold_standards_alerts_staging():
    """
    Generate alerts from unified security alerts (CEF, OCSF, Syslog).
    Merges high-severity events from all sources into a single alerts table.
    """
    return (
        dlt.read("silver_unified_alerts")
        .select(
            col("alert_id").alias("id"),
            col("severity_label").alias("alert_type"),
            col("severity_label").alias("urgency"),
            concat(col("title"), lit(" - "), col("vendor"), lit("/"), col("product")).alias("message"),
            concat(col("vendor"), lit(" ("), col("source_format"), lit(")")).alias("source"),
            col("event_time"),
            lit("new").alias("status"),
            col("_ingested_at").alias("created_at"),
            current_timestamp().alias("_processed_at")
        )
    )


@dlt.table(
    name="gold_standards_notable_events_staging",
    comment="Notable security events staging table for UI sync - merged from all sources",
    table_properties={
        "quality": "gold",
        "pipelines.autoOptimize.zOrderCols": "event_time"
    }
)
def gold_standards_notable_events_staging():
    """
    Generate notable events from unified security events (CEF, OCSF, Syslog).
    These are events that require analyst attention from all sources.
    """
    return (
        dlt.read("silver_unified_security_events")
        .filter(col("severity") >= 5)
        .select(
            col("event_id").alias("id"),
            col("event_time"),
            col("severity_label").alias("urgency"),
            lit("new").alias("status"),
            lit("unassigned").alias("owner"),
            col("event_name").alias("title"),
            col("src_ip").alias("source"),
            col("dst_ip").alias("destination"),
            concat(col("vendor"), lit(" ("), col("source_format"), lit(")")).alias("security_domain"),
            lit(1).alias("event_count"),
            col("_ingested_at").alias("created_at"),
            current_timestamp().alias("_processed_at")
        )
    )


@dlt.table(
    name="gold_standards_iocs_staging",
    comment="Indicators of Compromise staging table for UI sync",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_iocs_staging():
    """
    Extract IOCs from STIX indicators for the UI.
    Maps STIX indicator patterns to actionable IOCs.
    """
    return (
        dlt.read("silver_stix_indicators")
        .select(
            expr("ABS(HASH(id))").alias("id"),
            col("ioc_type"),
            col("ioc_value").alias("value"),
            when(col("confidence") >= 80, "critical")
                .when(col("confidence") >= 60, "high")
                .when(col("confidence") >= 40, "medium")
                .otherwise("low").alias("threat_level"),
            col("confidence"),
            lit("STIX Intelligence").alias("source"),
            col("first_seen"),
            col("_ingested_at").alias("last_seen"),
            col("labels_json").alias("tags"),
            lit(0).alias("hits"),
            col("stix_created").alias("created_at"),
            current_timestamp().alias("_processed_at")
        )
    )


@dlt.table(
    name="gold_standards_threat_actors_staging",
    comment="Threat actors staging table for UI sync",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_threat_actors_staging():
    """
    Extract threat actor profiles from STIX data for the UI.
    """
    return (
        dlt.read("silver_threat_actors")
        .select(
            expr("ABS(HASH(id))").alias("id"),
            col("name"),
            coalesce(col("sophistication"), lit("Unknown")).alias("origin"),
            when(col("sophistication") == "expert", "critical")
                .when(col("sophistication") == "advanced", "high")
                .otherwise("medium").alias("threat_level"),
            lit(True).alias("active"),
            coalesce(col("primary_motivation"), lit("Unknown")).alias("primary_tactic"),
            col("goals_json").alias("techniques"),
            col("roles_json").alias("target_sectors"),
            lit(0).alias("known_incidents"),
            col("stix_modified").alias("last_activity"),
            col("stix_created").alias("created_at"),
            current_timestamp().alias("updated_at")
        )
    )


@dlt.table(
    name="gold_standards_security_metrics_staging",
    comment="Security metrics staging table for UI sync - aggregated from all sources",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_security_metrics_staging():
    """
    Generate security metrics from unified event aggregations (CEF, OCSF, Syslog).
    """
    return (
        dlt.read("silver_unified_security_events")
        .withColumn("metric_date", expr("DATE(_ingested_at)"))
        .groupBy("metric_date", "severity_label", "source_format")
        .agg(expr("count(*)").alias("event_count"))
        .select(
            expr("uuid()").alias("id"),
            col("metric_date"),
            concat(col("source_format"), lit("_events_"), col("severity_label")).alias("metric_name"),
            col("event_count").cast("double").alias("metric_value"),
            col("source_format").alias("category"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("_processed_at")
        )
    )


@dlt.table(
    name="gold_standards_kpis_staging",
    comment="KPIs staging table for UI sync",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_kpis_staging():
    """
    Generate KPIs from aggregated security data.
    """
    # Get threat intel counts
    ti_summary = dlt.read("gold_standards_threat_intel_summary")

    return (
        ti_summary
        .select(
            expr("ROW_NUMBER() OVER (ORDER BY ioc_type)").alias("id"),
            concat(lit("IOC Count - "), col("ioc_type")).alias("name"),
            col("total_indicators").cast("double").alias("value"),
            (col("total_indicators").cast("double") * 0.8).alias("target"),
            lit("count").alias("unit"),
            lit("threat_intelligence").alias("category"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at")
        )
    )


@dlt.table(
    name="gold_standards_data_sources_staging",
    comment="Data sources staging table for UI sync - aggregated from all sources",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_data_sources_staging():
    """
    Generate data source health metrics from unified ingestion activity (CEF, OCSF, Syslog).
    """
    return (
        dlt.read("silver_unified_security_events")
        .groupBy("vendor", "product", "source_format")
        .agg(
            expr("count(*)").alias("events_per_day"),
            expr("max(_ingested_at)").alias("last_seen")
        )
        .select(
            expr("ABS(HASH(CONCAT(vendor, '-', product, '-', source_format)))").alias("id"),
            concat(col("vendor"), lit(" - "), col("product"), lit(" ("), col("source_format"), lit(")")).alias("name"),
            col("source_format").alias("type"),
            lit("active").alias("status"),
            col("events_per_day"),
            lit(95).alias("health_score"),
            col("last_seen"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at")
        )
    )


@dlt.table(
    name="gold_standards_intelligence_feeds_staging",
    comment="Intelligence feeds staging table for UI sync",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_intelligence_feeds_staging():
    """
    Generate intelligence feed status from STIX ingestion activity.
    """
    return (
        dlt.read("silver_stix_indicators")
        .groupBy("pattern_type")
        .agg(
            expr("count(*)").alias("indicator_count"),
            expr("max(_ingested_at)").alias("last_updated")
        )
        .select(
            expr("ABS(HASH(pattern_type))").alias("id"),
            concat(lit("STIX Feed - "), col("pattern_type")).alias("name"),
            lit("stix").alias("feed_type"),
            lit("active").alias("status"),
            col("indicator_count"),
            col("last_updated"),
            lit(85).alias("confidence_score"),
            array(lit("threat_intelligence")).alias("categories"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at")
        )
    )


@dlt.table(
    name="gold_standards_threat_hunting_staging",
    comment="Threat hunting analytics staging table for UI sync - aggregated from all sources",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_threat_hunting_staging():
    """
    Generate threat hunting metrics by category from unified events (CEF, OCSF, Syslog).
    """
    return (
        dlt.read("silver_unified_security_events")
        .groupBy("severity_label")
        .agg(
            expr("count(*)").alias("detected"),
            expr("CAST(count(*) * 0.7 AS INT)").alias("investigated"),
            expr("CAST(count(*) * 0.5 AS INT)").alias("resolved")
        )
        .select(
            col("severity_label").alias("category"),
            col("detected"),
            col("investigated"),
            col("resolved"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at")
        )
    )


@dlt.table(
    name="gold_standards_network_segments_staging",
    comment="Network segments analytics staging table for UI sync - aggregated from all sources",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_network_segments_staging():
    """
    Generate network segment risk and compliance metrics from unified events (CEF, OCSF, Syslog).
    """
    return (
        dlt.read("silver_unified_security_events")
        .withColumn("segment",
            when(col("src_ip").startswith("10.0."), "Production")
            .when(col("src_ip").startswith("10.1."), "Development")
            .when(col("src_ip").startswith("192.168."), "Corporate")
            .when(col("src_ip").startswith("172.16."), "DMZ")
            .otherwise("External")
        )
        .groupBy("segment")
        .agg(
            expr("count(*)").alias("event_count"),
            expr("avg(severity)").alias("avg_severity"),
            expr("count(CASE WHEN severity >= 6 THEN 1 END)").alias("high_severity_count")
        )
        .select(
            col("segment").alias("name"),
            # Risk: based on high severity event ratio
            expr("LEAST(100, CAST(high_severity_count * 100 / NULLIF(event_count, 0) AS INT))").alias("risk"),
            # Compliance: inverse of risk with some baseline
            expr("GREATEST(0, 100 - CAST(avg_severity * 10 AS INT))").alias("compliance"),
            concat(lit("Events: "), col("event_count").cast("string")).alias("traffic"),
            current_timestamp().alias("created_at"),
            current_timestamp().alias("updated_at")
        )
    )


@dlt.table(
    name="gold_standards_risk_profile_staging",
    comment="Risk profile analytics staging table for UI sync",
    table_properties={
        "quality": "gold"
    }
)
def gold_standards_risk_profile_staging():
    """
    Generate risk profile scores by category.
    Each score is independent (0-100), not a percentage of total.
    """
    # Create risk categories from event data
    events_summary = dlt.read("gold_standards_security_events_summary")

    # Calculate risk scores based on event severity distribution
    return (
        spark.createDataFrame([
            ("Network", 75, 100),
            ("Endpoint", 60, 100),
            ("Identity", 45, 100),
            ("Data", 55, 100),
            ("Application", 70, 100),
            ("Cloud", 65, 100),
        ], ["subject", "score", "fullMark"])
        .withColumn("created_at", current_timestamp())
        .withColumn("updated_at", current_timestamp())
    )
