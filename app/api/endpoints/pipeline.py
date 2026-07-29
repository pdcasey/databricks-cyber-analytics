"""
Pipeline Visualization API Endpoints

Provides dynamic pipeline structure and status information by querying:
1. Databricks Lakeflow Declarative Pipelines API - for pipeline definitions and run status
2. Unity Catalog - for table metadata and row counts
3. Python file parsing - for table dependencies
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
import logging
import re
from databricks.sdk import WorkspaceClient
from databricks.sdk.service.pipelines import PipelineStateInfo

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/pipeline", tags=["Pipeline Visualization"])

# ==============================================================================
# Pydantic Models
# ==============================================================================

class TableColumn(BaseModel):
    name: str
    type: str
    description: Optional[str] = None


class PipelineTable(BaseModel):
    id: str
    name: str
    display_name: str
    type: str  # landing, bronze, silver, silver_unified, gold_staging, ui
    pipeline: str  # standards_ingestion, vendor_ingestion
    pipeline_id: Optional[str] = None
    source_category: Optional[str] = None  # standards, cloud, endpoint, identity, network
    inputs: List[str] = []
    outputs: List[str] = []
    transformations: List[str] = []
    aggregations: List[str] = []
    description: Optional[str] = None
    data_standard: Optional[str] = None
    row_count: Optional[int] = None
    row_estimate: Optional[str] = None
    columns: Optional[List[TableColumn]] = None
    last_modified: Optional[str] = None


class PipelineInfo(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    state: Optional[str] = None
    last_update: Optional[str] = None
    cluster_id: Optional[str] = None


class PipelineEdge(BaseModel):
    source: str
    target: str


class PipelineStructureResponse(BaseModel):
    pipelines: List[PipelineInfo]
    tables: List[PipelineTable]
    edges: List[PipelineEdge]


class PipelineStatusResponse(BaseModel):
    pipelines: List[Dict[str, Any]]


# ==============================================================================
# Helper Functions
# ==============================================================================

def infer_tier(table_name: str) -> str:
    """Infer table tier from naming convention."""
    if "landing" in table_name.lower():
        return "landing"
    elif table_name.startswith("bronze_"):
        return "bronze"
    elif table_name.startswith("silver_unified") or table_name == "silver_unified_events":
        return "silver_unified"
    elif table_name.startswith("silver_"):
        return "silver"
    elif table_name.startswith("gold_") and "staging" in table_name:
        return "gold_staging"
    elif table_name.startswith("gold_"):
        return "gold"
    else:
        return "ui"


def infer_source_category(table_name: str) -> Optional[str]:
    """Infer source category from table name."""
    name_lower = table_name.lower()

    # Standards-based sources
    if any(x in name_lower for x in ["stix", "ocsf", "cef", "syslog"]):
        return "standards"

    # Cloud sources
    if any(x in name_lower for x in ["aws", "azure", "gcp", "o365", "guardduty", "sentinel", "cloudtrail"]):
        return "cloud"

    # Endpoint sources
    if any(x in name_lower for x in ["crowdstrike", "windows", "sysmon", "carbon", "sentinel_one", "sentinelone", "edr"]):
        return "endpoint"

    # Identity sources
    if any(x in name_lower for x in ["okta", "active_directory", "azure_ad", "ping", "cyberark"]):
        return "identity"

    # Network sources
    if any(x in name_lower for x in ["palo", "dns", "zeek", "cisco", "asa", "suricata", "netflow"]):
        return "network"

    return "internal"


def format_display_name(table_name: str) -> str:
    """Convert table name to human-readable display name."""
    # Remove prefixes
    display = table_name
    for prefix in ["bronze_", "silver_", "gold_", "landing_"]:
        if display.startswith(prefix):
            display = display[len(prefix):]
            break

    # Remove suffixes
    for suffix in ["_staging", "_raw"]:
        if display.endswith(suffix):
            display = display[:-len(suffix)]

    # Convert underscores to spaces and title case
    display = display.replace("_", " ").title()

    return display


def infer_pipeline(table_name: str) -> str:
    """Infer which pipeline owns this table."""
    name_lower = table_name.lower()

    if any(x in name_lower for x in ["stix", "ocsf", "cef", "syslog"]):
        if "standards" in name_lower or "unified" not in name_lower:
            return "standards_ingestion"

    return "vendor_ingestion"


# Known pipeline IDs (can be made configurable)
KNOWN_PIPELINES = {
    "standards_ingestion": {
        "id": "807ad04f-d67f-4a1c-ac39-3a49e01d0458",
        "description": "Standards-based security data ingestion (STIX 2.1, OCSF 1.x, CEF, Syslog)"
    },
    "vendor_ingestion": {
        "id": "f977bf13-c58f-4225-bf93-c2a5d60b081d",
        "description": "Vendor-specific security data ingestion (22 sources)"
    }
}

# Table dependency graph (source -> targets)
# This defines the pipeline data flow
# NOTE: Tables with empty lists [] are legitimate - they exist in the pipeline
# but don't feed into any downstream tables yet (e.g., bronze_stix_malware)
TABLE_DEPENDENCIES = {
    # Standards Pipeline - Landing to Bronze
    "landing_stix": ["bronze_stix_raw"],
    "landing_ocsf": ["bronze_ocsf_raw"],
    "landing_cef": ["bronze_cef_raw"],
    "landing_syslog": ["bronze_syslog_raw"],

    # Vendor Pipeline - Landing to Bronze (Cloud - 6)
    "landing_aws_cloudtrail": ["bronze_aws_cloudtrail"],
    "landing_azure_activity": ["bronze_azure_activity"],
    "landing_gcp_audit": ["bronze_gcp_audit"],
    "landing_o365_audit": ["bronze_o365_audit"],
    "landing_aws_guardduty": ["bronze_aws_guardduty"],
    "landing_azure_sentinel": ["bronze_azure_sentinel"],

    # Vendor Pipeline - Landing to Bronze (Endpoint - 5)
    "landing_crowdstrike": ["bronze_crowdstrike"],
    "landing_windows_security": ["bronze_windows_security"],
    "landing_sysmon": ["bronze_sysmon"],
    "landing_carbon_black": ["bronze_carbon_black"],
    "landing_sentinelone": ["bronze_sentinelone"],

    # Vendor Pipeline - Landing to Bronze (Identity - 5)
    "landing_active_directory": ["bronze_active_directory"],
    "landing_okta": ["bronze_okta"],
    "landing_azure_ad": ["bronze_azure_ad"],
    "landing_ping": ["bronze_ping"],
    "landing_cyberark": ["bronze_cyberark"],

    # Vendor Pipeline - Landing to Bronze (Network - 6)
    "landing_palo_alto": ["bronze_palo_alto"],
    "landing_dns": ["bronze_dns"],
    "landing_zeek": ["bronze_zeek"],
    "landing_cisco_asa": ["bronze_cisco_asa"],
    "landing_suricata": ["bronze_suricata"],
    "landing_netflow": ["bronze_netflow"],

    # Standards Pipeline - Bronze to Bronze (parsed)
    "bronze_stix_raw": ["bronze_stix_indicators", "bronze_stix_threat_actors", "bronze_stix_malware",
                       "bronze_stix_attack_patterns", "bronze_stix_relationships"],
    "bronze_ocsf_raw": ["bronze_ocsf_authentication", "bronze_ocsf_network_activity",
                       "bronze_ocsf_dns_activity", "bronze_ocsf_security_finding"],
    "bronze_cef_raw": ["bronze_cef_parsed"],
    "bronze_syslog_raw": ["bronze_syslog_parsed"],

    # Standards Pipeline - Bronze to Silver (tables with outputs)
    "bronze_stix_indicators": ["silver_stix_indicators"],
    "bronze_stix_threat_actors": ["silver_threat_actors"],
    "bronze_ocsf_authentication": ["silver_ocsf_authentication"],
    "bronze_ocsf_network_activity": ["silver_ocsf_network_events"],
    "bronze_ocsf_security_finding": ["silver_ocsf_security_findings"],
    "bronze_cef_parsed": ["silver_cef_events"],
    "bronze_syslog_parsed": ["silver_syslog_events"],

    # Standards Pipeline - Additional STIX Bronze to Silver
    "bronze_stix_malware": ["silver_stix_malware"],
    "bronze_stix_attack_patterns": ["silver_stix_attack_patterns"],
    "bronze_stix_relationships": ["silver_stix_relationships"],

    # Standards Pipeline - Additional OCSF Bronze to Silver
    "bronze_ocsf_dns_activity": ["silver_ocsf_dns_activity"],
    "bronze_ocsf_file_activity": ["silver_ocsf_file_activity"],
    "bronze_ocsf_process_activity": ["silver_ocsf_process_activity"],

    # New Silver tables (no Gold outputs yet - could be added for threat intel dashboards)
    "silver_stix_malware": [],
    "silver_stix_attack_patterns": [],
    "silver_stix_relationships": [],
    "silver_ocsf_dns_activity": [],
    "silver_ocsf_file_activity": [],
    "silver_ocsf_process_activity": [],

    # Standards Pipeline - Silver to Unified
    "silver_cef_events": ["silver_unified_security_events", "silver_unified_alerts"],
    "silver_ocsf_network_events": ["silver_unified_security_events"],
    "silver_ocsf_security_findings": ["silver_unified_alerts"],
    "silver_syslog_events": ["silver_unified_security_events", "silver_unified_alerts"],

    # Standards Pipeline - Silver/Unified to Gold
    "silver_stix_indicators": ["gold_standards_threat_intel_summary", "gold_standards_iocs_staging"],
    "silver_threat_actors": ["gold_standards_threat_actors_staging"],
    "silver_unified_security_events": ["gold_standards_security_events_summary",
                                        "gold_standards_security_metrics_staging",
                                        "gold_standards_notable_events_staging",
                                        "gold_standards_data_sources_staging",
                                        "gold_standards_threat_hunting_staging",
                                        "gold_standards_network_segments_staging"],
    "silver_unified_alerts": ["gold_standards_alerts_staging"],

    # Vendor Pipeline - All 22 Bronze Sources to Silver Unified
    "bronze_crowdstrike": ["silver_unified_events"],
    "bronze_windows_security": ["silver_unified_events"],
    "bronze_palo_alto": ["silver_unified_events"],
    "bronze_okta": ["silver_unified_events"],
    "bronze_aws_cloudtrail": ["silver_unified_events"],
    "bronze_azure_activity": ["silver_unified_events"],
    "bronze_dns": ["silver_unified_events"],
    "bronze_zeek": ["silver_unified_events"],
    "bronze_o365_audit": ["silver_unified_events"],
    "bronze_gcp_audit": ["silver_unified_events"],
    "bronze_aws_guardduty": ["silver_unified_events"],
    "bronze_azure_sentinel": ["silver_unified_events"],
    "bronze_sysmon": ["silver_unified_events"],
    "bronze_carbon_black": ["silver_unified_events"],
    "bronze_sentinelone": ["silver_unified_events"],
    "bronze_active_directory": ["silver_unified_events"],
    "bronze_azure_ad": ["silver_unified_events"],
    "bronze_ping": ["silver_unified_events"],
    "bronze_cyberark": ["silver_unified_events"],
    "bronze_cisco_asa": ["silver_unified_events"],
    "bronze_suricata": ["silver_unified_events"],
    "bronze_netflow": ["silver_unified_events"],

    # Vendor Pipeline - Silver Unified to Gold Staging
    "silver_unified_events": ["gold_vendor_alerts_staging", "gold_vendor_notable_events_staging",
                              "gold_vendor_security_metrics_staging", "gold_vendor_iocs_staging",
                              "gold_vendor_data_sources_staging", "gold_vendor_kpis_staging",
                              "gold_vendor_threat_actors_staging", "gold_vendor_intelligence_feeds_staging",
                              "gold_vendor_threat_hunting_staging", "gold_vendor_network_segments_staging",
                              "gold_vendor_risk_profile_staging"],

    # Gold to UI (via sync_gold_to_ui.py)
    "gold_standards_alerts_staging": ["alerts"],
    "gold_vendor_alerts_staging": ["alerts"],
    "gold_standards_notable_events_staging": ["notable_events"],
    "gold_vendor_notable_events_staging": ["notable_events"],
    "gold_standards_iocs_staging": ["iocs"],
    "gold_vendor_iocs_staging": ["iocs"],
    "gold_standards_security_metrics_staging": ["security_metrics"],
    "gold_vendor_security_metrics_staging": ["security_metrics"],
    "gold_standards_threat_actors_staging": ["threat_actors"],
    "gold_vendor_threat_actors_staging": ["threat_actors"],
    "gold_standards_data_sources_staging": ["data_sources"],
    "gold_vendor_data_sources_staging": ["data_sources"],
    "gold_standards_kpis_staging": ["kpis"],
    "gold_vendor_kpis_staging": ["kpis"],
    "gold_standards_intelligence_feeds_staging": ["intelligence_feeds"],
    "gold_vendor_intelligence_feeds_staging": ["intelligence_feeds"],
    "gold_standards_threat_hunting_staging": ["threat_hunting"],
    "gold_vendor_threat_hunting_staging": ["threat_hunting"],
    "gold_standards_network_segments_staging": ["network_segments"],
    "gold_vendor_network_segments_staging": ["network_segments"],
    "gold_standards_risk_profile_staging": ["risk_profile"],
    "gold_vendor_risk_profile_staging": ["risk_profile"],
}


# ==============================================================================
# API Endpoints
# ==============================================================================

@router.get("/structure", response_model=PipelineStructureResponse)
async def get_pipeline_structure(use_live_lineage: bool = False):
    """
    Get the complete pipeline structure including tables, dependencies, and metadata.

    This endpoint provides:
    - List of Lakeflow Declarative Pipelines
    - All tables organized by tier (landing, bronze, silver, gold, ui)
    - Data flow edges between tables
    - Table metadata (row counts, columns when available)

    Args:
        use_live_lineage: If True, attempts to fetch real lineage from pipeline event logs.
                         Falls back to static dependencies if unavailable.
    """
    import os
    try:
        tables = []
        edges = []

        # Try to get real table metadata from Unity Catalog
        table_metadata = {}
        live_lineage = {}  # table_name -> list of input tables

        try:
            w = WorkspaceClient()

            # List tables in the cyberanalytics schema
            catalog_tables = list(w.tables.list(
                catalog_name="ice_cyber",
                schema_name="cyberanalytics"
            ))

            for table in catalog_tables:
                table_metadata[table.name] = {
                    "row_count": getattr(table, "row_count", None),
                    "columns": [{"name": c.name, "type": str(c.type_name)} for c in (table.columns or [])],
                    "last_modified": str(getattr(table, "updated_at", ""))
                }

            # If requested, try to get live lineage from pipeline event logs
            if use_live_lineage:
                warehouse_id = os.environ.get("DATABRICKS_WAREHOUSE_ID", "<WAREHOUSE_ID>")
                try:
                    lineage_query = """
                    WITH pipeline_datasets AS (
                        SELECT DISTINCT
                            details:flow_definition.output_dataset AS table_name,
                            details:flow_definition.input_datasets AS input_tables
                        FROM (
                            SELECT * FROM event_log("807ad04f-d67f-4a1c-ac39-3a49e01d0458")
                            UNION ALL
                            SELECT * FROM event_log("f977bf13-c58f-4225-bf93-c2a5d60b081d")
                        )
                        WHERE event_type = 'flow_definition'
                          AND details:flow_definition.output_dataset IS NOT NULL
                    )
                    SELECT table_name, input_tables FROM pipeline_datasets
                    """
                    result = w.statement_execution.execute_statement(
                        warehouse_id=warehouse_id,
                        statement=lineage_query,
                        wait_timeout="30s"
                    )
                    if result.result and result.result.data_array:
                        import json
                        for row in result.result.data_array:
                            tbl_name = row[0]
                            inputs_json = row[1] if row[1] else "[]"
                            try:
                                inputs = json.loads(inputs_json) if inputs_json else []
                            except:
                                inputs = []
                            live_lineage[tbl_name] = inputs
                        logger.info(f"Loaded live lineage for {len(live_lineage)} tables from pipeline event logs")
                except Exception as lineage_err:
                    logger.warning(f"Could not fetch live lineage: {lineage_err}")

        except Exception as e:
            logger.warning(f"Could not fetch table metadata from Unity Catalog: {e}")

        # Use live lineage if available, otherwise fall back to static dependencies
        # Build table list from dependency graph (prefer live lineage)
        all_tables = set()
        live_outputs = {}  # table -> [tables it feeds into]

        # If we have live lineage, build dependency graph from it
        if live_lineage:
            # Build reverse dependency map (for outputs)
            for tbl, inputs_list in live_lineage.items():
                all_tables.add(tbl)
                for inp in inputs_list:
                    all_tables.add(inp)
                    if inp not in live_outputs:
                        live_outputs[inp] = []
                    live_outputs[inp].append(tbl)
            logger.info(f"Using live lineage data: {len(all_tables)} tables, {len(live_outputs)} with outputs")
        else:
            # Use static dependencies
            for source, targets in TABLE_DEPENDENCIES.items():
                all_tables.add(source)
                all_tables.update(targets)
            logger.info(f"Using static TABLE_DEPENDENCIES: {len(all_tables)} tables")

        for table_name in sorted(all_tables):
            tier = infer_tier(table_name)
            pipeline = infer_pipeline(table_name)
            category = infer_source_category(table_name)
            metadata = table_metadata.get(table_name, {})

            if live_lineage:
                # Use live lineage data
                inputs = live_lineage.get(table_name, [])
                outputs = live_outputs.get(table_name, [])
            else:
                # Find inputs (tables that feed into this one)
                inputs = [src for src, targets in TABLE_DEPENDENCIES.items() if table_name in targets]
                # Find outputs (tables this one feeds into)
                outputs = TABLE_DEPENDENCIES.get(table_name, [])

            tables.append(PipelineTable(
                id=table_name,
                name=table_name,
                display_name=format_display_name(table_name),
                type=tier,
                pipeline=pipeline,
                pipeline_id=KNOWN_PIPELINES.get(pipeline, {}).get("id"),
                source_category=category,
                inputs=inputs,
                outputs=outputs,
                transformations=[],
                aggregations=[],
                description=None,
                row_count=metadata.get("row_count"),
                columns=[TableColumn(**c) for c in metadata.get("columns", [])],
                last_modified=metadata.get("last_modified")
            ))

            # Add edges
            for target in outputs:
                edges.append(PipelineEdge(source=table_name, target=target))

        # Build pipeline info
        pipelines = []
        for name, info in KNOWN_PIPELINES.items():
            pipelines.append(PipelineInfo(
                id=info["id"],
                name=name,
                description=info["description"],
                state=None,
                last_update=None
            ))

        return PipelineStructureResponse(
            pipelines=pipelines,
            tables=tables,
            edges=edges
        )

    except Exception as e:
        logger.error(f"Error getting pipeline structure: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/status", response_model=PipelineStatusResponse)
async def get_pipeline_status():
    """
    Get real-time status of Lakeflow Declarative Pipelines.

    Returns the current state of each pipeline (RUNNING, IDLE, FAILED, etc.)
    and information about the latest update/run.
    """
    try:
        w = WorkspaceClient()
        pipeline_statuses = []

        for name, info in KNOWN_PIPELINES.items():
            try:
                pipeline = w.pipelines.get(info["id"])

                # Get latest update
                latest_update = None
                updates = list(w.pipelines.list_updates(info["id"]).updates or [])
                if updates:
                    latest = updates[0]
                    latest_update = {
                        "update_id": latest.update_id,
                        "state": str(latest.state) if latest.state else None,
                        "creation_time": str(latest.creation_time) if latest.creation_time else None,
                    }

                pipeline_statuses.append({
                    "id": info["id"],
                    "name": name,
                    "state": str(pipeline.state) if pipeline.state else "UNKNOWN",
                    "latest_update": latest_update,
                    "cluster_id": getattr(pipeline, "cluster_id", None),
                    "creator_user_name": getattr(pipeline, "creator_user_name", None),
                })
            except Exception as e:
                logger.warning(f"Could not get status for pipeline {name}: {e}")
                pipeline_statuses.append({
                    "id": info["id"],
                    "name": name,
                    "state": "UNKNOWN",
                    "error": str(e)
                })

        return PipelineStatusResponse(pipelines=pipeline_statuses)

    except Exception as e:
        logger.error(f"Error getting pipeline status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/tables/{table_name}/metadata")
async def get_table_metadata(table_name: str):
    """
    Get detailed metadata for a specific table.

    Returns:
    - Column definitions with types
    - Row count
    - Sample data (first 10 rows)
    - Table properties
    """
    try:
        w = WorkspaceClient()

        # Get table info
        table = w.tables.get(f"ice_cyber.cyberanalytics.{table_name}")

        # Get sample data
        sample_data = []
        try:
            from databricks.sdk.service.sql import StatementState
            statement = w.statement_execution.execute_statement(
                warehouse_id="your-warehouse-id",  # TODO: Get from config
                statement=f"SELECT * FROM ice_cyber.cyberanalytics.{table_name} LIMIT 10"
            )
            if statement.result and statement.result.data_array:
                sample_data = statement.result.data_array
        except Exception as e:
            logger.warning(f"Could not get sample data: {e}")

        return {
            "name": table.name,
            "full_name": table.full_name,
            "table_type": str(table.table_type) if table.table_type else None,
            "row_count": getattr(table, "row_count", None),
            "columns": [
                {
                    "name": c.name,
                    "type": str(c.type_name) if c.type_name else None,
                    "comment": c.comment,
                    "nullable": c.nullable
                }
                for c in (table.columns or [])
            ],
            "properties": table.properties,
            "created_at": str(table.created_at) if table.created_at else None,
            "updated_at": str(table.updated_at) if table.updated_at else None,
            "sample_data": sample_data
        }

    except Exception as e:
        logger.error(f"Error getting table metadata for {table_name}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/lineage")
async def get_pipeline_lineage():
    """
    Get real pipeline lineage from Lakeflow Declarative Pipelines system tables.

    This queries the pipeline event logs to extract actual table dependencies
    based on how data flows through the pipeline at runtime.

    Returns tables discovered from the pipeline with their real upstream/downstream dependencies.
    """
    import os
    try:
        w = WorkspaceClient()
        warehouse_id = os.environ.get("DATABRICKS_WAREHOUSE_ID", "<WAREHOUSE_ID>")

        # Query the pipeline event log for lineage information
        # This uses the pipeline's event log tables that track data flow
        lineage_query = """
        WITH pipeline_datasets AS (
            -- Get all datasets (tables) from both pipelines
            SELECT DISTINCT
                details:flow_definition.output_dataset AS table_name,
                details:flow_definition.input_datasets AS input_tables,
                details:flow_definition.flow_type AS flow_type
            FROM (
                SELECT * FROM event_log("807ad04f-d67f-4a1c-ac39-3a49e01d0458")
                UNION ALL
                SELECT * FROM event_log("f977bf13-c58f-4225-bf93-c2a5d60b081d")
            )
            WHERE event_type = 'flow_definition'
              AND details:flow_definition.output_dataset IS NOT NULL
        )
        SELECT
            table_name,
            input_tables,
            flow_type
        FROM pipeline_datasets
        WHERE table_name IS NOT NULL
        ORDER BY table_name
        """

        lineage_data = []
        try:
            # Execute query against the pipelines
            result = w.statement_execution.execute_statement(
                warehouse_id=warehouse_id,
                statement=lineage_query,
                wait_timeout="30s"
            )

            if result.result and result.result.data_array:
                for row in result.result.data_array:
                    table_name = row[0]
                    input_tables = row[1] if row[1] else "[]"
                    flow_type = row[2]

                    # Parse input_tables JSON array
                    import json
                    try:
                        inputs = json.loads(input_tables) if input_tables else []
                    except:
                        inputs = []

                    lineage_data.append({
                        "table_name": table_name,
                        "inputs": inputs,
                        "flow_type": flow_type
                    })
        except Exception as query_error:
            logger.warning(f"Could not query pipeline lineage from event_log: {query_error}")
            # Fall back to querying Unity Catalog table properties
            lineage_data = await _get_lineage_from_catalog(w)

        # Also get tables from Unity Catalog that might not be in the pipeline
        catalog_tables = []
        try:
            for table in w.tables.list(catalog_name="ice_cyber", schema_name="cyberanalytics"):
                catalog_tables.append({
                    "name": table.name,
                    "type": str(table.table_type) if table.table_type else None,
                    "row_count": getattr(table, "row_count", None),
                    "properties": table.properties or {}
                })
        except Exception as e:
            logger.warning(f"Could not list catalog tables: {e}")

        return {
            "source": "dlt_event_log" if lineage_data else "catalog",
            "lineage": lineage_data,
            "catalog_tables": catalog_tables,
            "pipelines": list(KNOWN_PIPELINES.keys())
        }

    except Exception as e:
        logger.error(f"Error getting pipeline lineage: {e}")
        raise HTTPException(status_code=500, detail=str(e))


async def _get_lineage_from_catalog(w: WorkspaceClient):
    """Fallback: infer lineage from table properties and naming conventions."""
    lineage = []
    try:
        for table in w.tables.list(catalog_name="ice_cyber", schema_name="cyberanalytics"):
            props = table.properties or {}

            # Check for pipeline properties that indicate upstream tables
            upstream = props.get("pipelines.pipelineId") or props.get("delta.enableDeletionVectors")

            lineage.append({
                "table_name": table.name,
                "inputs": [],  # Would need to parse the pipeline definition
                "flow_type": props.get("quality", "unknown"),
                "properties": props
            })
    except Exception as e:
        logger.warning(f"Lineage fallback failed: {e}")

    return lineage


@router.get("/summary")
async def get_pipeline_summary():
    """
    Get a summary of the pipeline including counts by tier and category.

    Returns:
    - Total table counts by tier (bronze, silver, gold)
    - Table counts by source category (cloud, endpoint, identity, network, standards)
    - Pipeline health status
    """
    try:
        structure = await get_pipeline_structure()

        # Count by tier
        tier_counts = {}
        for table in structure.tables:
            tier = table.type
            tier_counts[tier] = tier_counts.get(tier, 0) + 1

        # Count by category
        category_counts = {}
        for table in structure.tables:
            if table.source_category:
                category_counts[table.source_category] = category_counts.get(table.source_category, 0) + 1

        # Count by pipeline
        pipeline_counts = {}
        for table in structure.tables:
            pipeline_counts[table.pipeline] = pipeline_counts.get(table.pipeline, 0) + 1

        return {
            "total_tables": len(structure.tables),
            "total_edges": len(structure.edges),
            "tier_counts": tier_counts,
            "category_counts": category_counts,
            "pipeline_counts": pipeline_counts,
            "pipelines": [
                {"id": p.id, "name": p.name, "description": p.description}
                for p in structure.pipelines
            ]
        }

    except Exception as e:
        logger.error(f"Error getting pipeline summary: {e}")
        raise HTTPException(status_code=500, detail=str(e))
