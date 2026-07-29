"""Data Viewer API endpoints for browsing Lakebase and Unity Catalog tables."""
import os
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import text
import logging

from app.db.session import get_db

router = APIRouter(prefix="/data", tags=["Data Viewer"])
logger = logging.getLogger(__name__)


class QueryRequest(BaseModel):
    """SQL query request model."""
    query: str
    limit: int = 1000


class QueryResponse(BaseModel):
    """SQL query response model."""
    columns: List[str]
    rows: List[Dict[str, Any]]
    row_count: int
    error: Optional[str] = None


class CatalogInfo(BaseModel):
    """Catalog information."""
    name: str
    source: str = "lakebase"  # "lakebase" or "unity_catalog"


class SchemaInfo(BaseModel):
    """Schema information."""
    name: str
    catalog: str


class TableInfo(BaseModel):
    """Table information."""
    name: str
    schema_name: str
    catalog: str
    table_type: Optional[str] = None
    row_count: Optional[int] = None


class ColumnInfo(BaseModel):
    """Column information."""
    name: str
    type: str
    nullable: bool = True
    comment: Optional[str] = None


class TableDetailsResponse(BaseModel):
    """Table details with columns and sample data."""
    name: str
    schema_name: str
    catalog: str
    columns: List[Dict[str, Any]]
    row_count: int
    sample_data: List[Dict[str, Any]]


# =============================================================================
# Unity Catalog Endpoints (Delta Tables)
# =============================================================================

def get_workspace_client():
    """
    Get Databricks WorkspaceClient.

    In a Databricks App, the SDK automatically uses the app's service principal
    credentials via environment variables set by the platform.
    """
    from databricks.sdk import WorkspaceClient

    # In Databricks Apps, don't pass host - let SDK auto-configure from env
    # The platform sets DATABRICKS_HOST and authentication tokens automatically
    return WorkspaceClient()


@router.get("/unity/catalogs", response_model=List[CatalogInfo])
async def get_unity_catalogs():
    """
    Get list of Unity Catalog catalogs from Databricks.
    """
    try:
        w = get_workspace_client()
        catalogs = []
        for cat in w.catalogs.list():
            catalogs.append(CatalogInfo(name=cat.name, source="unity_catalog"))
        return catalogs
    except Exception as e:
        logger.error(f"Error fetching Unity catalogs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/unity/schemas/{catalog}", response_model=List[SchemaInfo])
async def get_unity_schemas(catalog: str):
    """
    Get list of schemas in a Unity Catalog catalog.
    """
    try:
        w = get_workspace_client()
        schemas = []
        for schema in w.schemas.list(catalog_name=catalog):
            schemas.append(SchemaInfo(name=schema.name, catalog=catalog))
        return schemas
    except Exception as e:
        logger.error(f"Error fetching Unity schemas: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/unity/tables/{catalog}/{schema}", response_model=List[TableInfo])
async def get_unity_tables(catalog: str, schema: str):
    """
    Get list of tables in a Unity Catalog schema.
    """
    try:
        w = get_workspace_client()
        tables = []
        for tbl in w.tables.list(catalog_name=catalog, schema_name=schema):
            tables.append(TableInfo(
                name=tbl.name,
                schema_name=schema,
                catalog=catalog,
                table_type=str(tbl.table_type) if tbl.table_type else None,
                row_count=None  # Row count requires a query
            ))
        return tables
    except Exception as e:
        logger.error(f"Error fetching Unity tables: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/unity/table/{catalog}/{schema}/{table}")
async def get_unity_table_details(catalog: str, schema: str, table: str):
    """
    Get detailed information about a Unity Catalog table including columns.
    """
    try:
        w = get_workspace_client()
        tbl = w.tables.get(full_name=f"{catalog}.{schema}.{table}")

        columns = []
        if tbl.columns:
            for col in tbl.columns:
                columns.append({
                    "name": col.name,
                    "type": str(col.type_name) if col.type_name else col.type_text,
                    "nullable": col.nullable if col.nullable is not None else True,
                    "comment": col.comment
                })

        return {
            "name": tbl.name,
            "schema_name": schema,
            "catalog": catalog,
            "table_type": str(tbl.table_type) if tbl.table_type else None,
            "storage_location": tbl.storage_location,
            "data_source_format": str(tbl.data_source_format) if tbl.data_source_format else None,
            "columns": columns,
            "comment": tbl.comment,
            "created_at": tbl.created_at,
            "updated_at": tbl.updated_at,
        }
    except Exception as e:
        logger.error(f"Error fetching Unity table details: {e}")
        raise HTTPException(status_code=500, detail=str(e))


def strip_sql_comments(query: str) -> str:
    """Strip SQL comments from a query for validation purposes."""
    import re
    # Remove single-line comments (-- comment)
    query = re.sub(r'--.*$', '', query, flags=re.MULTILINE)
    # Remove multi-line comments (/* comment */)
    query = re.sub(r'/\*.*?\*/', '', query, flags=re.DOTALL)
    return query.strip()


@router.post("/unity/query", response_model=QueryResponse)
async def execute_unity_query(request: QueryRequest):
    """
    Execute a SQL query against Unity Catalog using Databricks SQL.

    Note: Only SELECT queries are allowed for safety.
    """
    query = request.query.strip()

    # Strip comments for validation
    query_for_validation = strip_sql_comments(query)

    # Security check - only allow SELECT queries
    if not query_for_validation.upper().startswith("SELECT"):
        raise HTTPException(
            status_code=400,
            detail="Only SELECT queries are allowed"
        )

    # Check for dangerous keywords
    dangerous_keywords = ["DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "CREATE", "TRUNCATE", "GRANT", "REVOKE"]
    query_upper = query.upper()
    for keyword in dangerous_keywords:
        if keyword in query_upper:
            raise HTTPException(
                status_code=400,
                detail=f"Query contains disallowed keyword: {keyword}"
            )

    try:
        # Add LIMIT if not present
        if "LIMIT" not in query.upper():
            query = f"{query} LIMIT {request.limit}"

        warehouse_id = os.environ.get("DATABRICKS_WAREHOUSE_ID", "")
        logger.info(f"Executing query with warehouse_id: '{warehouse_id}'")

        if not warehouse_id:
            return QueryResponse(
                columns=[],
                rows=[],
                row_count=0,
                error="DATABRICKS_WAREHOUSE_ID environment variable not set. Configure it in app.yaml."
            )

        w = get_workspace_client()

        # Execute query using statement execution API
        result = w.statement_execution.execute_statement(
            warehouse_id=warehouse_id,
            statement=query,
            wait_timeout="30s"
        )

        if result.status and result.status.state:
            state = str(result.status.state)
            if "FAILED" in state:
                error_msg = result.status.error.message if result.status.error else "Query failed"
                return QueryResponse(columns=[], rows=[], row_count=0, error=error_msg)

        columns = []
        rows = []

        if result.manifest and result.manifest.schema and result.manifest.schema.columns:
            columns = [col.name for col in result.manifest.schema.columns]

        if result.result and result.result.data_array:
            for row_data in result.result.data_array:
                row_dict = {}
                for i, col in enumerate(columns):
                    row_dict[col] = row_data[i] if i < len(row_data) else None
                rows.append(row_dict)

        return QueryResponse(
            columns=columns,
            rows=rows,
            row_count=len(rows)
        )
    except Exception as e:
        logger.error(f"Unity query execution error: {e}")
        return QueryResponse(
            columns=[],
            rows=[],
            row_count=0,
            error=str(e)
        )


@router.post("/unity/pipeline-schemas")
async def get_pipeline_table_schemas(table_names: List[str]):
    """
    Get schemas for multiple Unity Catalog tables at once.
    Used by the Pipeline Visualization page to fetch column definitions dynamically.

    Args:
        table_names: List of table names in format "catalog.schema.table" or just "table"
                    If just table name, uses default catalog/schema: ice_cyber.cyberanalytics

    Returns:
        Dict mapping table name to list of columns with name, type, nullable, comment
    """
    try:
        w = get_workspace_client()
        default_catalog = "ice_cyber"
        default_schema = "cyberanalytics"

        results = {}

        for table_name in table_names:
            try:
                # Parse table name - could be "catalog.schema.table" or just "table"
                parts = table_name.split(".")
                if len(parts) == 3:
                    catalog, schema, table = parts
                elif len(parts) == 2:
                    catalog = default_catalog
                    schema, table = parts
                else:
                    catalog = default_catalog
                    schema = default_schema
                    table = table_name

                full_name = f"{catalog}.{schema}.{table}"

                try:
                    tbl = w.tables.get(full_name=full_name)

                    columns = []
                    if tbl.columns:
                        for col in tbl.columns:
                            # Convert type_name enum to clean string (e.g., "ColumnTypeName.STRING" -> "STRING")
                            type_str = col.type_text or "STRING"
                            if col.type_name:
                                type_name_str = str(col.type_name)
                                # Extract just the type name from enum format
                                if "." in type_name_str:
                                    type_str = type_name_str.split(".")[-1]
                                else:
                                    type_str = type_name_str
                            columns.append({
                                "name": col.name,
                                "type": type_str,
                                "nullable": col.nullable if col.nullable is not None else True,
                                "comment": col.comment or ""
                            })

                    results[table_name] = {
                        "columns": columns,
                        "full_name": full_name,
                        "exists": True
                    }
                except Exception as e:
                    # Table doesn't exist or can't be accessed
                    logger.warning(f"Could not fetch schema for {full_name}: {e}")
                    results[table_name] = {
                        "columns": [],
                        "full_name": full_name,
                        "exists": False,
                        "error": str(e)
                    }
            except Exception as e:
                results[table_name] = {
                    "columns": [],
                    "exists": False,
                    "error": str(e)
                }

        return results
    except Exception as e:
        logger.error(f"Error fetching pipeline schemas: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# =============================================================================
# Lakebase Endpoints (PostgreSQL)
# =============================================================================

@router.get("/lakebase/catalogs", response_model=List[CatalogInfo])
async def get_lakebase_catalogs(db: Session = Depends(get_db)):
    """
    Get list of available Lakebase catalogs.
    """
    # Lakebase uses a fixed catalog structure
    return [
        CatalogInfo(name="<LAKEBASE_INSTANCE>-managed", source="lakebase")
    ]


@router.get("/lakebase/schemas/{catalog}", response_model=List[SchemaInfo])
async def get_lakebase_schemas(catalog: str, db: Session = Depends(get_db)):
    """
    Get list of schemas in Lakebase.
    """
    try:
        result = db.execute(text("""
            SELECT schema_name
            FROM information_schema.schemata
            WHERE schema_name NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
            ORDER BY schema_name
        """))

        schemas = []
        for row in result.fetchall():
            schemas.append(SchemaInfo(name=row[0], catalog=catalog))

        return schemas
    except Exception as e:
        logger.error(f"Error fetching Lakebase schemas: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/lakebase/tables/{catalog}/{schema}", response_model=List[TableInfo])
async def get_lakebase_tables(catalog: str, schema: str, db: Session = Depends(get_db)):
    """
    Get list of tables in a Lakebase schema.
    """
    try:
        result = db.execute(text("""
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = :schema
            AND table_type = 'BASE TABLE'
            ORDER BY table_name
        """), {"schema": schema})

        tables = []
        for row in result.fetchall():
            table_name = row[0]
            try:
                count_result = db.execute(text(f'SELECT COUNT(*) FROM "{schema}"."{table_name}"'))
                row_count = count_result.scalar()
            except Exception:
                row_count = None

            tables.append(TableInfo(
                name=table_name,
                schema_name=schema,
                catalog=catalog,
                table_type="TABLE",
                row_count=row_count
            ))

        return tables
    except Exception as e:
        logger.error(f"Error fetching Lakebase tables: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/lakebase/table/{catalog}/{schema}/{table}", response_model=TableDetailsResponse)
async def get_lakebase_table_details(
    catalog: str,
    schema: str,
    table: str,
    db: Session = Depends(get_db)
):
    """
    Get detailed information about a Lakebase table including columns and sample data.
    """
    try:
        columns_result = db.execute(text("""
            SELECT column_name, data_type, is_nullable, column_default
            FROM information_schema.columns
            WHERE table_schema = :schema AND table_name = :table
            ORDER BY ordinal_position
        """), {"schema": schema, "table": table})

        columns = []
        for row in columns_result.fetchall():
            columns.append({
                "name": row[0],
                "type": row[1],
                "nullable": row[2] == "YES",
                "default": row[3]
            })

        count_result = db.execute(text(f'SELECT COUNT(*) FROM "{schema}"."{table}"'))
        row_count = count_result.scalar()

        sample_result = db.execute(text(f'SELECT * FROM "{schema}"."{table}" LIMIT 100'))
        column_names = sample_result.keys()
        sample_data = []
        for row in sample_result.fetchall():
            row_dict = {}
            for i, col in enumerate(column_names):
                value = row[i]
                if hasattr(value, 'isoformat'):
                    value = value.isoformat()
                row_dict[col] = value
            sample_data.append(row_dict)

        return TableDetailsResponse(
            name=table,
            schema_name=schema,
            catalog=catalog,
            columns=columns,
            row_count=row_count,
            sample_data=sample_data
        )
    except Exception as e:
        logger.error(f"Error fetching Lakebase table details: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/lakebase/query", response_model=QueryResponse)
async def execute_lakebase_query(request: QueryRequest, db: Session = Depends(get_db)):
    """
    Execute a SQL query against Lakebase.

    Note: Only SELECT queries are allowed for safety.
    """
    query = request.query.strip()

    # Strip comments for validation
    query_for_validation = strip_sql_comments(query)

    if not query_for_validation.upper().startswith("SELECT"):
        raise HTTPException(
            status_code=400,
            detail="Only SELECT queries are allowed"
        )

    dangerous_keywords = ["DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "CREATE", "TRUNCATE", "GRANT", "REVOKE"]
    query_upper = query_for_validation.upper()
    for keyword in dangerous_keywords:
        if keyword in query_upper:
            raise HTTPException(
                status_code=400,
                detail=f"Query contains disallowed keyword: {keyword}"
            )

    try:
        if "LIMIT" not in query_for_validation.upper():
            query = f"{query} LIMIT {request.limit}"

        result = db.execute(text(query))
        columns = list(result.keys())

        rows = []
        for row in result.fetchall():
            row_dict = {}
            for i, col in enumerate(columns):
                value = row[i]
                if hasattr(value, 'isoformat'):
                    value = value.isoformat()
                row_dict[col] = value
            rows.append(row_dict)

        return QueryResponse(
            columns=columns,
            rows=rows,
            row_count=len(rows)
        )
    except Exception as e:
        logger.error(f"Lakebase query execution error: {e}")
        return QueryResponse(
            columns=[],
            rows=[],
            row_count=0,
            error=str(e)
        )


# =============================================================================
# Legacy endpoints (keep for backward compatibility)
# =============================================================================

@router.get("/catalogs", response_model=List[CatalogInfo])
async def get_catalogs(db: Session = Depends(get_db)):
    """Legacy endpoint - returns Lakebase catalogs."""
    return await get_lakebase_catalogs(db)


@router.get("/schemas/{catalog}", response_model=List[SchemaInfo])
async def get_schemas(catalog: str, db: Session = Depends(get_db)):
    """Legacy endpoint - returns Lakebase schemas."""
    return await get_lakebase_schemas(catalog, db)


@router.get("/tables/{catalog}/{schema}", response_model=List[TableInfo])
async def get_tables(catalog: str, schema: str, db: Session = Depends(get_db)):
    """Legacy endpoint - returns Lakebase tables."""
    return await get_lakebase_tables(catalog, schema, db)


@router.get("/table/{catalog}/{schema}/{table}", response_model=TableDetailsResponse)
async def get_table_details(catalog: str, schema: str, table: str, db: Session = Depends(get_db)):
    """Legacy endpoint - returns Lakebase table details."""
    return await get_lakebase_table_details(catalog, schema, table, db)


@router.post("/query", response_model=QueryResponse)
async def execute_query(request: QueryRequest, db: Session = Depends(get_db)):
    """Legacy endpoint - executes Lakebase query."""
    return await execute_lakebase_query(request, db)
