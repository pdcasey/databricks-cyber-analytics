# Databricks notebook source
# MAGIC %md
# MAGIC # Reverse-sync Lakebase scenario data into UC Delta
# MAGIC
# MAGIC The full Volt Typhoon / ERCOT scenario data lives only in the reused
# MAGIC `<LAKEBASE_INSTANCE>` Lakebase instance (~93k alerts). The `ice_cyber` UC Delta
# MAGIC tables only hold a small seed (~195 alerts). The dashboard reads Lakebase; the
# MAGIC deployed brick agents read UC Delta (via UC functions), so they tell different
# MAGIC stories.
# MAGIC
# MAGIC This notebook copies the five tables the agent tools use from Lakebase into the
# MAGIC `ice_cyber.cyberanalytics` UC Delta tables, casting to the column types the UC
# MAGIC functions expect. One-time snapshot — re-run if the Lakebase scenario is
# MAGIC refreshed.

# COMMAND ----------

# The serverless base image ships an older databricks-sdk without `w.database`
# (the Lakebase credential API). Upgrade before importing the SDK.
# MAGIC %pip install --upgrade -q "databricks-sdk>=0.55.0"
# MAGIC dbutils.library.restartPython()

# COMMAND ----------

import uuid
from databricks.sdk import WorkspaceClient

CATALOG = "ice_cyber"
SCHEMA = "cyberanalytics"
LAKEBASE_INSTANCE = "<LAKEBASE_INSTANCE>"
LAKEBASE_HOST = "<LAKEBASE_HOST>"

w = WorkspaceClient()
user = spark.sql("SELECT current_user()").collect()[0][0]
cred = w.database.generate_database_credential(
    request_id=str(uuid.uuid4()), instance_names=[LAKEBASE_INSTANCE]
)
token = cred.token

jdbc_url = f"jdbc:postgresql://{LAKEBASE_HOST}:5432/databricks_postgres?sslmode=require"
print(f"Connecting as {user} to {LAKEBASE_HOST}")

# COMMAND ----------

# Per-table pushdown SELECTs from Lakebase, casting to the UC Delta / UC-function
# column contracts (jsonb -> text, date -> timestamp; drop Lakebase-only columns
# the agent tools do not use: threat_actors.aliases, investigations.tags).
QUERIES = {
    "alerts": """
        SELECT id, alert_type, urgency, message, source, event_time, status, created_at, updated_at
        FROM cyberanalytics.alerts
    """,
    "notable_events": """
        SELECT id, event_time, urgency, status, owner, title, source, destination,
               security_domain, event_count, created_at, updated_at
        FROM cyberanalytics.notable_events
    """,
    "investigations": """
        SELECT id, title, status, priority, lead, created_date, updated_date,
               events_count, progress, description, created_at, updated_at
        FROM cyberanalytics.investigations
    """,
    "iocs": """
        SELECT id, ioc_type, value, threat_level, confidence, source,
               first_seen::timestamp AS first_seen, last_seen::timestamp AS last_seen,
               tags::text AS tags, hits, created_at, updated_at
        FROM cyberanalytics.iocs
    """,
    "threat_actors": """
        SELECT id, name, origin, motivation, target_sectors::text AS target_sectors,
               techniques::text AS techniques, is_active, threat_level,
               last_activity::timestamp AS last_activity, created_at, updated_at
        FROM cyberanalytics.threat_actors
    """,
}

# COMMAND ----------

def read_lakebase(query: str):
    return (
        spark.read.format("jdbc")
        .option("url", jdbc_url)
        .option("query", query)
        .option("user", user)
        .option("password", token)
        .option("driver", "org.postgresql.Driver")
        .load()
    )


for name, q in QUERIES.items():
    df = read_lakebase(q)
    n = df.count()
    (df.write.mode("overwrite").option("overwriteSchema", "true")
        .saveAsTable(f"{CATALOG}.{SCHEMA}.{name}"))
    print(f"Copied {name}: {n} rows -> {CATALOG}.{SCHEMA}.{name}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Verify UC Delta now matches Lakebase

# COMMAND ----------

display(spark.sql(f"""
    SELECT 'alerts' AS tbl, COUNT(*) AS rows,
           SUM(CASE WHEN LOWER(urgency)='critical' THEN 1 ELSE 0 END) AS critical
    FROM {CATALOG}.{SCHEMA}.alerts
    UNION ALL SELECT 'notable_events', COUNT(*),
           SUM(CASE WHEN LOWER(urgency)='critical' THEN 1 ELSE 0 END) FROM {CATALOG}.{SCHEMA}.notable_events
    UNION ALL SELECT 'iocs', COUNT(*), NULL FROM {CATALOG}.{SCHEMA}.iocs
    UNION ALL SELECT 'threat_actors', COUNT(*), NULL FROM {CATALOG}.{SCHEMA}.threat_actors
    UNION ALL SELECT 'investigations', COUNT(*), NULL FROM {CATALOG}.{SCHEMA}.investigations
"""))

# COMMAND ----------

# Sanity-check a couple of the agent tool functions against the refreshed data.
display(spark.sql(f"SELECT * FROM {CATALOG}.{SCHEMA}.get_soc_workload_summary()"))
display(spark.sql(f"SELECT * FROM {CATALOG}.{SCHEMA}.get_ioc_statistics()"))
