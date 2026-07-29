# Databricks notebook source
# MAGIC %pip install -q "psycopg[binary]" "databricks-sdk>=0.74.0"
# COMMAND ----------
# MAGIC %restart_python

# COMMAND ----------

import uuid, json, psycopg
from databricks.sdk import WorkspaceClient

# Match the reference volumeByCategory exactly (sums to 500 TB/day = the Data Ingestion
# Rate KPI on the dashboard). Distribute each category total evenly across the
# sources that already exist in that category.
TARGET = {
    "Cloud":    180.0,
    "Endpoint": 125.0,
    "Network":  100.0,
    "Identity":  60.0,
    "Business":  35.0,
    # Format-tagged categories ("Syslog", "CEF", "OCSF") get 0 — they're a
    # format dimension, not a sourcing category, per the reference data.
}

w = WorkspaceClient()
user = w.current_user.me().user_name
cred = w.database.generate_database_credential(
    request_id=str(uuid.uuid4()), instance_names=["<LAKEBASE_INSTANCE>"]
)
conn = psycopg.connect(
    host="<LAKEBASE_HOST>",
    port=5432, dbname="databricks_postgres",
    user=user, password=cred.token, sslmode="require", autocommit=True,
)

result = {"per_category": {}, "updated": 0}
with conn.cursor() as cur:
    cur.execute("SELECT category, COUNT(*) FROM cyberanalytics.data_sources GROUP BY category")
    cat_counts = dict(cur.fetchall())

    for cat, total in TARGET.items():
        n = cat_counts.get(cat, 0)
        if n == 0:
            # Inject one synthetic row so the category appears in volumeByCategory
            cur.execute(
                "INSERT INTO cyberanalytics.data_sources (id, name, category, status, volume_tb_per_day, latency_seconds, color, created_at, updated_at) "
                "VALUES (%s, %s, %s, 'Active', %s, 1, '#3B82F6', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP) ON CONFLICT (id) DO NOTHING",
                (f"ds-{cat.lower()}-rollup", f"{cat} (rollup)", cat, total),
            )
            result["per_category"][cat] = {"created": 1, "each": total}
        else:
            per = round(total / n, 2)
            cur.execute(
                "UPDATE cyberanalytics.data_sources SET volume_tb_per_day = %s, status = 'Active', latency_seconds = 1, updated_at = CURRENT_TIMESTAMP WHERE category = %s",
                (per, cat),
            )
            result["per_category"][cat] = {"n": n, "each": per, "total": total}
            result["updated"] += cur.rowcount

    # Zero out the format-tagged categories' volume so they don't double-count
    # in the dashboard rollup.
    cur.execute(
        "UPDATE cyberanalytics.data_sources SET volume_tb_per_day = 0 WHERE category IN ('Syslog', 'CEF', 'OCSF')"
    )
    result["zeroed_format_categories"] = cur.rowcount

    # Re-grant in case the new rollup rows trigger any privilege gap
    cur.execute('GRANT SELECT ON cyberanalytics.data_sources TO "266f633e-edfc-4326-8d82-e2ac85e1f374"')

    # Verify
    cur.execute("SELECT category, COUNT(*), ROUND(SUM(volume_tb_per_day)::numeric, 1) FROM cyberanalytics.data_sources GROUP BY category ORDER BY 3 DESC NULLS LAST")
    result["final"] = [{"category": r[0], "n": r[1], "total_tb": float(r[2] or 0)} for r in cur.fetchall()]

conn.close()
print(json.dumps(result, indent=2, default=str))
dbutils.notebook.exit(json.dumps(result, default=str))
