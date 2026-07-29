# Databricks notebook source
# MAGIC %pip install -q "psycopg[binary]" "databricks-sdk>=0.74.0"
# COMMAND ----------
# MAGIC %restart_python

# COMMAND ----------

import uuid, json, psycopg
from databricks.sdk import WorkspaceClient

debug = {}
try:
    w = WorkspaceClient()
    debug["user"] = w.current_user.me().user_name
    cred = w.database.generate_database_credential(
        request_id=str(uuid.uuid4()), instance_names=["<LAKEBASE_INSTANCE>"]
    )
    conn = psycopg.connect(
        host="<LAKEBASE_HOST>",
        port=5432, dbname="databricks_postgres",
        user=debug["user"], password=cred.token, sslmode="require", autocommit=True,
    )
    with conn.cursor() as cur:
        # Existing count
        cur.execute("SELECT COUNT(*) FROM cyberanalytics.mitre_data_sources")
        debug["before"] = cur.fetchone()[0]

        # Insert one row
        try:
            cur.execute(
                "INSERT INTO cyberanalytics.mitre_data_sources (data_source_id, name, description, platforms) VALUES (%s, %s, %s, %s)",
                ("DS-DEBUG", "Debug Row", "test", ["Linux"]),
            )
            debug["insert_ok"] = True
        except Exception as e:
            debug["insert_ok"] = False
            debug["insert_err"] = str(e)[:300]

        cur.execute("SELECT COUNT(*) FROM cyberanalytics.mitre_data_sources")
        debug["after"] = cur.fetchone()[0]

        cur.execute("SELECT current_database(), current_schema, current_user")
        r = cur.fetchone()
        debug["db_info"] = {"db": r[0], "schema": r[1], "user": r[2]}

        # Try also INSERT into the same row via TRUNCATE→INSERT pattern with multiple rows
        cur.execute("TRUNCATE cyberanalytics.mitre_data_sources")
        cur.execute(
            "INSERT INTO cyberanalytics.mitre_data_sources (data_source_id, name, description, platforms) VALUES (%s, %s, %s, %s), (%s, %s, %s, %s)",
            ("DS-X", "Test X", "x", ["Linux"], "DS-Y", "Test Y", "y", ["Windows"]),
        )
        cur.execute("SELECT COUNT(*) FROM cyberanalytics.mitre_data_sources")
        debug["after_2"] = cur.fetchone()[0]

        cur.execute("SELECT data_source_id, name FROM cyberanalytics.mitre_data_sources")
        debug["rows"] = [(r[0], r[1]) for r in cur.fetchall()]
    conn.close()
except Exception as e:
    debug["fatal"] = str(e)[:400]

print(json.dumps(debug, indent=2, default=str))
dbutils.notebook.exit(json.dumps(debug, default=str))
