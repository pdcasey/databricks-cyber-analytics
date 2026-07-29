# Databricks notebook source
# MAGIC %pip install psycopg[binary] databricks-sdk>=0.74.0 -q
# COMMAND ----------
# MAGIC %restart_python

# COMMAND ----------

import uuid, psycopg
from databricks.sdk import WorkspaceClient

w = WorkspaceClient()
user = w.current_user.me().user_name
cred = w.database.generate_database_credential(request_id=str(uuid.uuid4()), instance_names=["<LAKEBASE_INSTANCE>"])
conn = psycopg.connect(
    host="<LAKEBASE_HOST>",
    port=5432, dbname="databricks_postgres", user=user, password=cred.token,
    sslmode="require", autocommit=True,
)
with conn.cursor() as cur:
    cur.execute("""
        SELECT table_name, column_name, data_type
        FROM information_schema.columns
        WHERE table_schema = 'cyberanalytics'
        ORDER BY table_name, ordinal_position
    """)
    cur_t = None
    for t, c, d in cur.fetchall():
        if t != cur_t:
            print(f"\n--- {t} ---")
            cur_t = t
        print(f"  {c}: {d}")
conn.close()
