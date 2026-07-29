# Databricks notebook source
# MAGIC %pip install psycopg[binary] databricks-sdk>=0.74.0 -q
# COMMAND ----------
# MAGIC %restart_python

# COMMAND ----------

import uuid, psycopg
from databricks.sdk import WorkspaceClient

SP_ROLE = "<APP_SP_ID>"  # cyber-analytics app service principal
SCHEMA = "cyberanalytics"

w = WorkspaceClient()
user = w.current_user.me().user_name
cred = w.database.generate_database_credential(
    request_id=str(uuid.uuid4()), instance_names=["<LAKEBASE_INSTANCE>"]
)
conn = psycopg.connect(
    host="<LAKEBASE_HOST>",
    port=5432, dbname="databricks_postgres", user=user, password=cred.token,
    sslmode="require", autocommit=True,
)
with conn.cursor() as cur:
    # Register the SP as a federated Lakebase Postgres role first. This is required
    # before it can authenticate via OAuth — a plain `CREATE ROLE` is NOT enough
    # (Postgres would reject the SP's token with "password authentication failed").
    # No-op if the role is already registered.
    cur.execute("SELECT 1 FROM databricks_list_roles_impl() WHERE role_name = %s", (SP_ROLE,))
    if cur.fetchone() is None:
        cur.execute("SELECT databricks_create_role(%s, 'service_principal')", (SP_ROLE,))
    cur.execute(f'GRANT USAGE ON SCHEMA {SCHEMA} TO "{SP_ROLE}"')
    cur.execute(f'GRANT SELECT ON ALL TABLES IN SCHEMA {SCHEMA} TO "{SP_ROLE}"')
    cur.execute(f'ALTER DEFAULT PRIVILEGES IN SCHEMA {SCHEMA} GRANT SELECT ON TABLES TO "{SP_ROLE}"')
print(f"Granted USAGE/SELECT on {SCHEMA} to {SP_ROLE}")
conn.close()
