# Databricks notebook source
# MAGIC %md
# MAGIC # Initialize Lakebase Postgres Schema for cyber-analytics
# MAGIC
# MAGIC Creates the `cyberanalytics` schema and UI tables on <LAKEBASE_INSTANCE> so the
# MAGIC FastAPI app can query them. Schemas match the SELECT statements in
# MAGIC `app/services/database.py` and the INSERT shapes used by
# MAGIC `scripts/seed_volt_typhoon.py`.
# MAGIC
# MAGIC Run this **once** before `seed_volt_typhoon.py`.

# COMMAND ----------

# MAGIC %pip install psycopg[binary] databricks-sdk>=0.74.0 -q
# COMMAND ----------
# MAGIC %restart_python

# COMMAND ----------

import os
import uuid
import psycopg
from databricks.sdk import WorkspaceClient

LAKEBASE_INSTANCE = "<LAKEBASE_INSTANCE>"
LAKEBASE_HOST = "<LAKEBASE_HOST>"
LAKEBASE_DB = "databricks_postgres"
SCHEMA = "cyberanalytics"

w = WorkspaceClient()
user = w.current_user.me().user_name
cred = w.database.generate_database_credential(
    request_id=str(uuid.uuid4()),
    instance_names=[LAKEBASE_INSTANCE],
)
oauth_token = cred.token

conn = psycopg.connect(
    host=LAKEBASE_HOST,
    port=5432,
    dbname=LAKEBASE_DB,
    user=user,
    password=oauth_token,
    sslmode="require",
    autocommit=True,
)
print(f"Connected to {LAKEBASE_HOST}/{LAKEBASE_DB} as {user}")

# COMMAND ----------

with conn.cursor() as cur:
    cur.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")
    cur.execute(f"CREATE SCHEMA {SCHEMA}")
    print(f"Schema {SCHEMA} recreated from scratch")

# COMMAND ----------

DDL = f"""
CREATE TABLE IF NOT EXISTS {SCHEMA}.alerts (
    id BIGINT PRIMARY KEY,
    alert_type VARCHAR(100),
    urgency VARCHAR(50),
    message TEXT,
    source VARCHAR(200),
    event_time TIMESTAMP,
    status VARCHAR(50),
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.iocs (
    id VARCHAR(100) PRIMARY KEY,
    ioc_type VARCHAR(100),
    value TEXT,
    threat_level VARCHAR(50),
    confidence INT,
    source VARCHAR(200),
    first_seen DATE,
    last_seen DATE,
    tags JSONB,
    hits INT,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.threat_actors (
    id VARCHAR(100) PRIMARY KEY,
    name VARCHAR(200),
    aliases JSONB,
    origin VARCHAR(200),
    motivation VARCHAR(200),
    target_sectors JSONB,
    techniques JSONB,
    is_active BOOLEAN,
    threat_level VARCHAR(50),
    last_activity DATE,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.investigations (
    id VARCHAR(100) PRIMARY KEY,
    title VARCHAR(500),
    status VARCHAR(50),
    priority VARCHAR(50),
    lead VARCHAR(200),
    created_date DATE,
    updated_date DATE,
    events_count INT,
    progress INT,
    description TEXT,
    tags JSONB,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.notable_events (
    id BIGINT PRIMARY KEY,
    event_time TIMESTAMP,
    urgency VARCHAR(50),
    status VARCHAR(50),
    owner VARCHAR(200),
    title VARCHAR(500),
    source VARCHAR(200),
    destination VARCHAR(200),
    security_domain VARCHAR(100),
    event_count INT,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.data_sources (
    id VARCHAR(100) PRIMARY KEY,
    name VARCHAR(200),
    category VARCHAR(100),
    status VARCHAR(50),
    volume_tb_per_day DOUBLE PRECISION,
    latency_seconds INT,
    color VARCHAR(20),
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.security_metrics (
    id VARCHAR(100) PRIMARY KEY,
    metric_date DATE,
    metric_name VARCHAR(200),
    metric_value DOUBLE PRECISION,
    category VARCHAR(100),
    created_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.intelligence_feeds (
    id VARCHAR(100) PRIMARY KEY,
    name VARCHAR(200),
    status VARCHAR(50),
    last_sync TIMESTAMP,
    indicator_count INT,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.kpis (
    id VARCHAR(100) PRIMARY KEY,
    title VARCHAR(200),
    value VARCHAR(50),
    change VARCHAR(20),
    description TEXT,
    color VARCHAR(20),
    category VARCHAR(50),
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.threat_hunting (
    category VARCHAR(200) PRIMARY KEY,
    detected INT,
    investigated INT,
    resolved INT,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.network_segments (
    name VARCHAR(200) PRIMARY KEY,
    risk INT,
    compliance INT,
    traffic VARCHAR(100),
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.risk_profile (
    subject VARCHAR(200) PRIMARY KEY,
    score INT,
    "fullMark" INT,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);
"""

with conn.cursor() as cur:
    cur.execute(DDL)

print("All 12 cyberanalytics UI tables created (or already existed).")

# COMMAND ----------

# Show row counts for verification
with conn.cursor() as cur:
    cur.execute(f"""
        SELECT table_name FROM information_schema.tables
        WHERE table_schema = '{SCHEMA}' ORDER BY table_name
    """)
    tables = [r[0] for r in cur.fetchall()]
    for t in tables:
        cur.execute(f'SELECT COUNT(*) FROM {SCHEMA}."{t}"')
        n = cur.fetchone()[0]
        print(f"  {t:30s} {n:>8} rows")

conn.close()
print("Done.")
