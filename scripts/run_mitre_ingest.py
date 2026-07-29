# Databricks notebook source
# MAGIC %md
# MAGIC # Ingest MITRE ATT&CK into Lakebase
# MAGIC
# MAGIC Wraps `scripts/ingest_mitre_stix.py` so it runs in the workspace context
# MAGIC (no local `.env` / `--profile` flag). Downloads the MITRE Enterprise
# MAGIC STIX 2.1 bundle from GitHub and loads it into `<LAKEBASE_INSTANCE>` Postgres
# MAGIC `cyberanalytics.mitre_*` tables.

# COMMAND ----------

# MAGIC %pip install -q "psycopg[binary]" "databricks-sdk>=0.74.0" requests
# COMMAND ----------
# MAGIC %restart_python

# COMMAND ----------

import os
os.environ["LAKEBASE_INSTANCE"] = "<LAKEBASE_INSTANCE>"
os.environ["LAKEBASE_HOST"] = "<LAKEBASE_HOST>"

import json
import logging
import uuid
import requests
import psycopg
from datetime import datetime
from databricks.sdk import WorkspaceClient

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
log = logging.getLogger(__name__)

SCHEMA = "cyberanalytics"
LAKEBASE_INSTANCE = "<LAKEBASE_INSTANCE>"
LAKEBASE_HOST = "<LAKEBASE_HOST>"
STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

# COMMAND ----------

# Download STIX data
log.info(f"Downloading {STIX_URL}")
resp = requests.get(STIX_URL, timeout=120)
resp.raise_for_status()
stix = resp.json()
objects = stix.get("objects", [])
log.info(f"Got {len(objects)} STIX objects")

# COMMAND ----------

# Parse: tactics, techniques, tactic-technique mapping, data sources, groups, software
TACTIC_ORDER = {
    "reconnaissance":1, "resource-development":2, "initial-access":3, "execution":4,
    "persistence":5, "privilege-escalation":6, "defense-evasion":7, "credential-access":8,
    "discovery":9, "lateral-movement":10, "collection":11, "command-and-control":12,
    "exfiltration":13, "impact":14,
}

tactics, techniques, technique_tactics, data_sources, groups, software = [], [], [], [], [], []

def attack_id(o):
    for ref in o.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None

def attack_url(o):
    for ref in o.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("url")
    return None

for o in objects:
    if o.get("revoked") or o.get("x_mitre_deprecated"):
        continue
    t = o.get("type")
    if t == "x-mitre-tactic":
        sn = o.get("x_mitre_shortname")
        tactics.append((
            attack_id(o), o.get("name"), sn, o.get("description",""),
            TACTIC_ORDER.get(sn, 99), attack_url(o)
        ))
    elif t == "attack-pattern":
        tid = attack_id(o)
        if not tid: continue
        is_sub = o.get("x_mitre_is_subtechnique", False)
        parent_id = tid.split('.')[0] if is_sub and '.' in tid else None
        techniques.append((
            tid, parent_id, o.get("name"), o.get("description",""),
            o.get("x_mitre_platforms") or [],
            o.get("x_mitre_data_sources") or [],
            o.get("x_mitre_detection",""),
            is_sub, attack_url(o)
        ))
        for kc in o.get("kill_chain_phases", []):
            if kc.get("kill_chain_name") == "mitre-attack":
                # phase_name is the tactic short_name (e.g. "initial-access"). Resolved
                # to the canonical tactic_id (e.g. "TA0001") after tactics list is built.
                technique_tactics.append((tid, kc.get("phase_name")))
    elif t == "x-mitre-data-source":
        data_sources.append((
            attack_id(o), o.get("name"), o.get("description",""),
            o.get("x_mitre_platforms") or []
        ))
    elif t == "intrusion-set":
        groups.append((
            attack_id(o), o.get("name"),
            o.get("aliases") or [], o.get("description","")
        ))
    elif t in ("malware", "tool"):
        software.append((
            attack_id(o), o.get("name"), t,
            o.get("description",""),
            o.get("x_mitre_platforms") or []
        ))

# Resolve short_name → canonical tactic_id (TA0001 etc.) in the mapping table
_short_to_tactic_id = {t[2]: t[0] for t in tactics if t[2] and t[0]}
technique_tactics = [
    (tid, _short_to_tactic_id.get(sn, sn))  # fall back to short_name if not mapped
    for tid, sn in technique_tactics
    if sn
]
log.info(f"Parsed: {len(tactics)} tactics, {len(techniques)} techniques, "
         f"{len(technique_tactics)} mappings, {len(data_sources)} data sources, "
         f"{len(groups)} groups, {len(software)} software")

# COMMAND ----------

# Connect to Lakebase
w = WorkspaceClient()
user = w.current_user.me().user_name
cred = w.database.generate_database_credential(
    request_id=str(uuid.uuid4()), instance_names=[LAKEBASE_INSTANCE]
)
conn = psycopg.connect(
    host=LAKEBASE_HOST, port=5432, dbname="databricks_postgres",
    user=user, password=cred.token, sslmode="require", autocommit=True
)
log.info(f"Connected as {user}")

# COMMAND ----------

# Create tables (idempotent)
ddl = f"""
CREATE TABLE IF NOT EXISTS {SCHEMA}.mitre_tactics (
    tactic_id VARCHAR(20) PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    short_name VARCHAR(100),
    description TEXT,
    kill_chain_order INT,
    mitre_url TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.mitre_techniques (
    technique_id VARCHAR(20) PRIMARY KEY,
    parent_id VARCHAR(20),
    name VARCHAR(300) NOT NULL,
    description TEXT,
    platforms TEXT[],
    data_sources TEXT[],
    detection_guidance TEXT,
    is_subtechnique BOOLEAN DEFAULT FALSE,
    mitre_url TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.mitre_technique_tactics (
    technique_id VARCHAR(20),
    tactic_id VARCHAR(100),
    PRIMARY KEY (technique_id, tactic_id)
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.mitre_data_sources (
    data_source_id VARCHAR(20) PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    description TEXT,
    platforms TEXT[]
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.mitre_groups (
    group_id VARCHAR(20) PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    aliases TEXT[],
    description TEXT
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.mitre_software (
    software_id VARCHAR(20) PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    software_type VARCHAR(20),
    description TEXT,
    platforms TEXT[]
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.detection_rules (
    rule_id VARCHAR(64) PRIMARY KEY,
    technique_id VARCHAR(20),
    name VARCHAR(300),
    description TEXT,
    rule_type VARCHAR(50),
    severity VARCHAR(20),
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.data_source_coverage (
    coverage_id SERIAL PRIMARY KEY,
    data_source_id VARCHAR(20),
    is_collected BOOLEAN DEFAULT FALSE,
    coverage_percent DOUBLE PRECISION DEFAULT 0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.validation_results (
    validation_id SERIAL PRIMARY KEY,
    technique_id VARCHAR(20),
    status VARCHAR(20),
    last_tested TIMESTAMP,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.coverage_scores (
    score_id SERIAL PRIMARY KEY,
    technique_id VARCHAR(20),
    composite_score DOUBLE PRECISION DEFAULT 0,
    maturity_level INT DEFAULT 0,
    computed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS {SCHEMA}.coverage_trends (
    trend_id SERIAL PRIMARY KEY,
    snapshot_date DATE,
    total_techniques INT,
    covered_techniques INT,
    avg_score DOUBLE PRECISION
);
"""
with conn.cursor() as cur:
    cur.execute(ddl)
log.info("MITRE tables ready")

# COMMAND ----------

# Load data (TRUNCATE + INSERT for idempotency)
with conn.cursor() as cur:
    cur.execute(f"TRUNCATE {SCHEMA}.mitre_tactics, {SCHEMA}.mitre_techniques, "
                f"{SCHEMA}.mitre_technique_tactics, {SCHEMA}.mitre_data_sources, "
                f"{SCHEMA}.mitre_groups, {SCHEMA}.mitre_software")
    cur.executemany(
        f"INSERT INTO {SCHEMA}.mitre_tactics (tactic_id, name, short_name, description, kill_chain_order, mitre_url) VALUES (%s,%s,%s,%s,%s,%s)",
        [t for t in tactics if t[0]]
    )
    cur.executemany(
        f"INSERT INTO {SCHEMA}.mitre_techniques (technique_id, parent_id, name, description, platforms, data_sources, detection_guidance, is_subtechnique, mitre_url) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (technique_id) DO NOTHING",
        [t for t in techniques if t[0]]
    )
    cur.executemany(
        f"INSERT INTO {SCHEMA}.mitre_technique_tactics (technique_id, tactic_id) VALUES (%s,%s) ON CONFLICT DO NOTHING",
        technique_tactics
    )
    cur.executemany(
        f"INSERT INTO {SCHEMA}.mitre_data_sources (data_source_id, name, description, platforms) VALUES (%s,%s,%s,%s) ON CONFLICT (data_source_id) DO NOTHING",
        [d for d in data_sources if d[0]]
    )
    cur.executemany(
        f"INSERT INTO {SCHEMA}.mitre_groups (group_id, name, aliases, description) VALUES (%s,%s,%s,%s) ON CONFLICT (group_id) DO NOTHING",
        [g for g in groups if g[0]]
    )
    cur.executemany(
        f"INSERT INTO {SCHEMA}.mitre_software (software_id, name, software_type, description, platforms) VALUES (%s,%s,%s,%s,%s) ON CONFLICT (software_id) DO NOTHING",
        [s for s in software if s[0]]
    )
log.info("MITRE data loaded")

# COMMAND ----------

# Seed coverage scores so /api/v1/mitre/coverage-matrix returns non-empty data
import random
random.seed(42)

with conn.cursor() as cur:
    cur.execute(f"SELECT technique_id FROM {SCHEMA}.mitre_techniques WHERE is_subtechnique = FALSE")
    parent_ids = [r[0] for r in cur.fetchall()]

    cur.execute(f"TRUNCATE {SCHEMA}.coverage_scores")
    rows = []
    # Higher coverage on the Volt Typhoon techniques the Talk Track calls out
    volt_techniques = {"T1190", "T1133", "T1078", "T1018", "T1057", "T1083", "T1059.001", "T1505.003"}
    for tid in parent_ids:
        if tid in volt_techniques:
            score = random.uniform(70, 95)
            maturity = random.randint(3, 5)
        else:
            score = random.uniform(20, 80)
            maturity = random.randint(1, 4)
        rows.append((tid, round(score, 1), maturity))
    cur.executemany(
        f"INSERT INTO {SCHEMA}.coverage_scores (technique_id, composite_score, maturity_level) VALUES (%s,%s,%s)",
        rows
    )

    # Trends — last 30 days
    from datetime import date, timedelta
    cur.execute(f"TRUNCATE {SCHEMA}.coverage_trends")
    today = date.today()
    base_avg = 52.0
    trend_rows = []
    for days_ago in range(30, -1, -1):
        d = today - timedelta(days=days_ago)
        avg = base_avg + (30 - days_ago) * 0.4 + random.uniform(-2, 2)
        trend_rows.append((d, len(parent_ids), int(len(parent_ids) * avg / 100), round(avg, 1)))
    cur.executemany(
        f"INSERT INTO {SCHEMA}.coverage_trends (snapshot_date, total_techniques, covered_techniques, avg_score) VALUES (%s,%s,%s,%s)",
        trend_rows
    )

    # Validation results
    cur.execute(f"TRUNCATE {SCHEMA}.validation_results")
    val_rows = []
    for tid in random.sample(parent_ids, min(60, len(parent_ids))):
        status = random.choice(["passing", "passing", "passing", "failing", "untested"])
        last_tested = datetime.now() - timedelta(days=random.randint(0, 14))
        val_rows.append((tid, status, last_tested, f"{status} run on detection rule for {tid}"))
    cur.executemany(
        f"INSERT INTO {SCHEMA}.validation_results (technique_id, status, last_tested, notes) VALUES (%s,%s,%s,%s)",
        val_rows
    )

    # Data source coverage
    cur.execute(f"SELECT data_source_id FROM {SCHEMA}.mitre_data_sources")
    ds_ids = [r[0] for r in cur.fetchall()]
    cur.execute(f"TRUNCATE {SCHEMA}.data_source_coverage")
    ds_rows = [(ds, random.random() > 0.4, round(random.uniform(30, 95), 1)) for ds in ds_ids]
    cur.executemany(
        f"INSERT INTO {SCHEMA}.data_source_coverage (data_source_id, is_collected, coverage_percent) VALUES (%s,%s,%s)",
        ds_rows
    )

    # Detection rules — pick top 50 techniques and create a stub rule each
    cur.execute(f"TRUNCATE {SCHEMA}.detection_rules")
    rule_rows = []
    severities = ["Critical", "High", "Medium", "Low"]
    for i, tid in enumerate(random.sample(parent_ids, min(80, len(parent_ids)))):
        rule_rows.append((
            f"RULE-{i+1:04d}", tid,
            f"Detection rule for {tid}",
            f"Synthetic detection rule covering MITRE technique {tid}.",
            random.choice(["sigma", "yara", "snort", "splunk"]),
            random.choice(severities), True
        ))
    cur.executemany(
        f"INSERT INTO {SCHEMA}.detection_rules (rule_id, technique_id, name, description, rule_type, severity, enabled) VALUES (%s,%s,%s,%s,%s,%s,%s)",
        rule_rows
    )

log.info("Coverage scores / trends / validations / detection rules seeded")

# COMMAND ----------

# Grant the app SP read access on the new tables
SP = "266f633e-edfc-4326-8d82-e2ac85e1f374"
with conn.cursor() as cur:
    cur.execute(f'GRANT SELECT ON ALL TABLES IN SCHEMA {SCHEMA} TO "{SP}"')
log.info(f"Granted SELECT on {SCHEMA}.* to app SP {SP}")

# Row counts
with conn.cursor() as cur:
    for t in ("mitre_tactics","mitre_techniques","mitre_technique_tactics","mitre_data_sources",
              "mitre_groups","mitre_software","coverage_scores","coverage_trends",
              "validation_results","data_source_coverage","detection_rules"):
        cur.execute(f"SELECT COUNT(*) FROM {SCHEMA}.{t}")
        print(f"  {t:30s} {cur.fetchone()[0]:>6}")
conn.close()
print("\nMITRE ingest complete.")
