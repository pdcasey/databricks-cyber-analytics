# Databricks notebook source
# MAGIC %pip install -q "psycopg[binary]" "databricks-sdk>=0.74.0" requests
# COMMAND ----------
# MAGIC %restart_python

# COMMAND ----------

import uuid, json, requests, psycopg
from databricks.sdk import WorkspaceClient

result = {}
try:
    # Connect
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
    result["user"] = user

    # Fetch STIX
    stix = requests.get(
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
        timeout=120,
    ).json()
    ds_objs = [o for o in stix["objects"] if o.get("type") == "x-mitre-data-source"]
    result["stix_objects"] = len(ds_objs)

    # Parse + filter (with diagnostics)
    rows = []
    drop_revoked = 0; drop_dep = 0; drop_noid = 0
    sample_obj = ds_objs[0] if ds_objs else None
    if sample_obj:
        result["sample_keys"] = sorted([k for k in sample_obj.keys() if not k.startswith("_")])
        result["sample_revoked"] = sample_obj.get("revoked")
        result["sample_x_mitre_deprecated"] = sample_obj.get("x_mitre_deprecated")
        result["sample_ext_refs_count"] = len(sample_obj.get("external_references") or [])
    # NOTE: MITRE flagged all x-mitre-data-source objects as deprecated when they
    # restructured data-source semantics, but the entries themselves are still the
    # canonical list. Only drop revoked rows, keep deprecated.
    for o in ds_objs:
        if o.get("revoked"): drop_revoked += 1; continue
        ext_id = next((r.get("external_id") for r in (o.get("external_references") or [])
                       if r.get("source_name") == "mitre-attack"), None)
        if not ext_id:
            drop_noid += 1
            continue
        rows.append((ext_id, o.get("name"), o.get("description", ""),
                     o.get("x_mitre_platforms") or []))
    result["parsed_rows"] = len(rows)
    result["drop_revoked"] = drop_revoked
    result["drop_deprecated"] = drop_dep
    result["drop_noid"] = drop_noid

    # Insert
    inserted, errors = 0, []
    with conn.cursor() as cur:
        cur.execute("TRUNCATE cyberanalytics.mitre_data_sources")
        for r in rows:
            try:
                cur.execute(
                    "INSERT INTO cyberanalytics.mitre_data_sources (data_source_id, name, description, platforms) VALUES (%s, %s, %s, %s)",
                    r,
                )
                inserted += 1
            except Exception as e:
                errors.append({"id": r[0], "err": str(e)[:200]})
        cur.execute("SELECT COUNT(*) FROM cyberanalytics.mitre_data_sources")
        result["final_count"] = cur.fetchone()[0]
        # Re-grant in case of new perms
        cur.execute('GRANT SELECT ON cyberanalytics.mitre_data_sources TO "266f633e-edfc-4326-8d82-e2ac85e1f374"')
    result["inserted"] = inserted
    result["errors"] = errors[:5]
    conn.close()
except Exception as e:
    result["fatal"] = str(e)[:400]

print(json.dumps(result, indent=2, default=str))
dbutils.notebook.exit(json.dumps(result, default=str))
