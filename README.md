# cyber-analytics

A security operations analytics app: FastAPI backend plus a pre-built React SPA, fed by Lakebase Postgres which mirrors the `cyberanalytics.*` Unity Catalog tables via Synced Tables. Lakeflow Declarative Pipelines and notebooks generate the underlying demo data.

## Disclaimer

This is a prototype / demo. It is not designed for direct deployment into production without additional work and integrations. It also assumes the source cyber data has already been normalized into [OCSF](https://ocsf.io) (Open Cybersecurity Schema Framework); it does not perform that normalization itself.

Known gaps to close before any production use:

- **Synthetic data.** The dashboard is driven by a seeded Volt Typhoon / ERCOT scenario, not live telemetry.
- **No real ingestion.** Nothing is wired to production security data sources; data arrives via the notebooks, Lakeflow Declarative Pipelines, and seed scripts here.
- **Auth defaults.** JWT uses a default `SECRET_KEY` and falls back to a mock user in dev mode. Real auth and a rotated secret are required.
- **Single-workspace assumptions.** Genie space IDs, the SQL-warehouse fallback, and model-serving endpoint names are hardcoded and must be replaced (see [SETUP.md](SETUP.md)).
- **Graceful-degradation stand-ins.** Some dashboard sections fall back to static data when their backing tables are absent.

## Layout

| Path | What it is |
|---|---|
| `app/` | FastAPI backend |
| `static/` | Pre-built React bundle served by FastAPI |
| `agents/` | Mosaic AI agent notebooks |
| `pipelines/` | Lakeflow Declarative Pipelines + UC→Lakebase sync scripts |
| `notebooks/` | Data generation (`01_generate_sample_data.py`, `02_generate_vendor_data.py`) |
| `scripts/` | One-off seeds (`seed_volt_typhoon.py`, `ingest_mitre_stix.py`, `populate_coverage_scores.py`) |
| `app.yaml` | Databricks Apps manifest |

## Local development

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env  # fill in values
uvicorn app.main:app --reload --port 8888
```

The Databricks CLI's `.databrickscfg` profile provides auth when `LAKEBASE_USE_OAUTH=true`.

See [SETUP.md](SETUP.md) for environment variables, backing services, required grants, and the list of workspace-specific values to replace before deploying.

## Deploy

```bash
databricks apps deploy cyber-analytics \
  --source-code-path /Workspace/Users/<you>/cyber-analytics
```

## Loading data

1. Push source to the workspace:
   ```bash
   databricks workspace import-dir . /Workspace/Users/<you>/cyber-analytics --overwrite
   ```
2. Run `notebooks/01_generate_sample_data.py` and `notebooks/02_generate_vendor_data.py` to populate the demo volumes.
3. Create two Lakeflow Declarative Pipelines:
   - `pipelines/lakeflow_standards_ingestion.py`
   - `pipelines/lakeflow_cyber_analytics_pipeline.py`
4. Run `pipelines/create_analytics_tables.py` (creates `threat_hunting`, `network_segments`, `risk_profile`).
5. Run `pipelines/sync_gold_to_ui.py`, then `pipelines/sync_gold_to_lakebase.py`.
6. Set up UC→Lakebase Synced Tables for `alerts`, `data_sources`, `intelligence_feeds`, `iocs`, `kpis`, `network_segments`, `notable_events`, `risk_profile`, `security_metrics`, `threat_actors`, `threat_hunting`.
7. **Last:** `scripts/seed_volt_typhoon.py` (today-relative scenario data, must run after the bulk sync).
8. Optional: `scripts/ingest_mitre_stix.py`, `scripts/populate_coverage_scores.py`.

## Verify

- `/api/health` → `healthy`, `lakebase_configured: true`, no Lakebase errors.
- `/api/v1/security/dashboard` → `kpis`, `recentAlerts`, `securityMetrics`, `dataSourceDistribution` populated.
- `/api/v1/security/datasources` → `volumeByCategory` totals ~500 TB/day (non-zero).
- `/api/v1/data/catalogs` → lists the catalog and the Lakebase database catalog.
