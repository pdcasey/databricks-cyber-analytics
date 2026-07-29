# Setup

Everything needed to run cyber-analytics and to stand up its backing services.
The app is a FastAPI backend serving a pre-built React SPA; it reads its data
from a Lakebase Postgres database that mirrors Unity Catalog tables.

See the [README](README.md) for the quickstart and a note on the prototype's scope.

## Python dependencies

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

Key runtime libraries (pinned in `requirements.txt`):

| Package | Why it matters |
|---|---|
| `fastapi`, `uvicorn[standard]` | Web framework and ASGI server. |
| `sqlalchemy`, `psycopg[binary]` | Postgres access to Lakebase. |
| `databricks-sdk` | OAuth token generation for Lakebase, plus workspace / warehouse / Unity Catalog / Genie / model-serving calls. |
| `python-jose[cryptography]`, `passlib[bcrypt]` | JWT auth and password hashing. |
| `httpx` | Async calls to the agent serving endpoints. |
| `pydantic`, `pydantic-settings`, `python-dotenv` | Config loaded from environment / `.env`. |

## Environment variables

Copy `.env.example` to `.env` and fill it in. Config is defined in
`app/core/config.py`; some vars are read directly via `os.environ` in the
endpoints and DB layer.

### Required (for the app to serve real data)

| Variable | Purpose | Default |
|---|---|---|
| `DATABRICKS_HOST` | Workspace URL; needed for API access and OAuth token generation. | none |
| `LAKEBASE_INSTANCE` | Lakebase instance name; the OAuth username is derived from the service principal against this instance. | none |
| `LAKEBASE_HOST` | Lakebase Postgres endpoint hostname. | none |
| `LAKEBASE_USE_OAUTH` | Set to `true` to mint Postgres tokens through the service principal / CLI profile. | `false` |
| `SECRET_KEY` | JWT signing key. Change it from the default before any real deployment. | insecure placeholder |

### Auto-injected by Databricks Apps

These are set by the platform when running as a deployed Databricks App. Locally,
leave them unset and rely on `DATABRICKS_TOKEN` or a `databricks auth login` profile.

| Variable | Purpose |
|---|---|
| `DATABRICKS_CLIENT_ID` | Service-principal client ID; also the Postgres username for Lakebase OAuth. |
| `DATABRICKS_CLIENT_SECRET` | Service-principal secret (managed-identity mode in Apps). |
| `DATABRICKS_TOKEN` | PAT for local development, as an alternative to OAuth. |

### Optional

| Variable | Purpose | Default |
|---|---|---|
| `DATABRICKS_WAREHOUSE_ID` | SQL warehouse for Lakeflow Declarative Pipelines and the health check only. Dashboard data does not need it. | none (code falls back to `<WAREHOUSE_ID>` in `pipeline.py`) |
| `DATABRICKS_WAREHOUSE_PATH` | HTTP path form of the warehouse, `/sql/1.0/warehouses/<id>`. | none |
| `UC_CATALOG`, `UC_SCHEMA` | Unity Catalog target used by pipelines, notebooks, and agents. The app runtime does not read these. | `ice_cyber`, `cyberanalytics` |
| `DATABASE_URL` | Static Postgres URL for local dev without OAuth. Ignored when `LAKEBASE_INSTANCE` + `LAKEBASE_HOST` are set; falls back to local SQLite if unset. | none |
| `ENV` | `development` or `production`; controls logging and the dev auth fallback. | `development` |
| `PORT` | Server port. | `8888` |
| `DEBUG` | Verbose logging and auto-reload. | `True` |
| `ALGORITHM` | JWT algorithm. | `HS256` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | JWT access-token lifetime. | `480` |
| `REFRESH_TOKEN_EXPIRE_DAYS` | JWT refresh-token lifetime. | `7` |

### Request-time auth (Databricks Apps)

At runtime the app resolves the caller in this order (`app/api/dependencies/auth.py`):
`x-forwarded-email` and `x-forwarded-access-token` headers supplied by the Apps
platform (OBO), then a custom `Authorization: Bearer` / `X-Auth-Token` JWT signed
with `SECRET_KEY`, then a mock user when `DEBUG=true` or `ENV=development`.

## Backing services

| Service | Required? | If missing |
|---|---|---|
| Lakebase Postgres | Yes | Hard fail: dashboard and data endpoints return no data. |
| Unity Catalog (`<catalog>.cyberanalytics`) | Yes (as the sync source) | Synced tables cannot refresh; Genie and agent UC queries fail. |
| SQL Warehouse | Partial | Lakeflow Declarative Pipelines cannot run; health check reports the warehouse stopped or errored. App keeps serving Lakebase data. |
| Genie spaces | Optional | `/api/v1/genie/*` fails; agents fall back to local SQL tools. |
| Model Serving endpoints | Optional | Agents fall back to local SQL tools. |

### Lakebase Postgres (required)

Primary data store for every dashboard and API endpoint. Connects to database
`databricks_postgres` on port `5432` with `sslmode=require`. Auth is an OAuth
token minted through the service principal (auto-refreshed roughly every 55
minutes), or a PAT / `DATABASE_URL` locally.

The `cyberanalytics` schema is expected to hold these tables, synced from Unity
Catalog: `alerts`, `iocs`, `threat_actors`, `investigations`, `notable_events`,
`data_sources`, `security_metrics`, `intelligence_feeds`, `kpis`. Three more are
optional and fall back to static demo data when absent: `threat_hunting`,
`network_segments`, `risk_profile`.

### Unity Catalog (required as the sync source)

The app queries Lakebase, not Unity Catalog directly, but the Lakebase synced
tables pull from `<catalog>.cyberanalytics.*` (default catalog `ice_cyber`).
Pipelines, notebooks, and agents reference the catalog directly.

### SQL Warehouse (partial)

Used by the Lakeflow Declarative Pipelines, the data-generation notebooks, and the health check.
The app's dashboard does not query it.

### Genie spaces (optional)

Natural-language querying via `app/services/genie_service.py`. The four space IDs
in that file are placeholders (`<GENIE_SPACE_ID_*>`) and must be filled in with
real Genie space IDs for `/api/v1/genie/*` to work. Without them, agents fall back
to local SQL tools.

### Model Serving endpoints (optional)

The four agent bricks call serving endpoints named `security-operations-agent`,
`intel-analyst-agent`, `threat-hunter-agent`, and `incident-responder-agent`
(`app/agents/bricks/*.py`). If you deploy endpoints under different names, edit the
`serving_endpoint` value in each brick. When an endpoint is absent, the brick falls
back to querying Lakebase directly.

### Service-principal grants

Grant the app's service principal:

| Resource | Grant |
|---|---|
| `<catalog>` | `USE CATALOG` |
| `<catalog>.cyberanalytics` | `USE SCHEMA` |
| `<catalog>.cyberanalytics.*` | `SELECT` |
| SQL warehouse | `CAN USE` |
| Lakebase instance | Postgres role login |
| Genie spaces (optional) | `CAN USE` |
| Model Serving endpoints (optional) | `CAN QUERY` |

## Replace before deploying

Every workspace-specific value a new owner must set:

- `app.yaml` and `.env`: `DATABRICKS_WAREHOUSE_ID`, `LAKEBASE_INSTANCE`,
  `LAKEBASE_HOST`, `DATABRICKS_HOST` (and profile / workspace placeholders).
- `SECRET_KEY` in `.env` (change from the default).
- `app/services/genie_service.py`: the four `<GENIE_SPACE_ID_*>` placeholders.
- `app/api/endpoints/pipeline.py`: the `<WAREHOUSE_ID>` fallback (two spots), or
  just set `DATABRICKS_WAREHOUSE_ID` in the environment.
- `app/agents/bricks/*.py`: the four `serving_endpoint` names, only if your
  deployed endpoints use different names.

## Verify

- `/api/health` → `healthy`, `lakebase_configured: true`, no Lakebase errors.
- `/api/v1/security/dashboard` → `kpis`, `recentAlerts`, `securityMetrics`, `dataSourceDistribution` populated.
- `/api/v1/security/datasources` → `volumeByCategory` totals are non-zero.
- `/api/v1/data/catalogs` → lists the catalog and the Lakebase database catalog.
