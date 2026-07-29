# Databricks notebook source
# MAGIC %md
# MAGIC # Deploy MAS Brick Agents (Intel Analyst, Threat Hunter, Incident Responder)
# MAGIC
# MAGIC Builds one real Mosaic AI agent per Agent Brick and deploys each to its own
# MAGIC Model Serving endpoint, mirroring `01_security_operations_agent.py`.
# MAGIC SOC Analyst reuses the existing `security-operations-agent` endpoint, so this
# MAGIC notebook only deploys the three new roles.
# MAGIC
# MAGIC - LLM: `databricks-meta-llama-3-3-70b-instruct`
# MAGIC - Tools: Unity Catalog SQL functions (existing + new IOC/threat-actor ones)
# MAGIC - Framework: LangGraph ReAct via databricks-langchain, logged with MLflow

# COMMAND ----------

# MAGIC %pip install -q databricks-langchain langchain-community "langgraph<0.6" mlflow databricks-sdk databricks-agents
# MAGIC dbutils.library.restartPython()

# COMMAND ----------

# DBTITLE 1,Configuration
CATALOG = "ice_cyber"
SCHEMA = "cyberanalytics"
LLM_ENDPOINT = "databricks-meta-llama-3-3-70b-instruct"

spark.sql(f"USE CATALOG {CATALOG}")
print(f"Using {CATALOG}.{SCHEMA}, LLM {LLM_ENDPOINT}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 1: Create the missing UC tool functions (IOCs + threat actors)
# MAGIC The alerts/events/investigations functions already exist (from notebook 01).
# MAGIC These add IOC and threat-actor tools with case-insensitive filters (the seeded
# MAGIC data mixes casing).

# COMMAND ----------

spark.sql(f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{SCHEMA}.query_iocs(
    ioc_type STRING DEFAULT NULL,
    threat_level STRING DEFAULT NULL,
    value STRING DEFAULT NULL
)
RETURNS TABLE (id STRING, ioc_type STRING, value STRING, threat_level STRING,
               confidence INT, source STRING, hits INT, last_seen TIMESTAMP)
LANGUAGE SQL
COMMENT 'Query threat indicators of compromise (IOCs). Filter by ioc_type (e.g. IP, Domain, Hash, URL), threat_level (critical, high, medium, low), or a substring of the indicator value. Case-insensitive. Returns the top 50 by hit count.'
RETURN
    SELECT id, ioc_type, value, threat_level, confidence, source, hits, last_seen
    FROM {CATALOG}.{SCHEMA}.iocs
    WHERE (query_iocs.ioc_type IS NULL OR LOWER(ioc_type) LIKE LOWER('%' || query_iocs.ioc_type || '%'))
      AND (query_iocs.threat_level IS NULL OR LOWER(threat_level) = LOWER(query_iocs.threat_level))
      AND (query_iocs.value IS NULL OR LOWER(value) LIKE LOWER('%' || query_iocs.value || '%'))
    ORDER BY hits DESC NULLS LAST
    LIMIT 50
""")
print("Created function: query_iocs")

# COMMAND ----------

spark.sql(f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{SCHEMA}.get_ioc_statistics()
RETURNS TABLE (dimension STRING, category STRING, count BIGINT)
LANGUAGE SQL
COMMENT 'IOC counts grouped by indicator type and by threat level. Use for a quick overview of the indicator landscape.'
RETURN
    SELECT 'ioc_type' AS dimension, ioc_type AS category, COUNT(*) AS count
    FROM {CATALOG}.{SCHEMA}.iocs GROUP BY ioc_type
    UNION ALL
    SELECT 'threat_level' AS dimension, threat_level AS category, COUNT(*) AS count
    FROM {CATALOG}.{SCHEMA}.iocs GROUP BY threat_level
""")
print("Created function: get_ioc_statistics")

# COMMAND ----------

spark.sql(f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{SCHEMA}.query_threat_actors(
    origin STRING DEFAULT NULL,
    motivation STRING DEFAULT NULL,
    threat_level STRING DEFAULT NULL,
    name STRING DEFAULT NULL
)
RETURNS TABLE (id STRING, name STRING, origin STRING, motivation STRING,
               target_sectors STRING, threat_level STRING, is_active BOOLEAN, last_activity TIMESTAMP)
LANGUAGE SQL
COMMENT 'Query tracked threat actors / APT groups. Filter by origin (country), motivation, threat_level, or a substring of the actor name. Case-insensitive. Returns the top 50 by most recent activity.'
RETURN
    SELECT id, name, origin, motivation, target_sectors, threat_level, is_active, last_activity
    FROM {CATALOG}.{SCHEMA}.threat_actors
    WHERE (query_threat_actors.origin IS NULL OR LOWER(origin) LIKE LOWER('%' || query_threat_actors.origin || '%'))
      AND (query_threat_actors.motivation IS NULL OR LOWER(motivation) LIKE LOWER('%' || query_threat_actors.motivation || '%'))
      AND (query_threat_actors.threat_level IS NULL OR LOWER(threat_level) = LOWER(query_threat_actors.threat_level))
      AND (query_threat_actors.name IS NULL OR LOWER(name) LIKE LOWER('%' || query_threat_actors.name || '%'))
    ORDER BY last_activity DESC NULLS LAST
    LIMIT 50
""")
print("Created function: query_threat_actors")

# COMMAND ----------

spark.sql(f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{SCHEMA}.get_threat_actor_statistics()
RETURNS TABLE (dimension STRING, category STRING, count BIGINT)
LANGUAGE SQL
COMMENT 'Threat actor counts grouped by threat level and by country of origin.'
RETURN
    SELECT 'threat_level' AS dimension, threat_level AS category, COUNT(*) AS count
    FROM {CATALOG}.{SCHEMA}.threat_actors GROUP BY threat_level
    UNION ALL
    SELECT 'origin' AS dimension, origin AS category, COUNT(*) AS count
    FROM {CATALOG}.{SCHEMA}.threat_actors GROUP BY origin
""")
print("Created function: get_threat_actor_statistics")

# COMMAND ----------

# Smoke-test the new functions
display(spark.sql(f"SELECT * FROM {CATALOG}.{SCHEMA}.get_ioc_statistics()"))
display(spark.sql(f"SELECT * FROM {CATALOG}.{SCHEMA}.query_threat_actors(threat_level => 'critical')"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2: Role definitions (endpoint, tools, system prompt)

# COMMAND ----------

ROLES = {
    "intel_analyst_agent": {
        "endpoint": "intel-analyst-agent",
        "functions": [
            "query_iocs", "get_ioc_statistics",
            "query_threat_actors", "get_threat_actor_statistics",
        ],
        "system_prompt": (
            "You are a Cyber Threat Intelligence Analyst for the CyberAnalytics platform. "
            "You enrich indicators, profile threat actors, and assess attribution. "
            "Always call the tools to ground answers in current data (IOCs and tracked threat "
            "actors); never invent indicators or actor details. Highlight critical-severity "
            "indicators and active APT groups, explain likely intent, and suggest enrichment or "
            "hunting follow-ups. Be concise and analytic."
        ),
    },
    "threat_hunter_agent": {
        "endpoint": "threat-hunter-agent",
        "functions": [
            "query_alerts", "query_notable_events",
            "query_iocs", "query_threat_actors",
        ],
        "system_prompt": (
            "You are a Threat Hunter for the CyberAnalytics platform. You proactively search "
            "alerts, notable events, IOCs, and threat-actor TTPs for signs of intrusion "
            "(lateral movement, C2 beaconing, data exfiltration, living-off-the-land). "
            "Always use the tools to pull current evidence before answering. Correlate findings "
            "across sources, call out the most suspicious activity, map it to likely actor TTPs, "
            "and recommend concrete next hunting steps. Be precise and evidence-driven."
        ),
    },
    "incident_responder_agent": {
        "endpoint": "incident-responder-agent",
        "functions": [
            "query_alerts", "query_notable_events", "query_investigations",
            "query_iocs", "query_threat_actors",
        ],
        "system_prompt": (
            "You are an Incident Responder for the CyberAnalytics platform. You triage active "
            "incidents and drive containment, eradication, and recovery. Always use the tools to "
            "assess current alerts, notable events, open investigations, and related IOCs/actors "
            "before answering. Prioritize the most urgent active incidents, state impact and "
            "scope, and give clear, ordered response actions (contain, eradicate, recover). "
            "Be direct and action-oriented."
        ),
    },
}

for name, cfg in ROLES.items():
    print(name, "->", cfg["endpoint"], "| tools:", cfg["functions"])

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 3: Generic MLflow pyfunc role agent
# MAGIC Reads its role config from a logged artifact so one class serves all roles.

# COMMAND ----------

from mlflow.pyfunc import PythonModel
import pandas as pd


class BrickRoleAgent(PythonModel):
    """MLflow-compatible LangGraph ReAct agent, configured per role via an artifact.

    Builds the LLM + UC toolkit + ReAct agent once at load time. Do NOT pin
    DATABRICKS_TOKEN: a static startup token forces PAT auth and expires on a
    long-lived (scale-to-zero disabled) container, which surfaced as "Invalid
    Token" on every tool call. Without a pinned token the SDK clients hold Model
    Serving's auto-refreshing OAuth credential (granted via the declared
    resources), so the agent built here keeps minting fresh tokens per request.
    See 07_fix_agent_token_refresh.py for the incident this pattern fixes.
    """

    def load_context(self, context):
        import json

        # Only static config here; no credential is captured or pinned.
        with open(context.artifacts["config"]) as f:
            self._cfg = json.load(f)
        self._agent = self._build_agent()

    def _build_agent(self):
        from databricks_langchain import ChatDatabricks, UCFunctionToolkit
        from langgraph.prebuilt import create_react_agent

        cfg = self._cfg
        llm = ChatDatabricks(endpoint=cfg["llm_endpoint"], temperature=0.1, max_tokens=1024)
        toolkit = UCFunctionToolkit(function_names=cfg["function_names"])
        return create_react_agent(model=llm, tools=toolkit.tools, prompt=cfg["system_prompt"])

    def _answer(self, question):
        from langchain_core.messages import HumanMessage

        auth_markers = ("invalid token", "401", "unauthor", "expired", "credential", "token")
        last_err = None
        # Reuse the agent built at load time. On an auth-shaped failure, rebuild it
        # once in place and retry (self-heal; not expected to trigger in practice).
        for attempt in (1, 2):
            try:
                result = self._agent.invoke({"messages": [HumanMessage(content=question)]})
                return result["messages"][-1].content
            except Exception as e:
                last_err = str(e)
                if attempt == 1 and any(m in last_err.lower() for m in auth_markers):
                    self._agent = self._build_agent()
                    continue
                break
        return f"Error processing question: {last_err}"

    def predict(self, context, model_input) -> pd.DataFrame:
        if isinstance(model_input, pd.DataFrame):
            questions = model_input["question"].tolist()
        elif isinstance(model_input, dict):
            questions = [model_input.get("question", "")]
        else:
            questions = [str(model_input)]

        answers = []
        for question in questions:
            if not question:
                answers.append("Please provide a question.")
                continue
            answers.append(self._answer(question))
        return pd.DataFrame({"answer": answers})

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 4: Log + register + deploy each role

# COMMAND ----------

import json
import tempfile
import mlflow
from mlflow.models.signature import infer_signature
from mlflow.models.resources import DatabricksServingEndpoint, DatabricksFunction
from databricks.sdk import WorkspaceClient
from databricks.sdk.service.serving import EndpointCoreConfigInput, ServedEntityInput

mlflow.set_registry_uri("databricks-uc")
w = WorkspaceClient()

input_example = pd.DataFrame({"question": ["What are the most critical items right now?"]})
output_example = pd.DataFrame({"answer": ["Based on current data..."]})
signature = infer_signature(input_example, output_example)
existing_endpoints = {ep.name for ep in w.serving_endpoints.list()}

results = {}
for agent_name, cfg in ROLES.items():
    model_name = f"{CATALOG}.{SCHEMA}.{agent_name}"
    function_names = [f"{CATALOG}.{SCHEMA}.{fn}" for fn in cfg["functions"]]

    # Write the role config as an artifact.
    cfg_path = f"{tempfile.mkdtemp()}/config.json"
    with open(cfg_path, "w") as f:
        json.dump({
            "llm_endpoint": LLM_ENDPOINT,
            "function_names": function_names,
            "system_prompt": cfg["system_prompt"],
        }, f)

    resources = [DatabricksServingEndpoint(endpoint_name=LLM_ENDPOINT)] + [
        DatabricksFunction(function_name=fqn) for fqn in function_names
    ]

    mlflow.set_experiment(f"/Users/{spark.sql('SELECT current_user()').collect()[0][0]}/{agent_name}")
    with mlflow.start_run(run_name=f"{agent_name}_v1"):
        model_info = mlflow.pyfunc.log_model(
            artifact_path="agent",
            python_model=BrickRoleAgent(),
            artifacts={"config": cfg_path},
            pip_requirements=[
                "databricks-langchain", "langchain-community",
                "langgraph<0.6", "mlflow", "databricks-sdk", "databricks-agents",
            ],
            signature=signature,
            input_example=input_example,
            registered_model_name=model_name,
            resources=resources,
        )
    print(f"Logged {model_name}: {model_info.model_uri}")

    latest = str(max(int(v.version) for v in w.model_versions.list(full_name=model_name)))
    served = [ServedEntityInput(
        entity_name=model_name, entity_version=latest,
        # scale_to_zero disabled: keeps the endpoints warm so demo queries don't
        # pay a cold-start (30s-2min) on the first request after an idle period.
        workload_size="Small", scale_to_zero_enabled=False,
    )]

    endpoint = cfg["endpoint"]
    if endpoint in existing_endpoints:
        print(f"Updating endpoint {endpoint} -> v{latest}")
        w.serving_endpoints.update_config(name=endpoint, served_entities=served)
    else:
        print(f"Creating endpoint {endpoint} -> v{latest}")
        w.serving_endpoints.create(
            name=endpoint,
            config=EndpointCoreConfigInput(name=endpoint, served_entities=served),
        )
    results[agent_name] = {"model": model_name, "version": latest, "endpoint": endpoint}

print("\nDeployment issued (endpoints provision in the background):")
for k, v in results.items():
    print(" ", k, "->", v)

# COMMAND ----------

# MAGIC %md
# MAGIC Endpoints take ~10-20 min to become READY. Check with:
# MAGIC `databricks serving-endpoints get <name>`. Then grant the app service principal
# MAGIC CAN_QUERY on each endpoint.
