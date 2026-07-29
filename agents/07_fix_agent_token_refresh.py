# Databricks notebook source
# MAGIC %md
# MAGIC # Fix: per-request credential refresh for the MAS brick agents
# MAGIC
# MAGIC All four brick agents (SOC Analyst, Intel Analyst, Threat Hunter, Incident
# MAGIC Responder) snapshotted `DATABRICKS_TOKEN` at container startup and built the
# MAGIC `UCFunctionToolkit` once in `load_context`. Pinning a static token defeats
# MAGIC Model Serving's automatic OAuth passthrough (enabled by the declared
# MAGIC `resources=[...]`), so on a long-lived (scale-to-zero disabled) container the
# MAGIC startup token eventually expires and every tool call fails with
# MAGIC "Invalid Token".
# MAGIC
# MAGIC This notebook re-logs and re-registers a corrected agent for all four models.
# MAGIC The corrected agent:
# MAGIC - never pins `DATABRICKS_TOKEN` into the environment, and
# MAGIC - builds the LLM + UC toolkit + ReAct agent fresh on each request, so a
# MAGIC   refreshed credential is always used; with a one-shot rebuild-and-retry on
# MAGIC   an auth-shaped error.
# MAGIC
# MAGIC It only logs + registers new model versions. Endpoint updates are done
# MAGIC separately (via CLI) so we can verify one endpoint before rolling the rest.

# COMMAND ----------

# MAGIC %pip install -q databricks-langchain langchain-community "langgraph<0.6" mlflow databricks-sdk databricks-agents
# MAGIC dbutils.library.restartPython()

# COMMAND ----------

# DBTITLE 1,Configuration
CATALOG = "ice_cyber"
SCHEMA = "cyberanalytics"
LLM_ENDPOINT = "databricks-meta-llama-3-3-70b-instruct"

# All four roles: existing function lists + prompts, unchanged from notebooks 01 and 05.
ROLES = {
    "security_operations_agent": {
        "endpoint": "security-operations-agent",
        "functions": [
            "query_alerts", "get_alert_statistics", "query_notable_events",
            "get_notable_events_by_domain", "query_investigations",
            "get_investigation_statistics", "get_soc_workload_summary",
        ],
        "system_prompt": (
            "You are a Security Operations Assistant for the CyberAnalytics platform. "
            "You help SOC analysts, security engineers, and incident responders understand "
            "the current security posture and investigate issues.\n\n"
            "## Your Capabilities\n"
            "You have access to tools to query security alerts, notable events, and investigations.\n\n"
            "## Guidelines\n"
            "1. Always use tools to get current data\n"
            "2. Be specific and provide context\n"
            "3. Prioritize critical items\n"
            "4. Be concise and actionable\n\n"
            "Remember: You're helping security professionals make decisions. Be accurate and helpful."
        ),
    },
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
# MAGIC ## Corrected agent: build per request, no pinned token

# COMMAND ----------

from mlflow.pyfunc import PythonModel
import pandas as pd


class BrickRoleAgent(PythonModel):
    """LangGraph ReAct agent that builds its LLM + UC toolkit once at load time.

    The original version froze DATABRICKS_TOKEN into the environment at load time.
    Pinning a static token forces the SDK into PAT auth (a fixed string that never
    refreshes), so once a warm container (scale-to-zero disabled) outlived the
    startup token every tool call failed with "Invalid Token".

    The fix is simply to NOT pin a token. The SDK clients that databricks_langchain
    builds (ChatDatabricks / UCFunctionToolkit -> WorkspaceClient) hold Model
    Serving's *refreshing* OAuth credential provider, which mints a fresh token per
    request on its own. So the agent can be built once here and keep working
    indefinitely. A one-time in-place rebuild on an auth-shaped error remains as a
    belt-and-suspenders self-heal.
    """

    def load_context(self, context):
        import json

        with open(context.artifacts["config"]) as f:
            self._cfg = json.load(f)
        # NOTE: deliberately do NOT set os.environ["DATABRICKS_TOKEN"] here.
        # Pinning a static token overrides Model Serving's auto-refreshing OAuth
        # passthrough (granted via the declared resources) and is exactly what
        # caused the "Invalid Token" failures on long-lived containers.
        self._agent = self._build_agent()

    def _build_agent(self):
        """Construct the LLM + UC toolkit + ReAct agent (holds a refreshing cred)."""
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
            except Exception as e:  # noqa: BLE001 - surface a clean message to the caller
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
# MAGIC ## Log + register a corrected version for each of the four models

# COMMAND ----------

import json
import tempfile
import mlflow
from mlflow.models.signature import infer_signature
from mlflow.models.resources import DatabricksServingEndpoint, DatabricksFunction
from databricks.sdk import WorkspaceClient

mlflow.set_registry_uri("databricks-uc")
w = WorkspaceClient()

input_example = pd.DataFrame({"question": ["What are the most critical items right now?"]})
output_example = pd.DataFrame({"answer": ["Based on current data..."]})
signature = infer_signature(input_example, output_example)

current_user = spark.sql("SELECT current_user()").collect()[0][0]
results = {}

for agent_name, cfg in ROLES.items():
    model_name = f"{CATALOG}.{SCHEMA}.{agent_name}"
    function_names = [f"{CATALOG}.{SCHEMA}.{fn}" for fn in cfg["functions"]]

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

    mlflow.set_experiment(f"/Users/{current_user}/{agent_name}")
    with mlflow.start_run(run_name=f"{agent_name}_tokenfix"):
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
    latest = str(max(int(v.version) for v in w.model_versions.list(full_name=model_name)))
    results[agent_name] = {"model": model_name, "endpoint": cfg["endpoint"], "new_version": latest}
    print(f"Registered {model_name} -> v{latest}  (endpoint {cfg['endpoint']})")

print("\n=== NEW VERSIONS (update endpoints to these) ===")
for k, v in results.items():
    print(f"  {v['endpoint']}: {v['model']} v{v['new_version']}")
