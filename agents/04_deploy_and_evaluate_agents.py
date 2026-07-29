# Databricks notebook source
# MAGIC %md
# MAGIC # Deploy and Evaluate CyberAnalytics Agents
# MAGIC
# MAGIC This notebook handles the complete deployment and evaluation lifecycle for all CyberAnalytics agents:
# MAGIC
# MAGIC 1. **Deploy agents** to Databricks Model Serving endpoints
# MAGIC 2. **Create evaluation datasets** with sample questions and expected behaviors
# MAGIC 3. **Run evaluations** using Mosaic AI Agent Evaluation
# MAGIC 4. **Monitor and compare** agent performance
# MAGIC
# MAGIC ## Prerequisites
# MAGIC Run the following notebooks first to create the agents:
# MAGIC - `01_security_operations_agent`
# MAGIC - `02_threat_intelligence_agent`
# MAGIC - `03_compliance_metrics_agent`

# COMMAND ----------

# MAGIC %pip install databricks-sdk mlflow databricks-agents --quiet
# MAGIC dbutils.library.restartPython()

# COMMAND ----------

# DBTITLE 1,Configuration
# Unity Catalog configuration
CATALOG = "ice_cyber"
AGENT_SCHEMA = "cyberanalytics"

# Agent configurations
AGENTS = {
    "security_operations_agent": {
        # Must match app/services/agent_service.py:AGENT_CONFIG.endpoint_name
        "endpoint_name": "security-operations-agent",
        "description": "Security Operations assistant for alerts, investigations, and SOC workload",
        "workload_size": "Small",
    },
    "threat_intelligence_agent": {
        "endpoint_name": "cyberanalytics-threat-intel-agent",
        "description": "Threat Intelligence assistant for IOCs, threat actors, and intel feeds",
        "workload_size": "Small",
    },
    "compliance_metrics_agent": {
        "endpoint_name": "cyberanalytics-compliance-agent",
        "description": "Compliance & Metrics assistant for KPIs, risk profiles, and security posture",
        "workload_size": "Small",
    },
}

# COMMAND ----------

# MAGIC %md
# MAGIC ## Part 1: Deploy Agents to Model Serving

# COMMAND ----------

# DBTITLE 1,Import Dependencies
from databricks.sdk import WorkspaceClient
from databricks.sdk.service.serving import (
    EndpointCoreConfigInput,
    ServedEntityInput,
    AutoCaptureConfigInput,
)
from databricks.sdk.service.catalog import ModelVersionInfo
import time

w = WorkspaceClient()

# COMMAND ----------

# DBTITLE 1,Get Latest Model Versions
def get_latest_model_version(model_name: str) -> int:
    """Get the latest version of a registered model."""
    full_name = f"{CATALOG}.{AGENT_SCHEMA}.{model_name}"
    try:
        versions = list(w.model_versions.list(full_name=full_name))
        if versions:
            return max(v.version for v in versions)
        return None
    except Exception as e:
        print(f"Error getting model version for {model_name}: {e}")
        return None

# Check all agents
print("Agent Model Versions:")
print("-" * 50)
for agent_name in AGENTS.keys():
    version = get_latest_model_version(agent_name)
    print(f"  {agent_name}: v{version}" if version else f"  {agent_name}: NOT FOUND")

# COMMAND ----------

# DBTITLE 1,Deploy Agent Function
def deploy_agent(agent_name: str, config: dict) -> str:
    """Deploy an agent to Model Serving endpoint."""
    full_model_name = f"{CATALOG}.{AGENT_SCHEMA}.{agent_name}"
    endpoint_name = config["endpoint_name"]
    workload_size = config["workload_size"]

    # Get latest version
    version = get_latest_model_version(agent_name)
    if not version:
        print(f"❌ Model {agent_name} not found. Run the creation notebook first.")
        return None

    print(f"\nDeploying {agent_name} v{version} to endpoint '{endpoint_name}'...")

    # Check if endpoint exists
    try:
        existing = w.serving_endpoints.get(endpoint_name)
        endpoint_exists = True
        print(f"  Endpoint exists, updating...")
    except:
        endpoint_exists = False
        print(f"  Creating new endpoint...")

    # Endpoint configuration
    served_entity = ServedEntityInput(
        entity_name=full_model_name,
        entity_version=str(version),
        scale_to_zero_enabled=True,
        workload_size=workload_size,
    )

    config_input = EndpointCoreConfigInput(
        served_entities=[served_entity],
        auto_capture_config=AutoCaptureConfigInput(
            catalog_name=CATALOG,
            schema_name=AGENT_SCHEMA,
            table_name_prefix=f"{agent_name}_logs",
            enabled=True,
        ),
    )

    try:
        if endpoint_exists:
            # Update existing endpoint
            w.serving_endpoints.update_config(
                name=endpoint_name,
                served_entities=[served_entity],
            )
        else:
            # Create new endpoint
            w.serving_endpoints.create(
                name=endpoint_name,
                config=config_input,
            )

        print(f"  ✅ Deployment initiated for {endpoint_name}")
        return endpoint_name

    except Exception as e:
        print(f"  ❌ Deployment failed: {e}")
        return None

# COMMAND ----------

# DBTITLE 1,Deploy All Agents
deployed_endpoints = {}

for agent_name, config in AGENTS.items():
    endpoint = deploy_agent(agent_name, config)
    if endpoint:
        deployed_endpoints[agent_name] = endpoint

print("\n" + "=" * 50)
print("Deployment Summary:")
print("=" * 50)
for agent, endpoint in deployed_endpoints.items():
    print(f"  {agent} -> {endpoint}")

# COMMAND ----------

# DBTITLE 1,Wait for Endpoints to be Ready
def wait_for_endpoint(endpoint_name: str, timeout_minutes: int = 30) -> bool:
    """Wait for endpoint to be ready."""
    print(f"Waiting for {endpoint_name} to be ready...")
    start_time = time.time()
    timeout_seconds = timeout_minutes * 60

    while time.time() - start_time < timeout_seconds:
        try:
            endpoint = w.serving_endpoints.get(endpoint_name)
            state = endpoint.state.ready

            if state == "READY":
                print(f"  ✅ {endpoint_name} is READY")
                return True
            elif state == "NOT_READY":
                config_state = endpoint.state.config_update
                print(f"  ⏳ {endpoint_name}: {config_state}")
            else:
                print(f"  ⏳ {endpoint_name}: {state}")

        except Exception as e:
            print(f"  ⚠️ Error checking status: {e}")

        time.sleep(30)

    print(f"  ❌ Timeout waiting for {endpoint_name}")
    return False

# Wait for all endpoints
print("\nWaiting for endpoints to be ready...")
print("-" * 50)

for endpoint_name in deployed_endpoints.values():
    wait_for_endpoint(endpoint_name, timeout_minutes=20)

# COMMAND ----------

# DBTITLE 1,Test Deployed Endpoints
import requests

def test_endpoint(endpoint_name: str, question: str) -> str:
    """Test a deployed endpoint."""
    try:
        # Get endpoint URL
        endpoint = w.serving_endpoints.get(endpoint_name)

        # Use the serving endpoint directly
        from databricks.sdk.service.serving import ChatMessage, ChatMessageRole

        response = w.serving_endpoints.query(
            name=endpoint_name,
            messages=[
                ChatMessage(role=ChatMessageRole.USER, content=question)
            ]
        )

        return response.choices[0].message.content

    except Exception as e:
        return f"Error: {e}"

# Test each endpoint
print("\nTesting Deployed Endpoints:")
print("=" * 50)

test_questions = {
    "cyberanalytics-secops-agent": "What's the current SOC workload?",
    "cyberanalytics-threat-intel-agent": "How many IOCs do we track?",
    "cyberanalytics-compliance-agent": "What's our overall compliance score?",
}

for endpoint_name, question in test_questions.items():
    if endpoint_name in deployed_endpoints.values():
        print(f"\n{endpoint_name}:")
        print(f"  Q: {question}")
        response = test_endpoint(endpoint_name, question)
        print(f"  A: {response[:200]}..." if len(response) > 200 else f"  A: {response}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Part 2: Create Evaluation Datasets

# COMMAND ----------

# DBTITLE 1,Security Operations Evaluation Dataset
secops_eval_data = [
    {
        "request": "What's the current SOC workload?",
        "expected_retrieved_context": ["alerts", "investigations", "notable_events"],
        "expected_response_keywords": ["alerts", "investigations", "critical"],
    },
    {
        "request": "Show me all critical alerts",
        "expected_retrieved_context": ["alerts"],
        "expected_response_keywords": ["critical", "alert", "urgency"],
    },
    {
        "request": "How many investigations are in progress?",
        "expected_retrieved_context": ["investigations"],
        "expected_response_keywords": ["investigation", "progress", "status"],
    },
    {
        "request": "What's the distribution of alerts by urgency?",
        "expected_retrieved_context": ["alerts"],
        "expected_response_keywords": ["critical", "high", "medium", "low", "percentage"],
    },
    {
        "request": "Which security domain has the most notable events?",
        "expected_retrieved_context": ["notable_events"],
        "expected_response_keywords": ["domain", "network", "endpoint", "identity"],
    },
    {
        "request": "Are there any unassigned events that need attention?",
        "expected_retrieved_context": ["notable_events"],
        "expected_response_keywords": ["unassigned", "triage", "owner"],
    },
    {
        "request": "Show me critical investigations that are still open",
        "expected_retrieved_context": ["investigations"],
        "expected_response_keywords": ["critical", "open", "investigation"],
    },
    {
        "request": "What's the average progress of active investigations?",
        "expected_retrieved_context": ["investigations"],
        "expected_response_keywords": ["progress", "average", "percent"],
    },
]

# Save to Delta table
secops_eval_df = spark.createDataFrame(secops_eval_data)
secops_eval_df.write.format("delta").mode("overwrite").saveAsTable(
    f"{CATALOG}.{AGENT_SCHEMA}.secops_agent_eval_dataset"
)
print(f"Created: {CATALOG}.{AGENT_SCHEMA}.secops_agent_eval_dataset")

# COMMAND ----------

# DBTITLE 1,Threat Intelligence Evaluation Dataset
threat_intel_eval_data = [
    {
        "request": "How many IOCs do we have?",
        "expected_retrieved_context": ["iocs"],
        "expected_response_keywords": ["ioc", "indicator", "total"],
    },
    {
        "request": "What types of IOCs are most common?",
        "expected_retrieved_context": ["iocs"],
        "expected_response_keywords": ["ip", "domain", "hash", "type"],
    },
    {
        "request": "Show me critical IOCs with high confidence",
        "expected_retrieved_context": ["iocs"],
        "expected_response_keywords": ["critical", "confidence", "ioc"],
    },
    {
        "request": "Which threat actors are currently active?",
        "expected_retrieved_context": ["threat_actors"],
        "expected_response_keywords": ["active", "threat actor", "apt"],
    },
    {
        "request": "What countries have the most threat actors?",
        "expected_retrieved_context": ["threat_actors"],
        "expected_response_keywords": ["country", "origin", "actor"],
    },
    {
        "request": "What are the top 10 IOCs by hit count?",
        "expected_retrieved_context": ["iocs"],
        "expected_response_keywords": ["hit", "detected", "top"],
    },
    {
        "request": "Are our intelligence feeds working properly?",
        "expected_retrieved_context": ["intelligence_feeds"],
        "expected_response_keywords": ["feed", "status", "active", "sync"],
    },
    {
        "request": "Find any malicious IP addresses we should block",
        "expected_retrieved_context": ["iocs"],
        "expected_response_keywords": ["ip", "block", "malicious"],
    },
]

threat_intel_eval_df = spark.createDataFrame(threat_intel_eval_data)
threat_intel_eval_df.write.format("delta").mode("overwrite").saveAsTable(
    f"{CATALOG}.{AGENT_SCHEMA}.threat_intel_agent_eval_dataset"
)
print(f"Created: {CATALOG}.{AGENT_SCHEMA}.threat_intel_agent_eval_dataset")

# COMMAND ----------

# DBTITLE 1,Compliance & Metrics Evaluation Dataset
compliance_eval_data = [
    {
        "request": "What's our overall compliance posture?",
        "expected_retrieved_context": ["network_segments", "compliance"],
        "expected_response_keywords": ["compliance", "score", "percentage"],
    },
    {
        "request": "Which network segments have the highest risk?",
        "expected_retrieved_context": ["network_segments"],
        "expected_response_keywords": ["risk", "segment", "high"],
    },
    {
        "request": "Show me our security KPIs",
        "expected_retrieved_context": ["kpis"],
        "expected_response_keywords": ["kpi", "metric", "performance"],
    },
    {
        "request": "What's our risk profile across categories?",
        "expected_retrieved_context": ["risk_profile"],
        "expected_response_keywords": ["risk", "category", "score"],
    },
    {
        "request": "How effective is our threat hunting program?",
        "expected_retrieved_context": ["threat_hunting"],
        "expected_response_keywords": ["detected", "resolved", "rate"],
    },
    {
        "request": "Are there any non-compliant network segments?",
        "expected_retrieved_context": ["network_segments"],
        "expected_response_keywords": ["compliance", "segment", "below"],
    },
    {
        "request": "What's our MTTD and MTTR?",
        "expected_retrieved_context": ["security_metrics"],
        "expected_response_keywords": ["mttd", "mttr", "time", "detect", "respond"],
    },
    {
        "request": "Are all data sources healthy?",
        "expected_retrieved_context": ["data_sources"],
        "expected_response_keywords": ["healthy", "degraded", "offline", "source"],
    },
]

compliance_eval_df = spark.createDataFrame(compliance_eval_data)
compliance_eval_df.write.format("delta").mode("overwrite").saveAsTable(
    f"{CATALOG}.{AGENT_SCHEMA}.compliance_agent_eval_dataset"
)
print(f"Created: {CATALOG}.{AGENT_SCHEMA}.compliance_agent_eval_dataset")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Part 3: Run Agent Evaluations

# COMMAND ----------

# DBTITLE 1,Import Evaluation Libraries
import mlflow
from databricks import agents

# Set experiment for evaluations
mlflow.set_experiment(f"/Users/{spark.sql('SELECT current_user()').collect()[0][0]}/agent_evaluations")

# COMMAND ----------

# DBTITLE 1,Evaluate Security Operations Agent
# Load evaluation data
secops_eval_df = spark.read.table(f"{CATALOG}.{AGENT_SCHEMA}.secops_agent_eval_dataset")

# Get the model
secops_model_name = f"{CATALOG}.{AGENT_SCHEMA}.security_operations_agent"

# Run evaluation
with mlflow.start_run(run_name="secops_agent_evaluation"):
    # Log evaluation dataset
    mlflow.log_param("eval_dataset", f"{CATALOG}.{AGENT_SCHEMA}.secops_agent_eval_dataset")
    mlflow.log_param("model_name", secops_model_name)
    mlflow.log_param("num_examples", secops_eval_df.count())

    # Run agent evaluation
    eval_results = agents.evaluate(
        model=secops_model_name,
        data=secops_eval_df.toPandas(),
        model_type="databricks-agent",
    )

    print("\nSecurity Operations Agent Evaluation Results:")
    print("-" * 50)
    print(eval_results.metrics)

    # Log metrics
    for metric_name, metric_value in eval_results.metrics.items():
        if isinstance(metric_value, (int, float)):
            mlflow.log_metric(metric_name, metric_value)

# COMMAND ----------

# DBTITLE 1,Evaluate Threat Intelligence Agent
threat_intel_eval_df = spark.read.table(f"{CATALOG}.{AGENT_SCHEMA}.threat_intel_agent_eval_dataset")
threat_intel_model_name = f"{CATALOG}.{AGENT_SCHEMA}.threat_intelligence_agent"

with mlflow.start_run(run_name="threat_intel_agent_evaluation"):
    mlflow.log_param("eval_dataset", f"{CATALOG}.{AGENT_SCHEMA}.threat_intel_agent_eval_dataset")
    mlflow.log_param("model_name", threat_intel_model_name)
    mlflow.log_param("num_examples", threat_intel_eval_df.count())

    eval_results = agents.evaluate(
        model=threat_intel_model_name,
        data=threat_intel_eval_df.toPandas(),
        model_type="databricks-agent",
    )

    print("\nThreat Intelligence Agent Evaluation Results:")
    print("-" * 50)
    print(eval_results.metrics)

    for metric_name, metric_value in eval_results.metrics.items():
        if isinstance(metric_value, (int, float)):
            mlflow.log_metric(metric_name, metric_value)

# COMMAND ----------

# DBTITLE 1,Evaluate Compliance & Metrics Agent
compliance_eval_df = spark.read.table(f"{CATALOG}.{AGENT_SCHEMA}.compliance_agent_eval_dataset")
compliance_model_name = f"{CATALOG}.{AGENT_SCHEMA}.compliance_metrics_agent"

with mlflow.start_run(run_name="compliance_agent_evaluation"):
    mlflow.log_param("eval_dataset", f"{CATALOG}.{AGENT_SCHEMA}.compliance_agent_eval_dataset")
    mlflow.log_param("model_name", compliance_model_name)
    mlflow.log_param("num_examples", compliance_eval_df.count())

    eval_results = agents.evaluate(
        model=compliance_model_name,
        data=compliance_eval_df.toPandas(),
        model_type="databricks-agent",
    )

    print("\nCompliance & Metrics Agent Evaluation Results:")
    print("-" * 50)
    print(eval_results.metrics)

    for metric_name, metric_value in eval_results.metrics.items():
        if isinstance(metric_value, (int, float)):
            mlflow.log_metric(metric_name, metric_value)

# COMMAND ----------

# MAGIC %md
# MAGIC ## Part 4: Summary and Endpoints

# COMMAND ----------

# DBTITLE 1,Get Endpoint URLs
print("=" * 60)
print("CyberAnalytics Agent Deployment Summary")
print("=" * 60)

for agent_name, config in AGENTS.items():
    endpoint_name = config["endpoint_name"]
    try:
        endpoint = w.serving_endpoints.get(endpoint_name)
        state = endpoint.state.ready
        status = "✅ READY" if state == "READY" else f"⏳ {state}"

        print(f"\n{agent_name}:")
        print(f"  Endpoint: {endpoint_name}")
        print(f"  Status: {status}")
        print(f"  Description: {config['description']}")

    except Exception as e:
        print(f"\n{agent_name}:")
        print(f"  ❌ Endpoint not found: {e}")

# COMMAND ----------

# DBTITLE 1,Integration Code Examples
print("""
================================================================================
INTEGRATION CODE EXAMPLES
================================================================================

1. Python SDK:
--------------
from databricks.sdk import WorkspaceClient
from databricks.sdk.service.serving import ChatMessage, ChatMessageRole

w = WorkspaceClient()

# Query Security Operations Agent
response = w.serving_endpoints.query(
    name="cyberanalytics-secops-agent",
    messages=[ChatMessage(role=ChatMessageRole.USER, content="What's the SOC workload?")]
)
print(response.choices[0].message.content)

2. REST API (curl):
-------------------
curl -X POST "https://<workspace>.databricks.com/serving-endpoints/cyberanalytics-secops-agent/invocations" \\
  -H "Authorization: Bearer $DATABRICKS_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"messages": [{"role": "user", "content": "What alerts need attention?"}]}'

3. SQL (ai_query):
------------------
SELECT ai_query(
    'cyberanalytics-secops-agent',
    'What is the current SOC workload?'
) as response;

================================================================================
""")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Cleanup (Optional)
# MAGIC
# MAGIC Uncomment and run the cell below to delete endpoints (for testing/cleanup).

# COMMAND ----------

# # Delete endpoints
# for agent_name, config in AGENTS.items():
#     endpoint_name = config["endpoint_name"]
#     try:
#         w.serving_endpoints.delete(endpoint_name)
#         print(f"Deleted: {endpoint_name}")
#     except Exception as e:
#         print(f"Could not delete {endpoint_name}: {e}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Next Steps
# MAGIC
# MAGIC 1. **Monitor endpoints** in the Serving UI
# MAGIC 2. **Review evaluation results** in MLflow experiments
# MAGIC 3. **Integrate with CyberAnalytics app** - update the UI to call these endpoints
# MAGIC 4. **Set up alerting** for endpoint health
# MAGIC 5. **Iterate on prompts** based on evaluation feedback
