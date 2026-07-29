# Databricks notebook source
# MAGIC %md
# MAGIC # Security Operations Agent
# MAGIC
# MAGIC This notebook creates a **Security Operations Knowledge Assistant** using Mosaic AI Agent Framework.
# MAGIC The agent can answer questions about:
# MAGIC - Security alerts and their status
# MAGIC - Notable events and security incidents
# MAGIC - Active investigations and their progress
# MAGIC - SOC workload and triage status
# MAGIC
# MAGIC ## Architecture
# MAGIC - **LLM**: Databricks Foundation Model (Llama 70B)
# MAGIC - **Tools**: SQL query tools registered in Unity Catalog
# MAGIC - **Framework**: LangGraph with MLflow integration

# COMMAND ----------

# MAGIC %pip install -q databricks-langchain langchain-community "langgraph<0.6" mlflow databricks-sdk databricks-agents
# MAGIC dbutils.library.restartPython()

# COMMAND ----------

# DBTITLE 1,Configuration
# Unity Catalog configuration
CATALOG = "ice_cyber"
SCHEMA = "cyberanalytics"
AGENT_SCHEMA = "cyberanalytics"  # Use same schema for agent artifacts

# Model configuration
LLM_ENDPOINT = "databricks-meta-llama-3-3-70b-instruct"

# Agent configuration
AGENT_NAME = "security_operations_agent"
AGENT_DESCRIPTION = "Security Operations assistant for querying alerts, incidents, and investigations"

# COMMAND ----------

# DBTITLE 1,Set Catalog and Create Agent Schema
spark.sql(f"USE CATALOG {CATALOG}")
spark.sql(f"CREATE SCHEMA IF NOT EXISTS {CATALOG}.{AGENT_SCHEMA}")
print(f"Schema {CATALOG}.{AGENT_SCHEMA} ready")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 1: Create SQL Tools as Unity Catalog Functions
# MAGIC
# MAGIC We'll register SQL query functions in Unity Catalog that the agent can call.

# COMMAND ----------

# DBTITLE 1,SQL Tool: Query Alerts
query_alerts_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.query_alerts(
    urgency STRING DEFAULT NULL,
    status STRING DEFAULT NULL,
    source STRING DEFAULT NULL
)
RETURNS TABLE (
    id BIGINT,
    alert_type STRING,
    urgency STRING,
    message STRING,
    source STRING,
    event_time TIMESTAMP,
    status STRING
)
LANGUAGE SQL
COMMENT 'Query security alerts with optional filters. Use this to find alerts by urgency (critical, high, medium, low), status (new, in_progress, closed), or source system. Returns top 50 results.'
RETURN
    SELECT id, alert_type, urgency, message, source, event_time, status
    FROM {CATALOG}.{SCHEMA}.alerts
    WHERE (urgency = query_alerts.urgency OR query_alerts.urgency IS NULL)
      AND (status = query_alerts.status OR query_alerts.status IS NULL)
      AND (source = query_alerts.source OR query_alerts.source IS NULL)
    ORDER BY
        CASE urgency
            WHEN 'critical' THEN 1
            WHEN 'high' THEN 2
            WHEN 'medium' THEN 3
            ELSE 4
        END,
        event_time DESC
    LIMIT 50;
"""

spark.sql(query_alerts_sql)
print("Created function: query_alerts")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Alert Statistics
alert_stats_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_alert_statistics()
RETURNS TABLE (
    urgency STRING,
    count BIGINT,
    percentage DOUBLE
)
LANGUAGE SQL
COMMENT 'Get alert count statistics grouped by urgency level. Returns count and percentage for each urgency level (critical, high, medium, low).'
RETURN
    WITH total AS (SELECT COUNT(*) as total_count FROM {CATALOG}.{SCHEMA}.alerts)
    SELECT
        urgency,
        COUNT(*) as count,
        ROUND(COUNT(*) * 100.0 / total.total_count, 2) as percentage
    FROM {CATALOG}.{SCHEMA}.alerts, total
    GROUP BY urgency, total.total_count
    ORDER BY
        CASE urgency
            WHEN 'critical' THEN 1
            WHEN 'high' THEN 2
            WHEN 'medium' THEN 3
            ELSE 4
        END;
"""

spark.sql(alert_stats_sql)
print("Created function: get_alert_statistics")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Query Notable Events
query_notable_events_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.query_notable_events(
    urgency STRING DEFAULT NULL,
    status STRING DEFAULT NULL,
    security_domain STRING DEFAULT NULL,
    owner STRING DEFAULT NULL
)
RETURNS TABLE (
    id BIGINT,
    event_time TIMESTAMP,
    urgency STRING,
    status STRING,
    owner STRING,
    title STRING,
    source STRING,
    destination STRING,
    security_domain STRING,
    event_count INT
)
LANGUAGE SQL
COMMENT 'Query notable security events with optional filters. Filter by urgency, status (New, In Progress, Closed), security_domain (Network, Endpoint, Identity, Cloud), or owner. Returns top 50 results.'
RETURN
    SELECT id, event_time, urgency, status, owner, title, source, destination, security_domain, event_count
    FROM {CATALOG}.{SCHEMA}.notable_events
    WHERE (urgency = query_notable_events.urgency OR query_notable_events.urgency IS NULL)
      AND (status = query_notable_events.status OR query_notable_events.status IS NULL)
      AND (security_domain = query_notable_events.security_domain OR query_notable_events.security_domain IS NULL)
      AND (owner = query_notable_events.owner OR query_notable_events.owner IS NULL)
    ORDER BY
        CASE urgency
            WHEN 'Critical' THEN 1
            WHEN 'High' THEN 2
            WHEN 'Medium' THEN 3
            ELSE 4
        END,
        event_time DESC
    LIMIT 50;
"""

spark.sql(query_notable_events_sql)
print("Created function: query_notable_events")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Notable Events by Domain
notable_events_by_domain_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_notable_events_by_domain()
RETURNS TABLE (
    security_domain STRING,
    total_events BIGINT,
    critical_count BIGINT,
    high_count BIGINT,
    unassigned_count BIGINT
)
LANGUAGE SQL
COMMENT 'Get notable events statistics grouped by security domain (Network, Endpoint, Identity, Cloud). Shows total events, critical/high counts, and unassigned events per domain.'
RETURN
    SELECT
        security_domain,
        COUNT(*) as total_events,
        SUM(CASE WHEN urgency = 'Critical' THEN 1 ELSE 0 END) as critical_count,
        SUM(CASE WHEN urgency = 'High' THEN 1 ELSE 0 END) as high_count,
        SUM(CASE WHEN owner IS NULL OR owner = '' OR owner = 'Unassigned' THEN 1 ELSE 0 END) as unassigned_count
    FROM {CATALOG}.{SCHEMA}.notable_events
    GROUP BY security_domain
    ORDER BY total_events DESC;
"""

spark.sql(notable_events_by_domain_sql)
print("Created function: get_notable_events_by_domain")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Query Investigations
query_investigations_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.query_investigations(
    status STRING DEFAULT NULL,
    priority STRING DEFAULT NULL,
    lead STRING DEFAULT NULL
)
RETURNS TABLE (
    id STRING,
    title STRING,
    status STRING,
    priority STRING,
    lead STRING,
    created_date DATE,
    updated_date DATE,
    events_count INT,
    progress INT,
    description STRING
)
LANGUAGE SQL
COMMENT 'Query security investigations with optional filters. Filter by status (Pending, In Progress, Closed), priority (Critical, High, Medium, Low), or investigation lead. Returns top 50 results.'
RETURN
    SELECT id, title, status, priority, lead, created_date, updated_date, events_count, progress, description
    FROM {CATALOG}.{SCHEMA}.investigations
    WHERE (status = query_investigations.status OR query_investigations.status IS NULL)
      AND (priority = query_investigations.priority OR query_investigations.priority IS NULL)
      AND (lead = query_investigations.lead OR query_investigations.lead IS NULL)
    ORDER BY
        CASE priority
            WHEN 'Critical' THEN 1
            WHEN 'High' THEN 2
            WHEN 'Medium' THEN 3
            ELSE 4
        END,
        updated_date DESC
    LIMIT 50;
"""

spark.sql(query_investigations_sql)
print("Created function: query_investigations")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Investigation Statistics
investigation_stats_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_investigation_statistics()
RETURNS TABLE (
    status STRING,
    count BIGINT,
    avg_progress DOUBLE,
    total_events BIGINT
)
LANGUAGE SQL
COMMENT 'Get investigation statistics grouped by status. Shows count, average progress percentage, and total associated events per status.'
RETURN
    SELECT
        status,
        COUNT(*) as count,
        ROUND(AVG(progress), 1) as avg_progress,
        SUM(events_count) as total_events
    FROM {CATALOG}.{SCHEMA}.investigations
    GROUP BY status
    ORDER BY count DESC;
"""

spark.sql(investigation_stats_sql)
print("Created function: get_investigation_statistics")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get SOC Workload Summary
soc_workload_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_soc_workload_summary()
RETURNS TABLE (
    metric STRING,
    value STRING
)
LANGUAGE SQL
COMMENT 'Get a summary of current SOC workload including open alerts, active investigations, unassigned events, and critical items requiring immediate attention.'
RETURN
    SELECT metric, value FROM (
        SELECT 'Total Open Alerts' as metric, CAST(COUNT(*) AS STRING) as value, 1 as sort_order
        FROM {CATALOG}.{SCHEMA}.alerts WHERE status != 'closed'
        UNION ALL
        SELECT 'Critical Alerts' as metric, CAST(COUNT(*) AS STRING) as value, 2 as sort_order
        FROM {CATALOG}.{SCHEMA}.alerts WHERE urgency = 'critical' AND status != 'closed'
        UNION ALL
        SELECT 'Active Investigations' as metric, CAST(COUNT(*) AS STRING) as value, 3 as sort_order
        FROM {CATALOG}.{SCHEMA}.investigations WHERE status IN ('Pending', 'In Progress')
        UNION ALL
        SELECT 'Critical Investigations' as metric, CAST(COUNT(*) AS STRING) as value, 4 as sort_order
        FROM {CATALOG}.{SCHEMA}.investigations WHERE priority = 'Critical' AND status != 'Closed'
        UNION ALL
        SELECT 'Unassigned Notable Events' as metric, CAST(COUNT(*) AS STRING) as value, 5 as sort_order
        FROM {CATALOG}.{SCHEMA}.notable_events WHERE owner IS NULL OR owner = '' OR owner = 'Unassigned'
        UNION ALL
        SELECT 'Events Pending Triage' as metric, CAST(COUNT(*) AS STRING) as value, 6 as sort_order
        FROM {CATALOG}.{SCHEMA}.notable_events WHERE status = 'New'
    ) t
    ORDER BY sort_order;
"""

spark.sql(soc_workload_sql)
print("Created function: get_soc_workload_summary")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2: Verify Tools

# COMMAND ----------

# DBTITLE 1,List Created Functions
display(spark.sql(f"SHOW FUNCTIONS IN {CATALOG}.{AGENT_SCHEMA}"))

# COMMAND ----------

# DBTITLE 1,Test SOC Workload Function
display(spark.sql(f"SELECT * FROM {CATALOG}.{AGENT_SCHEMA}.get_soc_workload_summary()"))

# COMMAND ----------

# DBTITLE 1,Test Alert Statistics Function
display(spark.sql(f"SELECT * FROM {CATALOG}.{AGENT_SCHEMA}.get_alert_statistics()"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 3: Create the Agent with LangGraph

# COMMAND ----------

# DBTITLE 1,Import Libraries
import mlflow
from databricks_langchain import ChatDatabricks, UCFunctionToolkit
from langgraph.prebuilt import create_react_agent
from langchain_core.messages import HumanMessage, AIMessage

# Set MLflow experiment
mlflow.set_experiment(f"/Users/{spark.sql('SELECT current_user()').collect()[0][0]}/security_operations_agent")

# COMMAND ----------

# DBTITLE 1,Configure the LLM
llm = ChatDatabricks(
    endpoint=LLM_ENDPOINT,
    temperature=0.1,  # Low temperature for factual responses
    max_tokens=1024,
)

print(f"LLM configured: {LLM_ENDPOINT}")

# COMMAND ----------

# DBTITLE 1,Load UC Function Tools
# Define the function names we created
function_names = [
    f"{CATALOG}.{AGENT_SCHEMA}.query_alerts",
    f"{CATALOG}.{AGENT_SCHEMA}.get_alert_statistics",
    f"{CATALOG}.{AGENT_SCHEMA}.query_notable_events",
    f"{CATALOG}.{AGENT_SCHEMA}.get_notable_events_by_domain",
    f"{CATALOG}.{AGENT_SCHEMA}.query_investigations",
    f"{CATALOG}.{AGENT_SCHEMA}.get_investigation_statistics",
    f"{CATALOG}.{AGENT_SCHEMA}.get_soc_workload_summary",
]

# Create toolkit from Unity Catalog functions
toolkit = UCFunctionToolkit(function_names=function_names)

# Get all tools
tools = toolkit.tools

print(f"Loaded {len(tools)} tools:")
for tool in tools:
    print(f"  - {tool.name}: {tool.description[:80]}...")

# COMMAND ----------

# DBTITLE 1,Define System Prompt
SYSTEM_PROMPT = """You are a Security Operations Assistant for the CyberAnalytics platform. You help SOC analysts, security engineers, and incident responders understand the current security posture and investigate issues.

## Your Capabilities
You have access to the following tools to query security data:
- **query_alerts**: Find security alerts by urgency, status, or source
- **get_alert_statistics**: Get alert counts by urgency level
- **query_notable_events**: Find notable security events by domain, status, or owner
- **get_notable_events_by_domain**: Get event statistics by security domain
- **query_investigations**: Find investigations by status, priority, or lead
- **get_investigation_statistics**: Get investigation statistics by status
- **get_soc_workload_summary**: Get overall SOC workload metrics

## Guidelines
1. **Always use tools** to get current data - don't make up numbers
2. **Be specific** - when asked about alerts or events, query the data first
3. **Provide context** - explain what the numbers mean for security posture
4. **Prioritize critical items** - highlight critical/high severity items that need attention
5. **Be concise** - provide clear, actionable summaries
6. **Suggest next steps** - recommend actions based on the data

## Response Format
- Start with a direct answer to the question
- Include relevant statistics from the tools
- Highlight items requiring immediate attention
- End with recommended actions if appropriate

Remember: You're helping security professionals make decisions. Be accurate and helpful."""

# COMMAND ----------

# DBTITLE 1,Create the Agent
# Create ReAct agent with tools
agent = create_react_agent(
    model=llm,
    tools=tools,
    prompt=SYSTEM_PROMPT,
)

print("Security Operations Agent created successfully!")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 4: Test the Agent

# COMMAND ----------

# DBTITLE 1,Agent Test Function
def run_agent(question: str):
    """Run the agent and display results."""
    print(f"Question: {question}\n")
    print("-" * 50)

    with mlflow.start_span(name="agent_invocation") as span:
        result = agent.invoke({
            "messages": [HumanMessage(content=question)]
        })

    # Get the final response
    final_message = result["messages"][-1]
    print(f"\nAnswer:\n{final_message.content}")

    return result

# COMMAND ----------

# DBTITLE 1,Test: SOC Workload Summary
result = run_agent("What's the current SOC workload? How many critical items need attention?")

# COMMAND ----------

# DBTITLE 1,Test: Alert Analysis
result = run_agent("Show me the distribution of alerts by urgency level. What percentage are critical?")

# COMMAND ----------

# DBTITLE 1,Test: Notable Events by Domain
result = run_agent("Which security domain has the most notable events? Are there any unassigned events?")

# COMMAND ----------

# DBTITLE 1,Test: Investigation Status
result = run_agent("How many investigations are currently in progress? What's the average progress?")

# COMMAND ----------

# DBTITLE 1,Test: Critical Items
result = run_agent("List all critical alerts and critical investigations that are not yet resolved.")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 5: Log and Register the Agent with MLflow

# COMMAND ----------

# DBTITLE 1,Create Agent Wrapper for MLflow
from mlflow.pyfunc import PythonModel
from typing import Dict, Any, List
import pandas as pd

class SecurityOperationsAgent(PythonModel):
    """MLflow-compatible wrapper for the Security Operations Agent."""

    def load_context(self, context):
        """Load the agent components."""
        import os

        # For Model Serving: get credentials from serving context
        # Model Serving injects these via the serving runtime
        serving_host = os.environ.get("DATABRICKS_HOST")
        serving_token = os.environ.get("DATABRICKS_TOKEN")

        # If not set by serving, try to get from mlflow context for local testing
        if not serving_host or not serving_token:
            try:
                import mlflow
                # In Databricks notebook context, these work automatically
                serving_host = mlflow.utils.databricks_utils.get_databricks_host_creds().host
                serving_token = mlflow.utils.databricks_utils.get_databricks_host_creds().token
            except Exception:
                pass

        # Set environment variables so SDK clients can auto-discover them
        if serving_host:
            os.environ["DATABRICKS_HOST"] = serving_host
        if serving_token:
            os.environ["DATABRICKS_TOKEN"] = serving_token

        from databricks_langchain import ChatDatabricks, UCFunctionToolkit
        from langgraph.prebuilt import create_react_agent

        # Configuration
        self.catalog = "ice_cyber"
        self.schema = "cyberanalytics"
        self.llm_endpoint = "databricks-meta-llama-3-3-70b-instruct"

        self.system_prompt = """You are a Security Operations Assistant for the CyberAnalytics platform. You help SOC analysts, security engineers, and incident responders understand the current security posture and investigate issues.

## Your Capabilities
You have access to tools to query security alerts, notable events, and investigations.

## Guidelines
1. Always use tools to get current data
2. Be specific and provide context
3. Prioritize critical items
4. Be concise and actionable

Remember: You're helping security professionals make decisions. Be accurate and helpful."""

        # Initialize LLM - will auto-detect credentials from environment
        self.llm = ChatDatabricks(
            endpoint=self.llm_endpoint,
            temperature=0.1,
            max_tokens=1024,
        )

        # Load tools from Unity Catalog using function names
        function_names = [
            f"{self.catalog}.{self.schema}.query_alerts",
            f"{self.catalog}.{self.schema}.get_alert_statistics",
            f"{self.catalog}.{self.schema}.query_notable_events",
            f"{self.catalog}.{self.schema}.get_notable_events_by_domain",
            f"{self.catalog}.{self.schema}.query_investigations",
            f"{self.catalog}.{self.schema}.get_investigation_statistics",
            f"{self.catalog}.{self.schema}.get_soc_workload_summary",
        ]
        self.toolkit = UCFunctionToolkit(function_names=function_names)
        self.tools = self.toolkit.tools

        # Create agent
        self.agent = create_react_agent(
            model=self.llm,
            tools=self.tools,
            prompt=self.system_prompt,
        )

    def predict(self, context, model_input) -> pd.DataFrame:
        """Process questions and return answers.

        Args:
            context: MLflow context (unused)
            model_input: DataFrame or dict with 'question' column/key

        Returns:
            DataFrame with 'answer' column
        """
        from langchain_core.messages import HumanMessage

        # Handle both DataFrame and dict input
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

            try:
                # Create message for agent
                lc_messages = [HumanMessage(content=question)]

                # Run agent
                result = self.agent.invoke({"messages": lc_messages})

                # Extract response
                final_message = result["messages"][-1]
                answers.append(final_message.content)
            except Exception as e:
                answers.append(f"Error processing question: {str(e)}")

        return pd.DataFrame({"answer": answers})

# COMMAND ----------

# DBTITLE 1,Log the Agent to MLflow
import mlflow
from mlflow.models.signature import infer_signature
import pandas as pd

# Configure MLflow to use Unity Catalog for model registry
mlflow.set_registry_uri("databricks-uc")

# Create input and output examples as DataFrames
input_example = pd.DataFrame({"question": ["What is the current SOC workload?"]})
output_example = pd.DataFrame({"answer": ["Based on the current data, your SOC workload is..."]})

# Infer signature from examples
signature = infer_signature(input_example, output_example)

# Declare resource dependencies so Model Serving auto-injects an OAuth token
# (needed for the WorkspaceClient() that databricks_langchain constructs at load).
from mlflow.models.resources import DatabricksServingEndpoint, DatabricksFunction
_resources = [DatabricksServingEndpoint(endpoint_name=LLM_ENDPOINT)] + [
    DatabricksFunction(function_name=f"{CATALOG}.{AGENT_SCHEMA}.{fn}")
    for fn in ("query_alerts", "get_alert_statistics", "query_notable_events",
               "get_notable_events_by_domain", "query_investigations",
               "get_investigation_statistics", "get_soc_workload_summary")
]

# Log the agent
with mlflow.start_run(run_name="security_operations_agent_v1") as run:
    # Log model with signature and input example (required for UC)
    model_info = mlflow.pyfunc.log_model(
        artifact_path="agent",
        python_model=SecurityOperationsAgent(),
        pip_requirements=[
            "databricks-langchain",
            "langchain-community",
            "langgraph<0.6",
            "mlflow",
            "databricks-sdk",
            "databricks-agents",
        ],
        signature=signature,
        input_example=input_example,
        registered_model_name=f"{CATALOG}.{AGENT_SCHEMA}.{AGENT_NAME}",
        resources=_resources,
    )

    # Log parameters
    mlflow.log_params({
        "llm_endpoint": LLM_ENDPOINT,
        "catalog": CATALOG,
        "schema": AGENT_SCHEMA,
        "num_tools": len(tools),
    })

    print(f"Model logged to: {model_info.model_uri}")
    print(f"Run ID: {run.info.run_id}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 6: Deploy to Model Serving Endpoint

# COMMAND ----------

# DBTITLE 1,Deploy Agent to Model Serving
from databricks.sdk import WorkspaceClient
from databricks.sdk.service.serving import (
    EndpointCoreConfigInput,
    ServedEntityInput,
    AutoCaptureConfigInput,
)
import time

# Initialize Databricks SDK client
w = WorkspaceClient()

# Get the latest model version via UC model_versions (workspace registry doesn't accept three-part names)
model_name = f"{CATALOG}.{AGENT_SCHEMA}.{AGENT_NAME}"
_versions = list(w.model_versions.list(full_name=model_name))
latest_version = str(max(int(v.version) for v in _versions))

print(f"Deploying model: {model_name} version {latest_version}")

# Define endpoint name
endpoint_name = "security-operations-agent"

# Check if endpoint exists
existing_endpoints = [ep.name for ep in w.serving_endpoints.list()]

if endpoint_name in existing_endpoints:
    print(f"Endpoint '{endpoint_name}' already exists. Updating...")

    # Update existing endpoint
    w.serving_endpoints.update_config_and_wait(
        name=endpoint_name,
        served_entities=[
            ServedEntityInput(
                entity_name=model_name,
                entity_version=latest_version,
                workload_size="Small",
                scale_to_zero_enabled=True,
            )
        ],
    )
    print(f"Endpoint updated successfully!")
else:
    print(f"Creating new endpoint '{endpoint_name}'...")

    # Create new endpoint (legacy auto_capture_config deprecated)
    w.serving_endpoints.create_and_wait(
        name=endpoint_name,
        config=EndpointCoreConfigInput(
            name=endpoint_name,
            served_entities=[
                ServedEntityInput(
                    entity_name=model_name,
                    entity_version=latest_version,
                    workload_size="Small",
                    scale_to_zero_enabled=True,
                )
            ],
        ),
    )
    print(f"Endpoint created successfully!")

# Get endpoint status
endpoint = w.serving_endpoints.get(name=endpoint_name)
print(f"\nEndpoint Status: {endpoint.state.ready}")
print(f"Endpoint URL: https://{w.config.host}/serving-endpoints/{endpoint_name}/invocations")

# COMMAND ----------

# DBTITLE 1,Test the Deployed Endpoint
import requests
import json

# Get endpoint details
endpoint = w.serving_endpoints.get(name=endpoint_name)

# Only test if endpoint is ready
if endpoint.state.ready == "READY":
    # Get the workspace token
    token = dbutils.notebook.entry_point.getDbutils().notebook().getContext().apiToken().get()

    # Build the endpoint URL
    host = spark.conf.get("spark.databricks.workspaceUrl")
    endpoint_url = f"https://{host}/serving-endpoints/{endpoint_name}/invocations"

    # Test payload
    test_payload = {
        "inputs": {
            "question": "What is the current SOC workload?"
        }
    }

    # Make request
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }

    response = requests.post(endpoint_url, headers=headers, json=test_payload)

    if response.status_code == 200:
        result = response.json()
        print("✅ Endpoint test successful!")
        print(f"\nQuestion: {test_payload['inputs']['question']}")
        print(f"\nAnswer: {result.get('predictions', [{}])[0].get('answer', 'No response')}")
    else:
        print(f"❌ Endpoint test failed: {response.status_code}")
        print(response.text)
else:
    print(f"⏳ Endpoint not ready yet. Status: {endpoint.state.ready}")
    print("Please wait for the endpoint to finish deploying before testing.")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Summary
# MAGIC
# MAGIC This notebook created:
# MAGIC
# MAGIC 1. **7 SQL Tools** in Unity Catalog:
# MAGIC    - `query_alerts` - Query alerts with filters
# MAGIC    - `get_alert_statistics` - Alert distribution stats
# MAGIC    - `query_notable_events` - Query notable events
# MAGIC    - `get_notable_events_by_domain` - Events by security domain
# MAGIC    - `query_investigations` - Query investigations
# MAGIC    - `get_investigation_statistics` - Investigation stats
# MAGIC    - `get_soc_workload_summary` - SOC workload overview
# MAGIC
# MAGIC 2. **Security Operations Agent** using LangGraph with:
# MAGIC    - Databricks Foundation Model (Llama 70B)
# MAGIC    - Unity Catalog function tools
# MAGIC    - MLflow logging and registration
# MAGIC
# MAGIC 3. **Model Serving Endpoint**:
# MAGIC    - Endpoint name: `security-operations-agent`
# MAGIC    - Auto-scaling with scale-to-zero enabled
# MAGIC    - Inference logging for monitoring
# MAGIC
# MAGIC ### Integration
# MAGIC The endpoint can be called from the CyberAnalytics UI:
# MAGIC - **Endpoint URL**: `/serving-endpoints/security-operations-agent/invocations`
# MAGIC - **Input**: `{"inputs": {"question": "your question here"}}`
# MAGIC - **Output**: `{"predictions": [{"answer": "response"}]}`
