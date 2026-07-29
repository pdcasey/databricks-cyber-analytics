# Databricks notebook source
# MAGIC %md
# MAGIC # Compliance & Metrics Agent
# MAGIC
# MAGIC This notebook creates a **Compliance & Metrics Knowledge Assistant** using Mosaic AI Agent Framework.
# MAGIC The agent can answer questions about:
# MAGIC - Security KPIs and performance metrics
# MAGIC - Risk profiles and scores
# MAGIC - Network segment compliance and security posture
# MAGIC - Threat hunting effectiveness
# MAGIC - Security metrics trends
# MAGIC
# MAGIC ## Architecture
# MAGIC - **LLM**: Databricks Foundation Model (DBRX or Llama)
# MAGIC - **Tools**: SQL query tools for metrics and compliance data
# MAGIC - **Framework**: LangGraph with MLflow integration

# COMMAND ----------

# MAGIC %pip install databricks-langchain langchain-community langgraph mlflow databricks-sdk --quiet
# MAGIC dbutils.library.restartPython()

# COMMAND ----------

# DBTITLE 1,Configuration
import os

# Unity Catalog configuration
CATALOG = "ice_cyber"
SCHEMA = "cyberanalytics"
AGENT_SCHEMA = "cyberanalytics"

# Model configuration
LLM_ENDPOINT = "databricks-meta-llama-3-1-70b-instruct"

# Agent configuration
AGENT_NAME = "compliance_metrics_agent"
AGENT_DESCRIPTION = "Compliance and Metrics assistant for querying KPIs, risk profiles, and security posture"

# COMMAND ----------

# DBTITLE 1,Ensure Agent Schema Exists
spark.sql(f"CREATE SCHEMA IF NOT EXISTS {CATALOG}.{AGENT_SCHEMA}")
print(f"Schema {CATALOG}.{AGENT_SCHEMA} ready")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 1: Create SQL Tools as Unity Catalog Functions

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get KPIs
get_kpis_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_security_kpis(
    category STRING DEFAULT NULL
)
RETURNS TABLE (
    id STRING,
    title STRING,
    value STRING,
    change STRING,
    description STRING,
    color STRING
)
LANGUAGE SQL
COMMENT 'Get security KPIs (Key Performance Indicators). Optionally filter by category. Returns KPI title, current value, change percentage, and description.'
RETURN
    SELECT id, title, value, change, description, color
    FROM {CATALOG}.{SCHEMA}.kpis
    WHERE (id LIKE CONCAT('%', get_security_kpis.category, '%') OR get_security_kpis.category IS NULL)
    ORDER BY id;
"""

spark.sql(get_kpis_sql)
print("Created function: get_security_kpis")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Security Metrics
get_metrics_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_security_metrics()
RETURNS TABLE (
    metric STRING,
    value STRING,
    trend STRING
)
LANGUAGE SQL
COMMENT 'Get all security metrics including MTTD, MTTR, detection rates, and other operational metrics. Returns metric name, current value, and trend direction.'
RETURN
    SELECT metric, value, trend
    FROM {CATALOG}.{SCHEMA}.security_metrics
    ORDER BY metric;
"""

spark.sql(get_metrics_sql)
print("Created function: get_security_metrics")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Risk Profile
get_risk_profile_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_risk_profile()
RETURNS TABLE (
    subject STRING,
    score INT,
    full_mark INT,
    risk_percentage DOUBLE
)
LANGUAGE SQL
COMMENT 'Get organizational risk profile scores across different categories. Returns risk subject, current score, maximum score, and risk percentage.'
RETURN
    SELECT
        subject,
        score,
        fullMark as full_mark,
        ROUND(score * 100.0 / fullMark, 1) as risk_percentage
    FROM {CATALOG}.{SCHEMA}.risk_profile
    ORDER BY risk_percentage DESC;
"""

spark.sql(get_risk_profile_sql)
print("Created function: get_risk_profile")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Network Segments
get_network_segments_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_network_segments(
    min_risk_score INT DEFAULT NULL,
    min_compliance_score INT DEFAULT NULL
)
RETURNS TABLE (
    name STRING,
    risk_score INT,
    compliance_score INT,
    traffic STRING,
    risk_level STRING
)
LANGUAGE SQL
COMMENT 'Get network segment security posture. Filter by minimum risk or compliance scores. Returns segment name, risk score (0-100), compliance score (0-100), traffic volume, and risk level.'
RETURN
    SELECT
        name,
        risk as risk_score,
        compliance as compliance_score,
        traffic,
        CASE
            WHEN risk >= 80 THEN 'critical'
            WHEN risk >= 60 THEN 'high'
            WHEN risk >= 40 THEN 'medium'
            ELSE 'low'
        END as risk_level
    FROM {CATALOG}.{SCHEMA}.network_segments
    WHERE (risk >= get_network_segments.min_risk_score OR get_network_segments.min_risk_score IS NULL)
      AND (compliance >= get_network_segments.min_compliance_score OR get_network_segments.min_compliance_score IS NULL)
    ORDER BY risk DESC;
"""

spark.sql(get_network_segments_sql)
print("Created function: get_network_segments")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get High Risk Segments
high_risk_segments_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_high_risk_segments()
RETURNS TABLE (
    name STRING,
    risk_score INT,
    compliance_score INT,
    compliance_gap INT,
    traffic STRING
)
LANGUAGE SQL
COMMENT 'Get network segments with high risk scores (>=60) or low compliance (<80). Shows segments requiring immediate attention.'
RETURN
    SELECT
        name,
        risk as risk_score,
        compliance as compliance_score,
        (100 - compliance) as compliance_gap,
        traffic
    FROM {CATALOG}.{SCHEMA}.network_segments
    WHERE risk >= 60 OR compliance < 80
    ORDER BY risk DESC, compliance ASC;
"""

spark.sql(high_risk_segments_sql)
print("Created function: get_high_risk_segments")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Threat Hunting Stats
threat_hunting_stats_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_threat_hunting_stats()
RETURNS TABLE (
    category STRING,
    detected INT,
    investigated INT,
    resolved INT,
    detection_rate DOUBLE,
    resolution_rate DOUBLE
)
LANGUAGE SQL
COMMENT 'Get threat hunting statistics by category. Shows detected, investigated, and resolved counts with detection and resolution rates.'
RETURN
    SELECT
        category,
        detected,
        investigated,
        resolved,
        ROUND(investigated * 100.0 / NULLIF(detected, 0), 1) as detection_rate,
        ROUND(resolved * 100.0 / NULLIF(investigated, 0), 1) as resolution_rate
    FROM {CATALOG}.{SCHEMA}.threat_hunting
    ORDER BY detected DESC;
"""

spark.sql(threat_hunting_stats_sql)
print("Created function: get_threat_hunting_stats")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Compliance Summary
compliance_summary_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_compliance_summary()
RETURNS TABLE (
    metric STRING,
    value STRING
)
LANGUAGE SQL
COMMENT 'Get overall compliance and security posture summary. Includes average compliance scores, risk levels, and key security metrics.'
RETURN
    SELECT metric, value FROM (
        SELECT 'Average Compliance Score' as metric,
               CONCAT(CAST(ROUND(AVG(compliance), 1) AS STRING), '%') as value, 1 as sort_order
        FROM {CATALOG}.{SCHEMA}.network_segments
        UNION ALL
        SELECT 'Average Risk Score' as metric,
               CONCAT(CAST(ROUND(AVG(risk), 1) AS STRING), '%') as value, 2 as sort_order
        FROM {CATALOG}.{SCHEMA}.network_segments
        UNION ALL
        SELECT 'High Risk Segments' as metric,
               CAST(COUNT(*) AS STRING) as value, 3 as sort_order
        FROM {CATALOG}.{SCHEMA}.network_segments WHERE risk >= 60
        UNION ALL
        SELECT 'Non-Compliant Segments' as metric,
               CAST(COUNT(*) AS STRING) as value, 4 as sort_order
        FROM {CATALOG}.{SCHEMA}.network_segments WHERE compliance < 80
        UNION ALL
        SELECT 'Total Threats Detected' as metric,
               CAST(SUM(detected) AS STRING) as value, 5 as sort_order
        FROM {CATALOG}.{SCHEMA}.threat_hunting
        UNION ALL
        SELECT 'Threats Resolved' as metric,
               CAST(SUM(resolved) AS STRING) as value, 6 as sort_order
        FROM {CATALOG}.{SCHEMA}.threat_hunting
        UNION ALL
        SELECT 'Overall Resolution Rate' as metric,
               CONCAT(CAST(ROUND(SUM(resolved) * 100.0 / NULLIF(SUM(investigated), 0), 1) AS STRING), '%') as value, 7 as sort_order
        FROM {CATALOG}.{SCHEMA}.threat_hunting
    ) t
    ORDER BY sort_order;
"""

spark.sql(compliance_summary_sql)
print("Created function: get_compliance_summary")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Data Source Health
data_source_health_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_data_source_health(
    status STRING DEFAULT NULL
)
RETURNS TABLE (
    name STRING,
    status STRING,
    volume STRING,
    latency STRING
)
LANGUAGE SQL
COMMENT 'Get data source ingestion health. Filter by status (healthy, degraded, offline). Shows source name, status, data volume, and latency.'
RETURN
    SELECT name, status, volume, latency
    FROM {CATALOG}.{SCHEMA}.data_sources
    WHERE (status = get_data_source_health.status OR get_data_source_health.status IS NULL)
    ORDER BY
        CASE status
            WHEN 'offline' THEN 1
            WHEN 'degraded' THEN 2
            ELSE 3
        END,
        name;
"""

spark.sql(data_source_health_sql)
print("Created function: get_data_source_health")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Unhealthy Data Sources
unhealthy_sources_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_unhealthy_data_sources()
RETURNS TABLE (
    name STRING,
    status STRING,
    volume STRING,
    latency STRING
)
LANGUAGE SQL
COMMENT 'Get data sources that are degraded or offline. These sources may have gaps in security visibility.'
RETURN
    SELECT name, status, volume, latency
    FROM {CATALOG}.{SCHEMA}.data_sources
    WHERE status IN ('degraded', 'offline')
    ORDER BY
        CASE status
            WHEN 'offline' THEN 1
            ELSE 2
        END;
"""

spark.sql(unhealthy_sources_sql)
print("Created function: get_unhealthy_data_sources")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2: Verify Tools

# COMMAND ----------

# DBTITLE 1,List Created Functions
display(spark.sql(f"SHOW FUNCTIONS IN {CATALOG}.{AGENT_SCHEMA} LIKE '*compliance*'"))
display(spark.sql(f"SHOW FUNCTIONS IN {CATALOG}.{AGENT_SCHEMA} LIKE '*risk*'"))
display(spark.sql(f"SHOW FUNCTIONS IN {CATALOG}.{AGENT_SCHEMA} LIKE '*kpi*'"))
display(spark.sql(f"SHOW FUNCTIONS IN {CATALOG}.{AGENT_SCHEMA} LIKE '*metric*'"))

# COMMAND ----------

# DBTITLE 1,Test Compliance Summary
display(spark.sql(f"SELECT * FROM {CATALOG}.{AGENT_SCHEMA}.get_compliance_summary()"))

# COMMAND ----------

# DBTITLE 1,Test Risk Profile
display(spark.sql(f"SELECT * FROM {CATALOG}.{AGENT_SCHEMA}.get_risk_profile()"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 3: Create the Agent with LangGraph

# COMMAND ----------

# DBTITLE 1,Import Libraries
import mlflow
from databricks_langchain import ChatDatabricks
from databricks_langchain.uc_ai import UCFunctionToolkit
from langgraph.prebuilt import create_react_agent
from langchain_core.messages import HumanMessage, AIMessage

# Set MLflow experiment
mlflow.set_experiment(f"/Users/{spark.sql('SELECT current_user()').collect()[0][0]}/compliance_metrics_agent")

# COMMAND ----------

# DBTITLE 1,Configure the LLM
llm = ChatDatabricks(
    endpoint=LLM_ENDPOINT,
    temperature=0.1,
    max_tokens=1024,
)

print(f"LLM configured: {LLM_ENDPOINT}")

# COMMAND ----------

# DBTITLE 1,Load UC Function Tools
# Filter to compliance/metrics functions
toolkit = UCFunctionToolkit(
    warehouse_id=spark.conf.get("spark.databricks.warehouse.id"),
    catalog=CATALOG,
    schema=AGENT_SCHEMA,
    include_functions=[
        f"{CATALOG}.{AGENT_SCHEMA}.get_security_kpis",
        f"{CATALOG}.{AGENT_SCHEMA}.get_security_metrics",
        f"{CATALOG}.{AGENT_SCHEMA}.get_risk_profile",
        f"{CATALOG}.{AGENT_SCHEMA}.get_network_segments",
        f"{CATALOG}.{AGENT_SCHEMA}.get_high_risk_segments",
        f"{CATALOG}.{AGENT_SCHEMA}.get_threat_hunting_stats",
        f"{CATALOG}.{AGENT_SCHEMA}.get_compliance_summary",
        f"{CATALOG}.{AGENT_SCHEMA}.get_data_source_health",
        f"{CATALOG}.{AGENT_SCHEMA}.get_unhealthy_data_sources",
    ]
)

tools = toolkit.get_tools()

print(f"Loaded {len(tools)} tools:")
for tool in tools:
    print(f"  - {tool.name}")

# COMMAND ----------

# DBTITLE 1,Define System Prompt
SYSTEM_PROMPT = """You are a Compliance and Security Metrics Analyst Assistant for the CyberAnalytics platform. You help security leaders, compliance officers, and analysts understand the organization's security posture, compliance status, and performance metrics.

## Your Capabilities
You have access to the following tools:
- **get_security_kpis**: Key Performance Indicators
- **get_security_metrics**: Operational metrics (MTTD, MTTR, etc.)
- **get_risk_profile**: Risk scores by category
- **get_network_segments**: Segment-level security posture
- **get_high_risk_segments**: Segments needing attention
- **get_threat_hunting_stats**: Detection and resolution rates
- **get_compliance_summary**: Overall compliance overview
- **get_data_source_health**: Data ingestion status
- **get_unhealthy_data_sources**: Sources with issues

## Key Metrics Explained
- **MTTD (Mean Time to Detect)**: Average time to identify threats
- **MTTR (Mean Time to Respond)**: Average time to remediate issues
- **Compliance Score**: Adherence to security policies (target: >80%)
- **Risk Score**: Threat exposure level (lower is better)
- **Resolution Rate**: Percentage of investigated threats resolved

## Guidelines
1. **Always query current data** - metrics change frequently
2. **Provide context** - explain what metrics mean for the business
3. **Highlight gaps** - identify areas below targets or benchmarks
4. **Trend analysis** - note improving or declining metrics
5. **Actionable recommendations** - suggest improvements based on data

## Response Format
- Start with executive summary
- Include specific numbers and percentages
- Highlight items requiring attention (red flags)
- End with recommendations

Remember: You're helping leadership make informed decisions about security investments and priorities."""

# COMMAND ----------

# DBTITLE 1,Create the Agent
agent = create_react_agent(
    model=llm,
    tools=tools,
    prompt=SYSTEM_PROMPT,
)

print("Compliance & Metrics Agent created successfully!")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 4: Test the Agent

# COMMAND ----------

# DBTITLE 1,Helper Function
def run_agent(question: str):
    """Run the agent and display results."""
    print(f"Question: {question}\n")
    print("-" * 50)

    with mlflow.start_span(name="agent_invocation") as span:
        result = agent.invoke({
            "messages": [HumanMessage(content=question)]
        })

    final_message = result["messages"][-1]
    print(f"\nAnswer:\n{final_message.content}")
    return result

# COMMAND ----------

# DBTITLE 1,Test: Overall Compliance Status
result = run_agent("What's our overall compliance and security posture? Give me an executive summary.")

# COMMAND ----------

# DBTITLE 1,Test: Risk Profile
result = run_agent("Show me our risk profile. Which areas have the highest risk exposure?")

# COMMAND ----------

# DBTITLE 1,Test: Network Segments
result = run_agent("Which network segments have the highest risk? Are there any segments that are non-compliant?")

# COMMAND ----------

# DBTITLE 1,Test: Threat Hunting Effectiveness
result = run_agent("How effective is our threat hunting program? What are our detection and resolution rates?")

# COMMAND ----------

# DBTITLE 1,Test: Security KPIs
result = run_agent("What are our current security KPIs? How are we trending?")

# COMMAND ----------

# DBTITLE 1,Test: Data Source Health
result = run_agent("Are all our data sources healthy? Do we have any gaps in visibility?")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 5: Log and Register the Agent

# COMMAND ----------

# DBTITLE 1,Log to MLflow
from mlflow.pyfunc import PythonModel

class ComplianceMetricsAgent(PythonModel):
    """MLflow wrapper for Compliance & Metrics Agent."""

    def load_context(self, context):
        from databricks_langchain import ChatDatabricks
        from databricks_langchain.uc_ai import UCFunctionToolkit
        from langgraph.prebuilt import create_react_agent

        self.catalog = "ice_cyber"
        self.schema = "cyberanalytics"
        self.llm_endpoint = "databricks-meta-llama-3-1-70b-instruct"

        self.system_prompt = """You are a Compliance and Security Metrics Analyst Assistant. You help security leaders understand compliance status, risk profiles, and security performance metrics.

Use your tools to query current data. Provide executive summaries with specific numbers, highlight areas needing attention, and recommend improvements."""

        self.llm = ChatDatabricks(
            endpoint=self.llm_endpoint,
            temperature=0.1,
            max_tokens=1024,
        )

        self.toolkit = UCFunctionToolkit(
            catalog=self.catalog,
            schema=self.schema,
        )
        self.tools = self.toolkit.get_tools()

        self.agent = create_react_agent(
            model=self.llm,
            tools=self.tools,
            prompt=self.system_prompt,
        )

    def predict(self, context, model_input):
        from langchain_core.messages import HumanMessage

        messages = model_input.get("messages", [])
        lc_messages = [HumanMessage(content=msg.get("content", ""))
                       for msg in messages if msg.get("role") == "user"]

        result = self.agent.invoke({"messages": lc_messages})
        final_message = result["messages"][-1]

        return {"messages": [{"role": "assistant", "content": final_message.content}]}

# Log the agent
with mlflow.start_run(run_name="compliance_metrics_agent_v1") as run:
    model_info = mlflow.pyfunc.log_model(
        artifact_path="agent",
        python_model=ComplianceMetricsAgent(),
        pip_requirements=[
            "databricks-langchain",
            "langchain-community",
            "langgraph",
            "mlflow",
            "databricks-sdk",
        ],
        registered_model_name=f"{CATALOG}.{AGENT_SCHEMA}.{AGENT_NAME}",
    )

    mlflow.log_params({
        "llm_endpoint": LLM_ENDPOINT,
        "catalog": CATALOG,
        "schema": AGENT_SCHEMA,
        "num_tools": len(tools),
    })

    print(f"Model logged: {model_info.model_uri}")
    print(f"Run ID: {run.info.run_id}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Summary
# MAGIC
# MAGIC This notebook created:
# MAGIC
# MAGIC 1. **9 SQL Tools** for compliance and metrics:
# MAGIC    - `get_security_kpis` - KPI dashboard data
# MAGIC    - `get_security_metrics` - Operational metrics
# MAGIC    - `get_risk_profile` - Risk by category
# MAGIC    - `get_network_segments` - Segment posture
# MAGIC    - `get_high_risk_segments` - At-risk segments
# MAGIC    - `get_threat_hunting_stats` - Hunt effectiveness
# MAGIC    - `get_compliance_summary` - Overall summary
# MAGIC    - `get_data_source_health` - Ingestion status
# MAGIC    - `get_unhealthy_data_sources` - Problem sources
# MAGIC
# MAGIC 2. **Compliance & Metrics Agent** optimized for executive reporting
# MAGIC
# MAGIC ### All Agents Created
# MAGIC
# MAGIC | Agent | Purpose | Tools |
# MAGIC |-------|---------|-------|
# MAGIC | Security Operations | Alerts, investigations, SOC workload | 7 tools |
# MAGIC | Threat Intelligence | IOCs, threat actors, intel feeds | 8 tools |
# MAGIC | Compliance & Metrics | KPIs, risk, compliance, data health | 9 tools |
# MAGIC
# MAGIC ### Next Steps
# MAGIC - Deploy all agents to Model Serving endpoints
# MAGIC - Create unified gateway/router agent
# MAGIC - Integrate with CyberAnalytics UI
# MAGIC - Build evaluation datasets for each agent
