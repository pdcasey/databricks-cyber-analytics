# Databricks notebook source
# MAGIC %md
# MAGIC # Threat Intelligence Agent
# MAGIC
# MAGIC This notebook creates a **Threat Intelligence Knowledge Assistant** using Mosaic AI Agent Framework.
# MAGIC The agent can answer questions about:
# MAGIC - Indicators of Compromise (IOCs) - IPs, domains, hashes, URLs
# MAGIC - Threat actors and APT groups
# MAGIC - Intelligence feeds and their status
# MAGIC - TTPs (Tactics, Techniques, and Procedures)
# MAGIC
# MAGIC ## Architecture
# MAGIC - **LLM**: Databricks Foundation Model (DBRX or Llama)
# MAGIC - **Tools**: SQL query tools for threat data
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
AGENT_NAME = "threat_intelligence_agent"
AGENT_DESCRIPTION = "Threat Intelligence assistant for querying IOCs, threat actors, and intelligence feeds"

# COMMAND ----------

# DBTITLE 1,Ensure Agent Schema Exists
spark.sql(f"CREATE SCHEMA IF NOT EXISTS {CATALOG}.{AGENT_SCHEMA}")
print(f"Schema {CATALOG}.{AGENT_SCHEMA} ready")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 1: Create SQL Tools as Unity Catalog Functions

# COMMAND ----------

# DBTITLE 1,SQL Tool: Search IOCs
search_iocs_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.search_iocs(
    ioc_type STRING DEFAULT NULL,
    threat_level STRING DEFAULT NULL,
    search_value STRING DEFAULT NULL,
    min_confidence INT DEFAULT NULL,
    limit_rows INT DEFAULT 25
)
RETURNS TABLE (
    id STRING,
    type STRING,
    value STRING,
    threat_level STRING,
    confidence INT,
    source STRING,
    first_seen STRING,
    last_seen STRING,
    tags ARRAY<STRING>,
    hits BIGINT
)
LANGUAGE SQL
COMMENT 'Search for Indicators of Compromise (IOCs). Filter by type (ip, domain, hash, url, email), threat_level (critical, high, medium, low), search_value (partial match), or minimum confidence score (0-100).'
RETURN
    SELECT id, type, value, threatLevel as threat_level, confidence, source,
           firstSeen as first_seen, lastSeen as last_seen, tags, hits
    FROM {CATALOG}.{SCHEMA}.iocs
    WHERE (type = search_iocs.ioc_type OR search_iocs.ioc_type IS NULL)
      AND (threatLevel = search_iocs.threat_level OR search_iocs.threat_level IS NULL)
      AND (value LIKE CONCAT('%', search_iocs.search_value, '%') OR search_iocs.search_value IS NULL)
      AND (confidence >= search_iocs.min_confidence OR search_iocs.min_confidence IS NULL)
    ORDER BY
        CASE threatLevel
            WHEN 'critical' THEN 1
            WHEN 'high' THEN 2
            WHEN 'medium' THEN 3
            ELSE 4
        END,
        hits DESC,
        last_seen DESC
    LIMIT limit_rows;
"""

spark.sql(search_iocs_sql)
print("Created function: search_iocs")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get IOC Statistics
ioc_stats_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_ioc_statistics()
RETURNS TABLE (
    ioc_type STRING,
    count BIGINT,
    critical_count BIGINT,
    high_count BIGINT,
    avg_confidence DOUBLE,
    total_hits BIGINT
)
LANGUAGE SQL
COMMENT 'Get IOC statistics grouped by type (ip, domain, hash, url, email). Shows count, critical/high counts, average confidence, and total hits per type.'
RETURN
    SELECT
        type as ioc_type,
        COUNT(*) as count,
        SUM(CASE WHEN threatLevel = 'critical' THEN 1 ELSE 0 END) as critical_count,
        SUM(CASE WHEN threatLevel = 'high' THEN 1 ELSE 0 END) as high_count,
        ROUND(AVG(confidence), 1) as avg_confidence,
        SUM(hits) as total_hits
    FROM {CATALOG}.{SCHEMA}.iocs
    GROUP BY type
    ORDER BY count DESC;
"""

spark.sql(ioc_stats_sql)
print("Created function: get_ioc_statistics")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Top IOCs by Hits
top_iocs_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_top_iocs_by_hits(
    ioc_type STRING DEFAULT NULL,
    limit_rows INT DEFAULT 10
)
RETURNS TABLE (
    type STRING,
    value STRING,
    threat_level STRING,
    confidence INT,
    hits BIGINT,
    last_seen STRING,
    tags ARRAY<STRING>
)
LANGUAGE SQL
COMMENT 'Get top IOCs ranked by number of hits (detections). Optionally filter by type. Useful for identifying most active threats.'
RETURN
    SELECT type, value, threatLevel as threat_level, confidence, hits,
           lastSeen as last_seen, tags
    FROM {CATALOG}.{SCHEMA}.iocs
    WHERE (type = get_top_iocs_by_hits.ioc_type OR get_top_iocs_by_hits.ioc_type IS NULL)
    ORDER BY hits DESC
    LIMIT limit_rows;
"""

spark.sql(top_iocs_sql)
print("Created function: get_top_iocs_by_hits")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Query Threat Actors
query_threat_actors_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.query_threat_actors(
    origin STRING DEFAULT NULL,
    threat_level STRING DEFAULT NULL,
    motivation STRING DEFAULT NULL,
    active_only BOOLEAN DEFAULT NULL,
    search_name STRING DEFAULT NULL,
    limit_rows INT DEFAULT 20
)
RETURNS TABLE (
    id STRING,
    name STRING,
    aliases ARRAY<STRING>,
    origin STRING,
    motivation STRING,
    target_sectors ARRAY<STRING>,
    techniques ARRAY<STRING>,
    active BOOLEAN,
    threat_level STRING,
    last_activity STRING
)
LANGUAGE SQL
COMMENT 'Query threat actor profiles. Filter by origin country, threat_level, motivation (espionage, financial, hacktivism, destruction), active status, or search by name/alias.'
RETURN
    SELECT id, name, aliases, origin, motivation, targetSectors as target_sectors,
           techniques, active, threatLevel as threat_level, lastActivity as last_activity
    FROM {CATALOG}.{SCHEMA}.threat_actors
    WHERE (origin = query_threat_actors.origin OR query_threat_actors.origin IS NULL)
      AND (threatLevel = query_threat_actors.threat_level OR query_threat_actors.threat_level IS NULL)
      AND (motivation = query_threat_actors.motivation OR query_threat_actors.motivation IS NULL)
      AND (active = query_threat_actors.active_only OR query_threat_actors.active_only IS NULL)
      AND (name LIKE CONCAT('%', query_threat_actors.search_name, '%')
           OR array_contains(aliases, query_threat_actors.search_name)
           OR query_threat_actors.search_name IS NULL)
    ORDER BY
        CASE threatLevel
            WHEN 'critical' THEN 1
            WHEN 'high' THEN 2
            WHEN 'medium' THEN 3
            ELSE 4
        END,
        last_activity DESC
    LIMIT limit_rows;
"""

spark.sql(query_threat_actors_sql)
print("Created function: query_threat_actors")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Threat Actor Profile
get_threat_actor_profile_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_threat_actor_profile(
    actor_name STRING
)
RETURNS TABLE (
    id STRING,
    name STRING,
    aliases ARRAY<STRING>,
    origin STRING,
    motivation STRING,
    target_sectors ARRAY<STRING>,
    techniques ARRAY<STRING>,
    active BOOLEAN,
    threat_level STRING,
    last_activity STRING
)
LANGUAGE SQL
COMMENT 'Get detailed profile for a specific threat actor by name. Returns full details including aliases, TTPs, target sectors, and activity status.'
RETURN
    SELECT id, name, aliases, origin, motivation, targetSectors as target_sectors,
           techniques, active, threatLevel as threat_level, lastActivity as last_activity
    FROM {CATALOG}.{SCHEMA}.threat_actors
    WHERE name = get_threat_actor_profile.actor_name
       OR array_contains(aliases, get_threat_actor_profile.actor_name)
    LIMIT 1;
"""

spark.sql(get_threat_actor_profile_sql)
print("Created function: get_threat_actor_profile")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Threat Actors by Origin
threat_actors_by_origin_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_threat_actors_by_origin()
RETURNS TABLE (
    origin STRING,
    total_actors BIGINT,
    active_actors BIGINT,
    critical_threat BIGINT,
    high_threat BIGINT
)
LANGUAGE SQL
COMMENT 'Get threat actor statistics grouped by origin country. Shows total actors, active count, and threat level distribution per country.'
RETURN
    SELECT
        origin,
        COUNT(*) as total_actors,
        SUM(CASE WHEN active = true THEN 1 ELSE 0 END) as active_actors,
        SUM(CASE WHEN threatLevel = 'critical' THEN 1 ELSE 0 END) as critical_threat,
        SUM(CASE WHEN threatLevel = 'high' THEN 1 ELSE 0 END) as high_threat
    FROM {CATALOG}.{SCHEMA}.threat_actors
    GROUP BY origin
    ORDER BY total_actors DESC;
"""

spark.sql(threat_actors_by_origin_sql)
print("Created function: get_threat_actors_by_origin")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Query Intelligence Feeds
query_intel_feeds_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.query_intelligence_feeds(
    status STRING DEFAULT NULL
)
RETURNS TABLE (
    name STRING,
    status STRING,
    last_sync STRING,
    indicators BIGINT
)
LANGUAGE SQL
COMMENT 'Query intelligence feed status. Filter by status (active, inactive, error). Shows feed name, sync status, last sync time, and indicator count.'
RETURN
    SELECT name, status, lastSync as last_sync, indicators
    FROM {CATALOG}.{SCHEMA}.intelligence_feeds
    WHERE (status = query_intel_feeds.status OR query_intel_feeds.status IS NULL)
    ORDER BY indicators DESC;
"""

spark.sql(query_intel_feeds_sql)
print("Created function: query_intelligence_feeds")

# COMMAND ----------

# DBTITLE 1,SQL Tool: Get Threat Intelligence Summary
threat_intel_summary_sql = f"""
CREATE OR REPLACE FUNCTION {CATALOG}.{AGENT_SCHEMA}.get_threat_intel_summary()
RETURNS TABLE (
    metric STRING,
    value STRING
)
LANGUAGE SQL
COMMENT 'Get overall threat intelligence summary including total IOCs, threat actors, feed status, and critical indicators requiring attention.'
RETURN
    SELECT metric, value FROM (
        SELECT 'Total IOCs' as metric, CAST(COUNT(*) AS STRING) as value, 1 as sort_order
        FROM {CATALOG}.{SCHEMA}.iocs
        UNION ALL
        SELECT 'Critical IOCs' as metric, CAST(COUNT(*) AS STRING) as value, 2 as sort_order
        FROM {CATALOG}.{SCHEMA}.iocs WHERE threatLevel = 'critical'
        UNION ALL
        SELECT 'High Confidence IOCs (>80)' as metric, CAST(COUNT(*) AS STRING) as value, 3 as sort_order
        FROM {CATALOG}.{SCHEMA}.iocs WHERE confidence > 80
        UNION ALL
        SELECT 'Total Threat Actors' as metric, CAST(COUNT(*) AS STRING) as value, 4 as sort_order
        FROM {CATALOG}.{SCHEMA}.threat_actors
        UNION ALL
        SELECT 'Active Threat Actors' as metric, CAST(COUNT(*) AS STRING) as value, 5 as sort_order
        FROM {CATALOG}.{SCHEMA}.threat_actors WHERE active = true
        UNION ALL
        SELECT 'Active Intel Feeds' as metric, CAST(COUNT(*) AS STRING) as value, 6 as sort_order
        FROM {CATALOG}.{SCHEMA}.intelligence_feeds WHERE status = 'active'
        UNION ALL
        SELECT 'Total Indicators from Feeds' as metric, CAST(SUM(indicators) AS STRING) as value, 7 as sort_order
        FROM {CATALOG}.{SCHEMA}.intelligence_feeds
    ) t
    ORDER BY sort_order;
"""

spark.sql(threat_intel_summary_sql)
print("Created function: get_threat_intel_summary")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2: Verify Tools

# COMMAND ----------

# DBTITLE 1,List Created Functions
display(spark.sql(f"SHOW FUNCTIONS IN {CATALOG}.{AGENT_SCHEMA} LIKE '*threat*'"))
display(spark.sql(f"SHOW FUNCTIONS IN {CATALOG}.{AGENT_SCHEMA} LIKE '*ioc*'"))
display(spark.sql(f"SHOW FUNCTIONS IN {CATALOG}.{AGENT_SCHEMA} LIKE '*intel*'"))

# COMMAND ----------

# DBTITLE 1,Test IOC Statistics
display(spark.sql(f"SELECT * FROM {CATALOG}.{AGENT_SCHEMA}.get_ioc_statistics()"))

# COMMAND ----------

# DBTITLE 1,Test Threat Actor Query
display(spark.sql(f"SELECT * FROM {CATALOG}.{AGENT_SCHEMA}.get_threat_actors_by_origin()"))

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
mlflow.set_experiment(f"/Users/{spark.sql('SELECT current_user()').collect()[0][0]}/threat_intelligence_agent")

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
# Create toolkit - filter to threat intel functions only
toolkit = UCFunctionToolkit(
    warehouse_id=spark.conf.get("spark.databricks.warehouse.id"),
    catalog=CATALOG,
    schema=AGENT_SCHEMA,
    include_functions=[
        f"{CATALOG}.{AGENT_SCHEMA}.search_iocs",
        f"{CATALOG}.{AGENT_SCHEMA}.get_ioc_statistics",
        f"{CATALOG}.{AGENT_SCHEMA}.get_top_iocs_by_hits",
        f"{CATALOG}.{AGENT_SCHEMA}.query_threat_actors",
        f"{CATALOG}.{AGENT_SCHEMA}.get_threat_actor_profile",
        f"{CATALOG}.{AGENT_SCHEMA}.get_threat_actors_by_origin",
        f"{CATALOG}.{AGENT_SCHEMA}.query_intelligence_feeds",
        f"{CATALOG}.{AGENT_SCHEMA}.get_threat_intel_summary",
    ]
)

tools = toolkit.get_tools()

print(f"Loaded {len(tools)} tools:")
for tool in tools:
    print(f"  - {tool.name}")

# COMMAND ----------

# DBTITLE 1,Define System Prompt
SYSTEM_PROMPT = """You are a Threat Intelligence Analyst Assistant for the CyberAnalytics platform. You help security teams understand threats, investigate indicators of compromise, and track threat actor activities.

## Your Capabilities
You have access to the following tools to query threat intelligence data:
- **search_iocs**: Search for IOCs by type, threat level, value, or confidence
- **get_ioc_statistics**: Get IOC distribution by type
- **get_top_iocs_by_hits**: Find most frequently detected IOCs
- **query_threat_actors**: Search threat actor profiles
- **get_threat_actor_profile**: Get detailed info on a specific threat actor
- **get_threat_actors_by_origin**: Threat actors grouped by country
- **query_intelligence_feeds**: Check feed status
- **get_threat_intel_summary**: Overall threat intel metrics

## IOC Types
- **ip**: IP addresses (IPv4/IPv6)
- **domain**: Domain names
- **hash**: File hashes (MD5, SHA1, SHA256)
- **url**: Malicious URLs
- **email**: Email addresses

## Threat Levels
- **critical**: Immediate threat, active exploitation
- **high**: Significant threat, known malicious
- **medium**: Moderate risk, potentially malicious
- **low**: Low confidence or low impact

## Guidelines
1. **Always query data** before answering - don't make assumptions
2. **Provide context** - explain what IOCs/actors mean for the organization
3. **Include confidence levels** - help analysts prioritize investigation
4. **Suggest actions** - recommend blocking, monitoring, or investigation
5. **Cross-reference** - connect IOCs to threat actors when possible

## Response Format
- Start with a direct answer
- Include relevant statistics and counts
- Highlight high-confidence, critical items
- Recommend next steps for analysts

Remember: You're helping threat intelligence analysts make informed decisions about threats."""

# COMMAND ----------

# DBTITLE 1,Create the Agent
agent = create_react_agent(
    model=llm,
    tools=tools,
    prompt=SYSTEM_PROMPT,
)

print("Threat Intelligence Agent created successfully!")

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

# DBTITLE 1,Test: Threat Intel Summary
result = run_agent("Give me an overview of our threat intelligence. How many IOCs and threat actors do we track?")

# COMMAND ----------

# DBTITLE 1,Test: IOC Distribution
result = run_agent("What types of IOCs do we have? Which type has the most critical indicators?")

# COMMAND ----------

# DBTITLE 1,Test: Top Threats
result = run_agent("Show me the top 10 IOCs by hit count. What are the most active threats?")

# COMMAND ----------

# DBTITLE 1,Test: Threat Actors by Country
result = run_agent("Which countries have the most threat actors? How many are currently active?")

# COMMAND ----------

# DBTITLE 1,Test: Search Specific IOC Type
result = run_agent("Find all critical IP addresses with confidence above 80. What should we block?")

# COMMAND ----------

# DBTITLE 1,Test: Intel Feed Status
result = run_agent("What's the status of our intelligence feeds? Are any feeds having issues?")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 5: Log and Register the Agent

# COMMAND ----------

# DBTITLE 1,Log to MLflow
from mlflow.pyfunc import PythonModel

class ThreatIntelligenceAgent(PythonModel):
    """MLflow wrapper for Threat Intelligence Agent."""

    def load_context(self, context):
        from databricks_langchain import ChatDatabricks
        from databricks_langchain.uc_ai import UCFunctionToolkit
        from langgraph.prebuilt import create_react_agent

        self.catalog = "ice_cyber"
        self.schema = "cyberanalytics"
        self.llm_endpoint = "databricks-meta-llama-3-1-70b-instruct"

        self.system_prompt = """You are a Threat Intelligence Analyst Assistant. You help security teams understand threats, investigate IOCs, and track threat actors.

Use your tools to query threat intelligence data. Always provide context and recommend actions based on the data."""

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
with mlflow.start_run(run_name="threat_intelligence_agent_v1") as run:
    model_info = mlflow.pyfunc.log_model(
        artifact_path="agent",
        python_model=ThreatIntelligenceAgent(),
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
# MAGIC 1. **8 SQL Tools** for threat intelligence:
# MAGIC    - `search_iocs` - Search IOCs with filters
# MAGIC    - `get_ioc_statistics` - IOC stats by type
# MAGIC    - `get_top_iocs_by_hits` - Most detected IOCs
# MAGIC    - `query_threat_actors` - Search threat actors
# MAGIC    - `get_threat_actor_profile` - Detailed actor info
# MAGIC    - `get_threat_actors_by_origin` - Actors by country
# MAGIC    - `query_intelligence_feeds` - Feed status
# MAGIC    - `get_threat_intel_summary` - Overall summary
# MAGIC
# MAGIC 2. **Threat Intelligence Agent** with specialized prompts for threat analysis
# MAGIC
# MAGIC ### Next Steps
# MAGIC - Create Compliance & Metrics Agent
# MAGIC - Deploy agents to Model Serving
# MAGIC - Integrate with CyberAnalytics UI
