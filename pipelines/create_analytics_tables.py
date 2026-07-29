# Databricks notebook source
# MAGIC %md
# MAGIC # Create Analytics UI Tables

# COMMAND ----------

# Create threat_hunting table
spark.sql("""
CREATE TABLE IF NOT EXISTS ice_cyber.cyberanalytics.threat_hunting (
    category STRING NOT NULL,
    detected INT NOT NULL,
    investigated INT NOT NULL,
    resolved INT NOT NULL,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
)
USING DELTA
TBLPROPERTIES (delta.enableChangeDataFeed = true)
""")
print("Created threat_hunting table")

# COMMAND ----------

# Create network_segments table
spark.sql("""
CREATE TABLE IF NOT EXISTS ice_cyber.cyberanalytics.network_segments (
    name STRING NOT NULL,
    risk INT NOT NULL,
    compliance INT NOT NULL,
    traffic STRING NOT NULL,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
)
USING DELTA
TBLPROPERTIES (delta.enableChangeDataFeed = true)
""")
print("Created network_segments table")

# COMMAND ----------

# Create risk_profile table
spark.sql("""
CREATE TABLE IF NOT EXISTS ice_cyber.cyberanalytics.risk_profile (
    subject STRING NOT NULL,
    score INT NOT NULL,
    fullMark INT NOT NULL,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
)
USING DELTA
TBLPROPERTIES (delta.enableChangeDataFeed = true)
""")
print("Created risk_profile table")

# COMMAND ----------

print("=" * 50)
print("Analytics tables created successfully!")
print("=" * 50)
print("  - threat_hunting")
print("  - network_segments")
print("  - risk_profile")
