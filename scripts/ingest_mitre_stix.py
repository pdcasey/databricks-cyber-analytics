#!/usr/bin/env python3
"""
MITRE ATT&CK STIX Data Ingestion Script

Downloads the MITRE ATT&CK Enterprise STIX 2.1 data from GitHub and loads it
into Lakebase tables for the CyberAnalytics Security Lakehouse.

Tables created/populated:
- mitre_tactics: 14 ATT&CK tactics (Reconnaissance → Impact)
- mitre_techniques: ~200 parent techniques + ~400 sub-techniques
- mitre_technique_tactics: Many-to-many relationship table
- mitre_data_sources: ~40 data source categories
- mitre_groups: ~140 threat actor groups
- mitre_software: ~680 malware and tools

Usage:
    python scripts/ingest_mitre_stix.py --profile fe-ai-strategy --schema cyberanalytics

Requirements:
    pip install requests psycopg databricks-sdk
"""

import argparse
import json
import logging
import os
import sys
import uuid
from datetime import datetime
from typing import Dict, List, Optional, Any

import requests

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# MITRE ATT&CK STIX URLs
STIX_URLS = {
    "enterprise": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    # "mobile": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json",
    # "ics": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
}

# Kill chain phase ordering
KILL_CHAIN_ORDER = {
    "reconnaissance": 1,
    "resource-development": 2,
    "initial-access": 3,
    "execution": 4,
    "persistence": 5,
    "privilege-escalation": 6,
    "defense-evasion": 7,
    "credential-access": 8,
    "discovery": 9,
    "lateral-movement": 10,
    "collection": 11,
    "command-and-control": 12,
    "exfiltration": 13,
    "impact": 14,
}


class MitreStixIngester:
    """Ingests MITRE ATT&CK STIX data into Lakebase."""

    def __init__(self, profile: str, schema: str, instance: str = None):
        self.profile = profile
        self.schema = schema
        self.instance = instance
        self.conn = None
        self.stix_data = None

        # Parsed data
        self.tactics: List[Dict] = []
        self.techniques: List[Dict] = []
        self.technique_tactics: List[Dict] = []
        self.data_sources: List[Dict] = []
        self.groups: List[Dict] = []
        self.software: List[Dict] = []
        self.relationships: List[Dict] = []

    def connect_to_lakebase(self):
        """Connect to Lakebase using Databricks SDK OAuth."""
        try:
            import psycopg
            from databricks.sdk import WorkspaceClient

            logger.info(f"Connecting to Databricks workspace with profile: {self.profile}")
            w = WorkspaceClient(profile=self.profile)
            me = w.current_user.me()
            logger.info(f"Authenticated as: {me.user_name}")

            # Get Lakebase instance name from environment or parameter
            instance = self.instance or os.environ.get("LAKEBASE_INSTANCE", "lemma-console")
            host = os.environ.get("LAKEBASE_HOST", f"instance-aa6ea6da-1a28-467d-9c91-f9f6109d6644.database.cloud.databricks.com")

            logger.info(f"Generating OAuth token for Lakebase instance: {instance}")
            cred = w.database.generate_database_credential(
                request_id=str(uuid.uuid4()),
                instance_names=[instance]
            )

            logger.info(f"Connecting to Lakebase at: {host}")
            self.conn = psycopg.connect(
                host=host,
                port=5432,
                dbname="databricks_postgres",
                user=me.user_name,
                password=cred.token,
                sslmode="require",
                autocommit=True
            )
            logger.info("Successfully connected to Lakebase")

        except Exception as e:
            logger.error(f"Failed to connect to Lakebase: {e}")
            raise

    def download_stix_data(self, domain: str = "enterprise") -> Dict:
        """Download STIX data from GitHub."""
        url = STIX_URLS.get(domain, STIX_URLS["enterprise"])
        logger.info(f"Downloading STIX data from: {url}")

        response = requests.get(url, timeout=60)
        response.raise_for_status()

        self.stix_data = response.json()
        logger.info(f"Downloaded STIX bundle with {len(self.stix_data.get('objects', []))} objects")
        return self.stix_data

    def parse_stix_data(self):
        """Parse STIX objects into structured data."""
        if not self.stix_data:
            raise ValueError("No STIX data loaded. Call download_stix_data first.")

        objects = self.stix_data.get("objects", [])
        logger.info(f"Parsing {len(objects)} STIX objects...")

        # Group objects by type
        objects_by_type = {}
        for obj in objects:
            obj_type = obj.get("type", "unknown")
            if obj_type not in objects_by_type:
                objects_by_type[obj_type] = []
            objects_by_type[obj_type].append(obj)

        # Log object counts
        for obj_type, objs in sorted(objects_by_type.items()):
            logger.info(f"  {obj_type}: {len(objs)}")

        # Parse tactics
        self._parse_tactics(objects_by_type.get("x-mitre-tactic", []))

        # Parse techniques (attack-pattern)
        self._parse_techniques(objects_by_type.get("attack-pattern", []))

        # Parse data sources
        self._parse_data_sources(objects_by_type.get("x-mitre-data-source", []))

        # Parse groups (intrusion-set)
        self._parse_groups(objects_by_type.get("intrusion-set", []))

        # Parse software (malware + tool)
        self._parse_software(
            objects_by_type.get("malware", []) +
            objects_by_type.get("tool", [])
        )

        # Parse relationships
        self._parse_relationships(objects_by_type.get("relationship", []))

    def _parse_tactics(self, tactic_objects: List[Dict]):
        """Parse x-mitre-tactic objects."""
        self.tactics = []

        for obj in tactic_objects:
            # Get external reference for tactic ID
            tactic_id = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tactic_id = ref.get("external_id")
                    break

            if not tactic_id:
                continue

            short_name = obj.get("x_mitre_shortname", "")
            kill_chain_order = KILL_CHAIN_ORDER.get(short_name, 99)

            self.tactics.append({
                "tactic_id": tactic_id,
                "name": obj.get("name", ""),
                "short_name": short_name,
                "description": obj.get("description", "")[:5000] if obj.get("description") else None,
                "kill_chain_order": kill_chain_order,
                "stix_id": obj.get("id"),
                "created": obj.get("created"),
                "modified": obj.get("modified"),
            })

        # Sort by kill chain order
        self.tactics.sort(key=lambda x: x["kill_chain_order"])
        logger.info(f"Parsed {len(self.tactics)} tactics")

    def _parse_techniques(self, technique_objects: List[Dict]):
        """Parse attack-pattern objects (techniques)."""
        self.techniques = []
        self.technique_tactics = []

        for obj in technique_objects:
            # Skip revoked or deprecated
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue

            # Get external reference for technique ID
            technique_id = None
            mitre_url = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    technique_id = ref.get("external_id")
                    mitre_url = ref.get("url")
                    break

            if not technique_id:
                continue

            # Determine if sub-technique
            is_subtechnique = obj.get("x_mitre_is_subtechnique", False)
            parent_id = None
            if is_subtechnique and "." in technique_id:
                parent_id = technique_id.split(".")[0]

            # Get platforms
            platforms = obj.get("x_mitre_platforms", [])

            # Get data sources (new format in ATT&CK v10+)
            data_sources = obj.get("x_mitre_data_sources", [])

            # Get kill chain phases (tactics this technique belongs to)
            kill_chain_phases = obj.get("kill_chain_phases", [])
            tactic_refs = []
            for phase in kill_chain_phases:
                if phase.get("kill_chain_name") == "mitre-attack":
                    phase_name = phase.get("phase_name", "")
                    # Map phase name to tactic ID
                    tactic_id_map = {t["short_name"]: t["tactic_id"] for t in self.tactics}
                    if phase_name in tactic_id_map:
                        tactic_refs.append(tactic_id_map[phase_name])

            # Get detection guidance
            detection = obj.get("x_mitre_detection", "")

            self.techniques.append({
                "technique_id": technique_id,
                "parent_id": parent_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", "")[:10000] if obj.get("description") else None,
                "platforms": json.dumps(platforms) if platforms else None,
                "data_sources": json.dumps(data_sources) if data_sources else None,
                "detection_guidance": detection[:5000] if detection else None,
                "is_subtechnique": is_subtechnique,
                "mitre_url": mitre_url,
                "stix_id": obj.get("id"),
                "created": obj.get("created"),
                "modified": obj.get("modified"),
            })

            # Create technique-tactic relationships
            for tactic_id in tactic_refs:
                self.technique_tactics.append({
                    "technique_id": technique_id,
                    "tactic_id": tactic_id,
                })

        logger.info(f"Parsed {len(self.techniques)} techniques")
        logger.info(f"Parsed {len(self.technique_tactics)} technique-tactic relationships")

    def _parse_data_sources(self, data_source_objects: List[Dict]):
        """Parse x-mitre-data-source objects."""
        self.data_sources = []

        for obj in data_source_objects:
            # Get external reference
            ds_id = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    ds_id = ref.get("external_id")
                    break

            if not ds_id:
                ds_id = obj.get("id", "")[:20]

            # Get data components
            components = obj.get("x_mitre_data_source_ref", [])

            self.data_sources.append({
                "data_source_id": ds_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", "")[:5000] if obj.get("description") else None,
                "platforms": json.dumps(obj.get("x_mitre_platforms", [])),
                "collection_layers": json.dumps(obj.get("x_mitre_collection_layers", [])),
                "stix_id": obj.get("id"),
                "created": obj.get("created"),
                "modified": obj.get("modified"),
            })

        logger.info(f"Parsed {len(self.data_sources)} data sources")

    def _parse_groups(self, group_objects: List[Dict]):
        """Parse intrusion-set objects (threat groups)."""
        self.groups = []

        for obj in group_objects:
            # Skip revoked or deprecated
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue

            # Get external reference
            group_id = None
            mitre_url = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    group_id = ref.get("external_id")
                    mitre_url = ref.get("url")
                    break

            if not group_id:
                continue

            self.groups.append({
                "group_id": group_id,
                "name": obj.get("name", ""),
                "aliases": json.dumps(obj.get("aliases", [])),
                "description": obj.get("description", "")[:10000] if obj.get("description") else None,
                "mitre_url": mitre_url,
                "stix_id": obj.get("id"),
                "created": obj.get("created"),
                "modified": obj.get("modified"),
            })

        logger.info(f"Parsed {len(self.groups)} groups")

    def _parse_software(self, software_objects: List[Dict]):
        """Parse malware and tool objects."""
        self.software = []

        for obj in software_objects:
            # Skip revoked or deprecated
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue

            # Get external reference
            software_id = None
            mitre_url = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    software_id = ref.get("external_id")
                    mitre_url = ref.get("url")
                    break

            if not software_id:
                continue

            self.software.append({
                "software_id": software_id,
                "name": obj.get("name", ""),
                "software_type": obj.get("type", ""),  # "malware" or "tool"
                "aliases": json.dumps(obj.get("x_mitre_aliases", [])),
                "platforms": json.dumps(obj.get("x_mitre_platforms", [])),
                "description": obj.get("description", "")[:10000] if obj.get("description") else None,
                "mitre_url": mitre_url,
                "stix_id": obj.get("id"),
                "created": obj.get("created"),
                "modified": obj.get("modified"),
            })

        logger.info(f"Parsed {len(self.software)} software items")

    def _parse_relationships(self, relationship_objects: List[Dict]):
        """Parse relationship objects for technique-group and technique-software mappings."""
        self.relationships = []

        for obj in relationship_objects:
            rel_type = obj.get("relationship_type", "")
            source_ref = obj.get("source_ref", "")
            target_ref = obj.get("target_ref", "")

            # We're mainly interested in "uses" relationships
            if rel_type != "uses":
                continue

            self.relationships.append({
                "relationship_id": obj.get("id"),
                "relationship_type": rel_type,
                "source_ref": source_ref,
                "target_ref": target_ref,
                "description": obj.get("description", "")[:5000] if obj.get("description") else None,
            })

        logger.info(f"Parsed {len(self.relationships)} relationships")

    def create_tables(self):
        """Create MITRE tables in Lakebase."""
        if not self.conn:
            raise ValueError("Not connected to database. Call connect_to_lakebase first.")

        logger.info(f"Creating MITRE tables in schema: {self.schema}")

        with self.conn.cursor() as cur:
            # Create schema if not exists
            cur.execute(f"CREATE SCHEMA IF NOT EXISTS {self.schema}")

            # mitre_tactics
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.mitre_tactics (
                    tactic_id VARCHAR(10) PRIMARY KEY,
                    name VARCHAR(100),
                    short_name VARCHAR(50),
                    description TEXT,
                    kill_chain_order INT,
                    stix_id VARCHAR(100),
                    created TIMESTAMP,
                    modified TIMESTAMP,
                    ingested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # mitre_techniques
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.mitre_techniques (
                    technique_id VARCHAR(15) PRIMARY KEY,
                    parent_id VARCHAR(10),
                    name VARCHAR(200),
                    description TEXT,
                    platforms JSONB,
                    data_sources JSONB,
                    detection_guidance TEXT,
                    is_subtechnique BOOLEAN DEFAULT FALSE,
                    mitre_url VARCHAR(500),
                    stix_id VARCHAR(100),
                    created TIMESTAMP,
                    modified TIMESTAMP,
                    ingested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # mitre_technique_tactics (many-to-many)
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.mitre_technique_tactics (
                    technique_id VARCHAR(15),
                    tactic_id VARCHAR(10),
                    PRIMARY KEY (technique_id, tactic_id)
                )
            """)

            # mitre_data_sources
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.mitre_data_sources (
                    data_source_id VARCHAR(20) PRIMARY KEY,
                    name VARCHAR(200),
                    description TEXT,
                    platforms JSONB,
                    collection_layers JSONB,
                    stix_id VARCHAR(100),
                    created TIMESTAMP,
                    modified TIMESTAMP,
                    ingested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # mitre_groups (threat actors)
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.mitre_groups (
                    group_id VARCHAR(10) PRIMARY KEY,
                    name VARCHAR(200),
                    aliases JSONB,
                    description TEXT,
                    mitre_url VARCHAR(500),
                    stix_id VARCHAR(100),
                    created TIMESTAMP,
                    modified TIMESTAMP,
                    ingested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # mitre_software (malware + tools)
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.mitre_software (
                    software_id VARCHAR(10) PRIMARY KEY,
                    name VARCHAR(200),
                    software_type VARCHAR(20),
                    aliases JSONB,
                    platforms JSONB,
                    description TEXT,
                    mitre_url VARCHAR(500),
                    stix_id VARCHAR(100),
                    created TIMESTAMP,
                    modified TIMESTAMP,
                    ingested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # Customer data tables for coverage tracking

            # detection_rules
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.detection_rules (
                    rule_id VARCHAR(50) PRIMARY KEY,
                    rule_name VARCHAR(200),
                    technique_ids JSONB,
                    tactic_ids JSONB,
                    data_sources JSONB,
                    platform VARCHAR(50),
                    rule_status VARCHAR(20),
                    severity VARCHAR(20),
                    confidence FLOAT,
                    detection_logic TEXT,
                    source_tool VARCHAR(50),
                    validation_status VARCHAR(20),
                    last_triggered TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # data_source_coverage
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.data_source_coverage (
                    id SERIAL PRIMARY KEY,
                    data_source_name VARCHAR(100),
                    data_component VARCHAR(100),
                    collection_status VARCHAR(20),
                    collection_tool VARCHAR(50),
                    platforms_covered JSONB,
                    coverage_pct FLOAT,
                    retention_days INT,
                    ingestion_rate_gb FLOAT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # validation_results
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.validation_results (
                    test_id VARCHAR(50) PRIMARY KEY,
                    technique_id VARCHAR(15),
                    test_framework VARCHAR(50),
                    test_date DATE,
                    result VARCHAR(30),
                    detection_time_sec INT,
                    platform_tested VARCHAR(50),
                    notes TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # coverage_scores (computed per technique)
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.coverage_scores (
                    technique_id VARCHAR(15) PRIMARY KEY,
                    data_source_score FLOAT DEFAULT 0,
                    rule_presence_score FLOAT DEFAULT 0,
                    rule_quality_score FLOAT DEFAULT 0,
                    alert_efficacy_score FLOAT DEFAULT 0,
                    validation_score FLOAT DEFAULT 0,
                    composite_score FLOAT DEFAULT 0,
                    maturity_level INT DEFAULT 0,
                    gap_flag BOOLEAN DEFAULT TRUE,
                    priority_rank INT,
                    last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # coverage_trends (weekly snapshots)
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {self.schema}.coverage_trends (
                    id SERIAL PRIMARY KEY,
                    snapshot_date DATE,
                    tactic_id VARCHAR(10),
                    avg_coverage_score FLOAT,
                    technique_count INT,
                    high_coverage_count INT,
                    critical_gaps_count INT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

        logger.info("Tables created successfully")

    def load_data(self):
        """Load parsed data into Lakebase tables."""
        if not self.conn:
            raise ValueError("Not connected to database. Call connect_to_lakebase first.")

        with self.conn.cursor() as cur:
            # Clear existing MITRE data (refresh)
            logger.info("Clearing existing MITRE data...")
            cur.execute(f"TRUNCATE {self.schema}.mitre_technique_tactics")
            cur.execute(f"TRUNCATE {self.schema}.mitre_techniques CASCADE")
            cur.execute(f"TRUNCATE {self.schema}.mitre_tactics CASCADE")
            cur.execute(f"TRUNCATE {self.schema}.mitre_data_sources")
            cur.execute(f"TRUNCATE {self.schema}.mitre_groups")
            cur.execute(f"TRUNCATE {self.schema}.mitre_software")

            # Load tactics
            logger.info(f"Loading {len(self.tactics)} tactics...")
            for t in self.tactics:
                cur.execute(f"""
                    INSERT INTO {self.schema}.mitre_tactics
                    (tactic_id, name, short_name, description, kill_chain_order, stix_id, created, modified)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (tactic_id) DO UPDATE SET
                        name = EXCLUDED.name,
                        short_name = EXCLUDED.short_name,
                        description = EXCLUDED.description,
                        kill_chain_order = EXCLUDED.kill_chain_order,
                        modified = EXCLUDED.modified
                """, (
                    t["tactic_id"], t["name"], t["short_name"], t["description"],
                    t["kill_chain_order"], t["stix_id"], t["created"], t["modified"]
                ))

            # Load techniques
            logger.info(f"Loading {len(self.techniques)} techniques...")
            for t in self.techniques:
                cur.execute(f"""
                    INSERT INTO {self.schema}.mitre_techniques
                    (technique_id, parent_id, name, description, platforms, data_sources,
                     detection_guidance, is_subtechnique, mitre_url, stix_id, created, modified)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (technique_id) DO UPDATE SET
                        name = EXCLUDED.name,
                        description = EXCLUDED.description,
                        platforms = EXCLUDED.platforms,
                        data_sources = EXCLUDED.data_sources,
                        detection_guidance = EXCLUDED.detection_guidance,
                        modified = EXCLUDED.modified
                """, (
                    t["technique_id"], t["parent_id"], t["name"], t["description"],
                    t["platforms"], t["data_sources"], t["detection_guidance"],
                    t["is_subtechnique"], t["mitre_url"], t["stix_id"], t["created"], t["modified"]
                ))

            # Load technique-tactic relationships
            logger.info(f"Loading {len(self.technique_tactics)} technique-tactic relationships...")
            for tt in self.technique_tactics:
                cur.execute(f"""
                    INSERT INTO {self.schema}.mitre_technique_tactics (technique_id, tactic_id)
                    VALUES (%s, %s)
                    ON CONFLICT DO NOTHING
                """, (tt["technique_id"], tt["tactic_id"]))

            # Load data sources
            logger.info(f"Loading {len(self.data_sources)} data sources...")
            for ds in self.data_sources:
                cur.execute(f"""
                    INSERT INTO {self.schema}.mitre_data_sources
                    (data_source_id, name, description, platforms, collection_layers, stix_id, created, modified)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (data_source_id) DO UPDATE SET
                        name = EXCLUDED.name,
                        description = EXCLUDED.description,
                        platforms = EXCLUDED.platforms,
                        collection_layers = EXCLUDED.collection_layers,
                        modified = EXCLUDED.modified
                """, (
                    ds["data_source_id"], ds["name"], ds["description"],
                    ds["platforms"], ds["collection_layers"], ds["stix_id"],
                    ds["created"], ds["modified"]
                ))

            # Load groups
            logger.info(f"Loading {len(self.groups)} groups...")
            for g in self.groups:
                cur.execute(f"""
                    INSERT INTO {self.schema}.mitre_groups
                    (group_id, name, aliases, description, mitre_url, stix_id, created, modified)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (group_id) DO UPDATE SET
                        name = EXCLUDED.name,
                        aliases = EXCLUDED.aliases,
                        description = EXCLUDED.description,
                        modified = EXCLUDED.modified
                """, (
                    g["group_id"], g["name"], g["aliases"], g["description"],
                    g["mitre_url"], g["stix_id"], g["created"], g["modified"]
                ))

            # Load software
            logger.info(f"Loading {len(self.software)} software items...")
            for s in self.software:
                cur.execute(f"""
                    INSERT INTO {self.schema}.mitre_software
                    (software_id, name, software_type, aliases, platforms, description, mitre_url, stix_id, created, modified)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (software_id) DO UPDATE SET
                        name = EXCLUDED.name,
                        software_type = EXCLUDED.software_type,
                        aliases = EXCLUDED.aliases,
                        platforms = EXCLUDED.platforms,
                        description = EXCLUDED.description,
                        modified = EXCLUDED.modified
                """, (
                    s["software_id"], s["name"], s["software_type"], s["aliases"],
                    s["platforms"], s["description"], s["mitre_url"], s["stix_id"],
                    s["created"], s["modified"]
                ))

            # Initialize coverage scores for all techniques
            logger.info("Initializing coverage scores for all techniques...")
            cur.execute(f"""
                INSERT INTO {self.schema}.coverage_scores (technique_id, gap_flag, maturity_level)
                SELECT technique_id, TRUE, 0 FROM {self.schema}.mitre_techniques
                ON CONFLICT (technique_id) DO NOTHING
            """)

        logger.info("Data loaded successfully!")

    def print_summary(self):
        """Print summary of ingested data."""
        print("\n" + "="*60)
        print("MITRE ATT&CK STIX Ingestion Summary")
        print("="*60)
        print(f"Tactics:              {len(self.tactics)}")
        print(f"Techniques:           {len(self.techniques)}")
        print(f"  - Parent:           {len([t for t in self.techniques if not t['is_subtechnique']])}")
        print(f"  - Sub-techniques:   {len([t for t in self.techniques if t['is_subtechnique']])}")
        print(f"Technique-Tactics:    {len(self.technique_tactics)}")
        print(f"Data Sources:         {len(self.data_sources)}")
        print(f"Groups:               {len(self.groups)}")
        print(f"Software:             {len(self.software)}")
        print(f"Relationships:        {len(self.relationships)}")
        print("="*60)

        print("\nTactics (Kill Chain Order):")
        for t in self.tactics:
            tech_count = len([tt for tt in self.technique_tactics if tt["tactic_id"] == t["tactic_id"]])
            print(f"  {t['tactic_id']}: {t['name']} ({tech_count} techniques)")

    def close(self):
        """Close database connection."""
        if self.conn:
            self.conn.close()
            logger.info("Database connection closed")


def main():
    parser = argparse.ArgumentParser(description="Ingest MITRE ATT&CK STIX data into Lakebase")
    parser.add_argument("--profile", default="fe-ai-strategy", help="Databricks CLI profile")
    parser.add_argument("--schema", default="cyberanalytics", help="Lakebase schema name")
    parser.add_argument("--instance", default=None, help="Lakebase instance name (overrides LAKEBASE_INSTANCE env)")
    parser.add_argument("--domain", default="enterprise", choices=["enterprise", "mobile", "ics"], help="ATT&CK domain")
    parser.add_argument("--dry-run", action="store_true", help="Download and parse only, don't load to database")

    args = parser.parse_args()

    ingester = MitreStixIngester(
        profile=args.profile,
        schema=args.schema,
        instance=args.instance,
    )

    try:
        # Download STIX data
        ingester.download_stix_data(args.domain)

        # Parse STIX objects
        ingester.parse_stix_data()

        # Print summary
        ingester.print_summary()

        if not args.dry_run:
            # Connect to Lakebase
            ingester.connect_to_lakebase()

            # Create tables
            ingester.create_tables()

            # Load data
            ingester.load_data()

            logger.info("Ingestion complete!")
        else:
            logger.info("Dry run complete - no data loaded to database")

    finally:
        ingester.close()


if __name__ == "__main__":
    main()
