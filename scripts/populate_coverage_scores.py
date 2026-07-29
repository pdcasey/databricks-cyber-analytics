#!/usr/bin/env python3
"""
Populate coverage_scores table with sample data for demo purposes.

This creates a realistic distribution of coverage scores:
- ~15% high coverage (70-100%)
- ~35% medium coverage (40-70%)
- ~35% low coverage (10-40%)
- ~15% critical gaps (0-10%)
"""

import os
import sys
import hashlib
import random
from datetime import datetime

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

import psycopg
from databricks.sdk import WorkspaceClient

# Configuration
LAKEBASE_INSTANCE = os.getenv("LAKEBASE_INSTANCE", "cyberanalytics-lb")
LAKEBASE_HOST = os.getenv("LAKEBASE_HOST")
SCHEMA = "cyberanalytics"


def get_maturity_level(score: float) -> int:
    """Map coverage score to maturity level (0-5)."""
    if score >= 80:
        return 5  # Validated
    if score >= 60:
        return 4  # Strong Detection
    if score >= 40:
        return 3  # Good Detection
    if score >= 20:
        return 2  # Basic Detection
    if score > 0:
        return 1  # Telemetry Only
    return 0  # No Coverage


def generate_coverage_score(technique_id: str) -> dict:
    """Generate a realistic coverage score for a technique."""
    # Use technique_id hash for deterministic but varied scores
    hash_val = int(hashlib.md5(technique_id.encode()).hexdigest(), 16)

    # Create a distribution:
    # - Common techniques (T10xx) tend to have higher coverage
    # - Sub-techniques (.xxx) tend to have lower coverage than parents
    # - Newer techniques tend to have lower coverage

    base_random = (hash_val % 1000) / 10  # 0-100 range

    # Adjust based on technique characteristics
    technique_num = int(technique_id.replace("T", "").split(".")[0])
    is_subtechnique = "." in technique_id

    # Common early techniques have higher coverage
    if technique_num < 1100:
        base_random = min(100, base_random * 1.3)
    elif technique_num > 1500:
        base_random = base_random * 0.7

    # Sub-techniques have slightly lower coverage
    if is_subtechnique:
        base_random = base_random * 0.85

    # Add some randomness
    variance = random.uniform(-10, 10)
    composite_score = max(0, min(100, base_random + variance))

    # Generate component scores that average to composite
    data_source_score = max(0, min(100, composite_score + random.uniform(-15, 15)))
    rule_presence_score = max(0, min(100, composite_score + random.uniform(-20, 20)))
    rule_quality_score = max(0, min(100, composite_score + random.uniform(-10, 10)))
    alert_efficacy_score = max(0, min(100, composite_score + random.uniform(-25, 25)))
    validation_score = max(0, min(100, composite_score + random.uniform(-20, 20)))

    maturity_level = get_maturity_level(composite_score)

    return {
        "technique_id": technique_id,
        "data_source_score": round(data_source_score, 1),
        "rule_presence_score": round(rule_presence_score, 1),
        "rule_quality_score": round(rule_quality_score, 1),
        "alert_efficacy_score": round(alert_efficacy_score, 1),
        "validation_score": round(validation_score, 1),
        "composite_score": round(composite_score, 1),
        "maturity_level": maturity_level,
        "gap_flag": composite_score < 40,
        "priority_rank": 0,  # Will be set based on ordering
    }


def main():
    print("Populating coverage_scores table with sample data...")

    # Get Databricks client
    w = WorkspaceClient()
    me = w.current_user.me()
    print(f"Authenticated as: {me.user_name}")

    # Generate credential
    import uuid
    cred = w.database.generate_database_credential(
        request_id=str(uuid.uuid4()),
        instance_names=[LAKEBASE_INSTANCE]
    )

    # Connect to Lakebase
    conn = psycopg.connect(
        host=LAKEBASE_HOST,
        port=5432,
        dbname="databricks_postgres",
        user=me.user_name,
        password=cred.token,
        sslmode="require",
        autocommit=True
    )

    print(f"Connected to Lakebase: {LAKEBASE_HOST}")

    with conn.cursor() as cur:
        # Get all techniques
        cur.execute(f"SELECT technique_id FROM {SCHEMA}.mitre_techniques ORDER BY technique_id")
        techniques = [row[0] for row in cur.fetchall()]
        print(f"Found {len(techniques)} techniques")

        # Clear existing scores
        cur.execute(f"DELETE FROM {SCHEMA}.coverage_scores")
        print("Cleared existing coverage scores")

        # Generate and insert scores
        scores = []
        for technique_id in techniques:
            score_data = generate_coverage_score(technique_id)
            scores.append(score_data)

        # Sort by composite_score to assign priority ranks
        scores.sort(key=lambda x: x["composite_score"])
        for i, score in enumerate(scores):
            score["priority_rank"] = i + 1

        # Insert scores
        insert_sql = f"""
            INSERT INTO {SCHEMA}.coverage_scores (
                technique_id, data_source_score, rule_presence_score,
                rule_quality_score, alert_efficacy_score, validation_score,
                composite_score, maturity_level, gap_flag, priority_rank, last_updated
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
            )
        """

        now = datetime.now()
        for score in scores:
            cur.execute(insert_sql, (
                score["technique_id"],
                score["data_source_score"],
                score["rule_presence_score"],
                score["rule_quality_score"],
                score["alert_efficacy_score"],
                score["validation_score"],
                score["composite_score"],
                score["maturity_level"],
                score["gap_flag"],
                score["priority_rank"],
                now,
            ))

        print(f"Inserted {len(scores)} coverage scores")

        # Print distribution
        high = len([s for s in scores if s["composite_score"] >= 70])
        medium = len([s for s in scores if 40 <= s["composite_score"] < 70])
        low = len([s for s in scores if 10 <= s["composite_score"] < 40])
        critical = len([s for s in scores if s["composite_score"] < 10])

        print(f"\nCoverage Distribution:")
        print(f"  High (70-100%):    {high} ({high/len(scores)*100:.1f}%)")
        print(f"  Medium (40-70%):   {medium} ({medium/len(scores)*100:.1f}%)")
        print(f"  Low (10-40%):      {low} ({low/len(scores)*100:.1f}%)")
        print(f"  Critical (<10%):   {critical} ({critical/len(scores)*100:.1f}%)")

        avg_score = sum(s["composite_score"] for s in scores) / len(scores)
        print(f"\nAverage Coverage: {avg_score:.1f}%")

    conn.close()
    print("\nDone!")


if __name__ == "__main__":
    main()
