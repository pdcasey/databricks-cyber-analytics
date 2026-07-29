"""
MITRE ATT&CK API Endpoints

Provides access to MITRE ATT&CK tactics, techniques, and coverage metrics.
"""

import logging
import json
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from pydantic import BaseModel

from app.db.session import get_db

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/mitre", tags=["MITRE ATT&CK"])

# Schema configuration
SCHEMA = "cyberanalytics"


# Pydantic Models
class Tactic(BaseModel):
    tactic_id: str
    name: str
    short_name: str
    description: Optional[str] = None
    kill_chain_order: int
    technique_count: Optional[int] = None


class Technique(BaseModel):
    technique_id: str
    parent_id: Optional[str] = None
    name: str
    description: Optional[str] = None
    platforms: Optional[List[str]] = None
    data_sources: Optional[List[str]] = None
    detection_guidance: Optional[str] = None
    is_subtechnique: bool = False
    mitre_url: Optional[str] = None
    tactic_ids: List[str] = []
    tactic_names: List[str] = []
    coverage_score: float = 0.0
    maturity_level: int = 0


class CoverageSummary(BaseModel):
    total_techniques: int
    avg_coverage: float
    high_coverage_count: int
    critical_gaps_count: int


class CoverageMatrixResponse(BaseModel):
    tactics: List[Tactic]
    techniques: List[Technique]
    summary: CoverageSummary


class DataSource(BaseModel):
    data_source_id: str
    name: str
    description: Optional[str] = None
    platforms: Optional[List[str]] = None


class Group(BaseModel):
    group_id: str
    name: str
    aliases: Optional[List[str]] = None
    description: Optional[str] = None
    mitre_url: Optional[str] = None


# Helper functions
def execute_query(db: Session, query: str, params: Optional[Dict] = None) -> List[Dict]:
    """Execute a SQL query and return results as list of dicts."""
    try:
        from sqlalchemy import text
        result = db.execute(text(query), params or {})
        columns = result.keys()
        rows = []
        for row in result.fetchall():
            row_dict = {}
            for i, col in enumerate(columns):
                value = row[i]
                # Handle JSON fields
                if isinstance(value, str) and value.startswith('['):
                    try:
                        value = json.loads(value)
                    except:
                        pass
                row_dict[col] = value
            rows.append(row_dict)
        return rows
    except Exception as e:
        logger.error(f"Database query error: {e}")
        raise


def parse_json_field(value: Any) -> Optional[List[str]]:
    """Parse a JSON field that might be a string or already parsed."""
    if value is None:
        return None
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except:
            return [value]
    return None


# API Endpoints
@router.get("/tactics", response_model=List[Tactic])
async def get_tactics(db: Session = Depends(get_db)):
    """Get all MITRE ATT&CK tactics with technique counts."""
    try:
        # Get tactics with technique counts
        query = f"""
            SELECT
                t.tactic_id,
                t.name,
                t.short_name,
                t.description,
                t.kill_chain_order,
                COUNT(DISTINCT tt.technique_id) as technique_count
            FROM {SCHEMA}.mitre_tactics t
            LEFT JOIN {SCHEMA}.mitre_technique_tactics tt ON t.tactic_id = tt.tactic_id
            GROUP BY t.tactic_id, t.name, t.short_name, t.description, t.kill_chain_order
            ORDER BY t.kill_chain_order
        """
        rows = execute_query(db, query)
        return [Tactic(**row) for row in rows]
    except Exception as e:
        logger.error(f"Failed to fetch tactics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


def _fetch_techniques_internal(
    db: Session,
    tactic_id: Optional[str] = None,
    platform: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 1000
) -> List[Technique]:
    """Internal function to fetch techniques - can be called from other endpoints."""
    # Build query with filters
    query = f"""
        SELECT DISTINCT
            t.technique_id,
            t.parent_id,
            t.name,
            t.description,
            t.platforms,
            t.data_sources,
            t.detection_guidance,
            t.is_subtechnique,
            t.mitre_url,
            COALESCE(cs.composite_score, 0) as coverage_score,
            COALESCE(cs.maturity_level, 0) as maturity_level,
            ARRAY_AGG(DISTINCT tt.tactic_id) as tactic_ids,
            ARRAY_AGG(DISTINCT tac.name) as tactic_names
        FROM {SCHEMA}.mitre_techniques t
        LEFT JOIN {SCHEMA}.mitre_technique_tactics tt ON t.technique_id = tt.technique_id
        LEFT JOIN {SCHEMA}.mitre_tactics tac ON tt.tactic_id = tac.tactic_id
        LEFT JOIN {SCHEMA}.coverage_scores cs ON t.technique_id = cs.technique_id
        WHERE 1=1
    """

    params = {}

    if tactic_id:
        query += " AND tt.tactic_id = :tactic_id"
        params["tactic_id"] = tactic_id

    if search:
        query += " AND (LOWER(t.name) LIKE LOWER(:search) OR LOWER(t.technique_id) LIKE LOWER(:search))"
        params["search"] = f"%{search}%"

    query += """
        GROUP BY t.technique_id, t.parent_id, t.name, t.description, t.platforms,
                 t.data_sources, t.detection_guidance, t.is_subtechnique, t.mitre_url,
                 cs.composite_score, cs.maturity_level
        ORDER BY t.technique_id
        LIMIT :limit
    """
    params["limit"] = limit

    rows = execute_query(db, query, params)

    techniques = []
    for row in rows:
        tech = Technique(
            technique_id=row["technique_id"],
            parent_id=row.get("parent_id"),
            name=row["name"],
            description=row.get("description"),
            platforms=parse_json_field(row.get("platforms")),
            data_sources=parse_json_field(row.get("data_sources")),
            detection_guidance=row.get("detection_guidance"),
            is_subtechnique=row.get("is_subtechnique", False),
            mitre_url=row.get("mitre_url"),
            tactic_ids=row.get("tactic_ids") or [],
            tactic_names=row.get("tactic_names") or [],
            coverage_score=float(row.get("coverage_score", 0) or 0),
            maturity_level=int(row.get("maturity_level", 0) or 0),
        )

        # Filter by platform if specified
        if platform and tech.platforms:
            if platform not in tech.platforms:
                continue

        techniques.append(tech)

    return techniques


@router.get("/techniques", response_model=List[Technique])
async def get_techniques(
    tactic_id: Optional[str] = Query(None, description="Filter by tactic ID"),
    platform: Optional[str] = Query(None, description="Filter by platform"),
    search: Optional[str] = Query(None, description="Search in name/description"),
    limit: int = Query(1000, le=2000),
    db: Session = Depends(get_db)
):
    """Get MITRE ATT&CK techniques with optional filters."""
    try:
        return _fetch_techniques_internal(db, tactic_id, platform, search, limit)
    except Exception as e:
        logger.error(f"Failed to fetch techniques: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/techniques/{technique_id}", response_model=Technique)
async def get_technique(technique_id: str, db: Session = Depends(get_db)):
    """Get a specific technique by ID."""
    try:
        query = f"""
            SELECT
                t.technique_id,
                t.parent_id,
                t.name,
                t.description,
                t.platforms,
                t.data_sources,
                t.detection_guidance,
                t.is_subtechnique,
                t.mitre_url,
                COALESCE(cs.composite_score, 0) as coverage_score,
                COALESCE(cs.maturity_level, 0) as maturity_level,
                ARRAY_AGG(DISTINCT tt.tactic_id) as tactic_ids,
                ARRAY_AGG(DISTINCT tac.name) as tactic_names
            FROM {SCHEMA}.mitre_techniques t
            LEFT JOIN {SCHEMA}.mitre_technique_tactics tt ON t.technique_id = tt.technique_id
            LEFT JOIN {SCHEMA}.mitre_tactics tac ON tt.tactic_id = tac.tactic_id
            LEFT JOIN {SCHEMA}.coverage_scores cs ON t.technique_id = cs.technique_id
            WHERE t.technique_id = :technique_id
            GROUP BY t.technique_id, t.parent_id, t.name, t.description, t.platforms,
                     t.data_sources, t.detection_guidance, t.is_subtechnique, t.mitre_url,
                     cs.composite_score, cs.maturity_level
        """

        rows = execute_query(db, query, {"technique_id": technique_id})

        if not rows:
            raise HTTPException(status_code=404, detail=f"Technique {technique_id} not found")

        row = rows[0]
        return Technique(
            technique_id=row["technique_id"],
            parent_id=row.get("parent_id"),
            name=row["name"],
            description=row.get("description"),
            platforms=parse_json_field(row.get("platforms")),
            data_sources=parse_json_field(row.get("data_sources")),
            detection_guidance=row.get("detection_guidance"),
            is_subtechnique=row.get("is_subtechnique", False),
            mitre_url=row.get("mitre_url"),
            tactic_ids=row.get("tactic_ids") or [],
            tactic_names=row.get("tactic_names") or [],
            coverage_score=float(row.get("coverage_score", 0) or 0),
            maturity_level=int(row.get("maturity_level", 0) or 0),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to fetch technique {technique_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/coverage-matrix", response_model=CoverageMatrixResponse)
async def get_coverage_matrix(db: Session = Depends(get_db)):
    """Get the full MITRE ATT&CK coverage matrix with summary statistics."""
    try:
        # Get tactics
        tactics = await get_tactics(db)

        # Get all techniques with coverage using internal function
        techniques = _fetch_techniques_internal(db)

        # Calculate summary
        total = len(techniques)
        if total > 0:
            avg_coverage = sum(t.coverage_score for t in techniques) / total
            high_coverage = len([t for t in techniques if t.coverage_score >= 80])
            critical_gaps = len([t for t in techniques if t.coverage_score < 40])
        else:
            avg_coverage = 0
            high_coverage = 0
            critical_gaps = 0

        summary = CoverageSummary(
            total_techniques=total,
            avg_coverage=round(avg_coverage, 1),
            high_coverage_count=high_coverage,
            critical_gaps_count=critical_gaps,
        )

        return CoverageMatrixResponse(
            tactics=tactics,
            techniques=techniques,
            summary=summary,
        )
    except Exception as e:
        logger.error(f"Failed to fetch coverage matrix: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/gaps")
async def get_coverage_gaps(
    threshold: int = Query(40, description="Coverage threshold for gaps"),
    limit: int = Query(100, le=500),
    db: Session = Depends(get_db)
):
    """Get techniques with coverage below threshold (gaps)."""
    try:
        query = f"""
            SELECT
                t.technique_id,
                t.name,
                COALESCE(cs.composite_score, 0) as coverage_score,
                COALESCE(cs.maturity_level, 0) as maturity_level,
                ARRAY_AGG(DISTINCT tac.name) as tactic_names
            FROM {SCHEMA}.mitre_techniques t
            LEFT JOIN {SCHEMA}.coverage_scores cs ON t.technique_id = cs.technique_id
            LEFT JOIN {SCHEMA}.mitre_technique_tactics tt ON t.technique_id = tt.technique_id
            LEFT JOIN {SCHEMA}.mitre_tactics tac ON tt.tactic_id = tac.tactic_id
            WHERE COALESCE(cs.composite_score, 0) < :threshold
            GROUP BY t.technique_id, t.name, cs.composite_score, cs.maturity_level
            ORDER BY COALESCE(cs.composite_score, 0) ASC
            LIMIT :limit
        """

        rows = execute_query(db, query, {"threshold": threshold, "limit": limit})
        return rows
    except Exception as e:
        logger.error(f"Failed to fetch coverage gaps: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/data-sources", response_model=List[DataSource])
async def get_data_sources(db: Session = Depends(get_db)):
    """Get MITRE ATT&CK data sources."""
    try:
        query = f"""
            SELECT data_source_id, name, description, platforms
            FROM {SCHEMA}.mitre_data_sources
            ORDER BY name
        """
        rows = execute_query(db, query)
        return [DataSource(
            data_source_id=row["data_source_id"],
            name=row["name"],
            description=row.get("description"),
            platforms=parse_json_field(row.get("platforms")),
        ) for row in rows]
    except Exception as e:
        logger.error(f"Failed to fetch data sources: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/groups", response_model=List[Group])
async def get_threat_groups(
    limit: int = Query(100, le=500),
    db: Session = Depends(get_db)
):
    """Get MITRE ATT&CK threat groups."""
    try:
        query = f"""
            SELECT group_id, name, aliases, description, mitre_url
            FROM {SCHEMA}.mitre_groups
            ORDER BY name
            LIMIT :limit
        """
        rows = execute_query(db, query, {"limit": limit})
        return [Group(
            group_id=row["group_id"],
            name=row["name"],
            aliases=parse_json_field(row.get("aliases")),
            description=row.get("description"),
            mitre_url=row.get("mitre_url"),
        ) for row in rows]
    except Exception as e:
        logger.error(f"Failed to fetch threat groups: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/stats")
async def get_mitre_stats(db: Session = Depends(get_db)):
    """Get MITRE ATT&CK statistics summary."""
    try:
        stats = {}

        # Technique counts
        tech_query = f"""
            SELECT
                COUNT(*) as total,
                SUM(CASE WHEN is_subtechnique = false THEN 1 ELSE 0 END) as parent_count,
                SUM(CASE WHEN is_subtechnique = true THEN 1 ELSE 0 END) as sub_count
            FROM {SCHEMA}.mitre_techniques
        """
        tech_rows = execute_query(db, tech_query)
        if tech_rows:
            stats["techniques"] = tech_rows[0]

        # Tactic count
        tactic_query = f"SELECT COUNT(*) as count FROM {SCHEMA}.mitre_tactics"
        tactic_rows = execute_query(db, tactic_query)
        if tactic_rows:
            stats["tactics"] = tactic_rows[0]["count"]

        # Group count
        group_query = f"SELECT COUNT(*) as count FROM {SCHEMA}.mitre_groups"
        group_rows = execute_query(db, group_query)
        if group_rows:
            stats["groups"] = group_rows[0]["count"]

        # Data source count
        ds_query = f"SELECT COUNT(*) as count FROM {SCHEMA}.mitre_data_sources"
        ds_rows = execute_query(db, ds_query)
        if ds_rows:
            stats["data_sources"] = ds_rows[0]["count"]

        # Coverage stats
        coverage_query = f"""
            SELECT
                AVG(COALESCE(composite_score, 0)) as avg_coverage,
                SUM(CASE WHEN COALESCE(composite_score, 0) >= 80 THEN 1 ELSE 0 END) as high_coverage,
                SUM(CASE WHEN COALESCE(composite_score, 0) < 40 THEN 1 ELSE 0 END) as critical_gaps
            FROM {SCHEMA}.coverage_scores
        """
        coverage_rows = execute_query(db, coverage_query)
        if coverage_rows:
            stats["coverage"] = coverage_rows[0]

        return stats
    except Exception as e:
        logger.error(f"Failed to fetch MITRE stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


class DetectionRule(BaseModel):
    rule_id: str
    rule_name: str
    technique_ids: List[str]
    tactic_names: List[str]
    data_sources: List[str]
    platform: str
    status: str  # Active, Disabled, Testing
    severity: str  # Critical, High, Medium, Low
    confidence: float  # 0-100
    source_tool: str  # Sigma, Splunk, Sentinel, CrowdStrike
    last_triggered: Optional[str] = None


@router.get("/rules", response_model=List[DetectionRule])
async def get_detection_rules(
    technique_id: Optional[str] = Query(None, description="Filter by technique ID"),
    status: Optional[str] = Query(None, description="Filter by status"),
    source_tool: Optional[str] = Query(None, description="Filter by source tool"),
    limit: int = Query(100, le=500),
    db: Session = Depends(get_db)
):
    """Get detection rules with technique mappings (sample data for demo)."""
    try:
        # Get some real techniques to generate realistic sample rules
        tech_query = f"""
            SELECT t.technique_id, t.name, ARRAY_AGG(DISTINCT tac.name) as tactic_names
            FROM {SCHEMA}.mitre_techniques t
            LEFT JOIN {SCHEMA}.mitre_technique_tactics tt ON t.technique_id = tt.technique_id
            LEFT JOIN {SCHEMA}.mitre_tactics tac ON tt.tactic_id = tac.tactic_id
            WHERE t.is_subtechnique = false
            GROUP BY t.technique_id, t.name
            ORDER BY t.technique_id
            LIMIT 100
        """
        techniques = execute_query(db, tech_query)

        # Sample rule templates
        rule_templates = [
            ("Sigma", ["Windows", "Linux", "macOS"]),
            ("Splunk", ["Windows", "Linux"]),
            ("Sentinel", ["Windows", "Azure"]),
            ("CrowdStrike", ["Windows", "Linux", "macOS"]),
            ("Elastic", ["Windows", "Linux"]),
        ]

        statuses = ["Active", "Active", "Active", "Testing", "Disabled"]
        severities = ["Critical", "High", "High", "Medium", "Low"]
        data_source_options = [
            ["Process Creation", "Command Line"],
            ["Network Traffic", "DNS"],
            ["File Modification", "File Creation"],
            ["Registry Modification"],
            ["Authentication Logs", "User Account"],
            ["Windows Event Logs"],
        ]

        rules = []
        rule_counter = 1

        for tech in techniques:
            # Generate 1-3 rules per technique
            import hashlib
            tech_hash = int(hashlib.md5(tech["technique_id"].encode()).hexdigest(), 16)
            num_rules = (tech_hash % 3) + 1

            for i in range(num_rules):
                tool, platforms = rule_templates[(tech_hash + i) % len(rule_templates)]
                platform = platforms[(tech_hash + i) % len(platforms)]
                status_val = statuses[(tech_hash + i) % len(statuses)]
                severity_val = severities[(tech_hash + i * 2) % len(severities)]
                confidence = 60 + ((tech_hash + i * 3) % 40)
                data_sources = data_source_options[(tech_hash + i) % len(data_source_options)]

                rule = DetectionRule(
                    rule_id=f"RULE-{rule_counter:04d}",
                    rule_name=f"{tech['name']} Detection - {tool}",
                    technique_ids=[tech["technique_id"]],
                    tactic_names=tech.get("tactic_names") or [],
                    data_sources=data_sources,
                    platform=platform,
                    status=status_val,
                    severity=severity_val,
                    confidence=confidence,
                    source_tool=tool,
                    last_triggered="2024-01-15" if status_val == "Active" else None,
                )

                # Apply filters
                if technique_id and technique_id not in rule.technique_ids:
                    continue
                if status and rule.status != status:
                    continue
                if source_tool and rule.source_tool != source_tool:
                    continue

                rules.append(rule)
                rule_counter += 1

                if len(rules) >= limit:
                    break

            if len(rules) >= limit:
                break

        return rules
    except Exception as e:
        logger.error(f"Failed to fetch detection rules: {e}")
        raise HTTPException(status_code=500, detail=str(e))


class ValidationResult(BaseModel):
    test_id: str
    test_name: str
    technique_id: str
    technique_name: str
    tactic_name: str
    test_framework: str  # Atomic Red Team, CALDERA, AttackIQ
    result: str  # Detected, Partially Detected, Missed
    detection_time_sec: Optional[int] = None
    platform_tested: str
    test_date: str
    notes: Optional[str] = None


@router.get("/validations", response_model=List[ValidationResult])
async def get_validation_results(
    technique_id: Optional[str] = Query(None, description="Filter by technique ID"),
    result: Optional[str] = Query(None, description="Filter by result"),
    framework: Optional[str] = Query(None, description="Filter by test framework"),
    limit: int = Query(100, le=500),
    db: Session = Depends(get_db)
):
    """Get validation test results (sample data for demo)."""
    try:
        # Get some real techniques to generate realistic sample validations
        tech_query = f"""
            SELECT t.technique_id, t.name, tac.name as tactic_name
            FROM {SCHEMA}.mitre_techniques t
            LEFT JOIN {SCHEMA}.mitre_technique_tactics tt ON t.technique_id = tt.technique_id
            LEFT JOIN {SCHEMA}.mitre_tactics tac ON tt.tactic_id = tac.tactic_id
            WHERE t.is_subtechnique = false
            ORDER BY t.technique_id
            LIMIT 80
        """
        techniques = execute_query(db, tech_query)

        # Sample frameworks and their test naming conventions
        frameworks = [
            ("Atomic Red Team", "T{tid} Atomic Test #{num}"),
            ("CALDERA", "Adversary Emulation - {name}"),
            ("AttackIQ", "AttackIQ Scenario - {name}"),
            ("SafeBreach", "SafeBreach Simulation - {name}"),
        ]

        results_options = ["Detected", "Detected", "Detected", "Partially Detected", "Missed"]
        platforms = ["Windows", "Linux", "macOS"]

        validations = []
        test_counter = 1

        for tech in techniques:
            import hashlib
            tech_hash = int(hashlib.md5(tech["technique_id"].encode()).hexdigest(), 16)

            # Generate 1-2 tests per technique
            num_tests = (tech_hash % 2) + 1

            for i in range(num_tests):
                framework_name, name_template = frameworks[(tech_hash + i) % len(frameworks)]
                platform = platforms[(tech_hash + i) % len(platforms)]
                result_val = results_options[(tech_hash + i * 2) % len(results_options)]

                # Detection time (only if detected)
                detection_time = None
                if result_val != "Missed":
                    detection_time = 5 + ((tech_hash + i) % 300)  # 5-305 seconds

                test_name = name_template.format(
                    tid=tech["technique_id"],
                    num=i + 1,
                    name=tech["name"][:30]
                )

                # Generate test date in last 90 days
                import datetime
                days_ago = (tech_hash + i) % 90
                test_date = (datetime.date.today() - datetime.timedelta(days=days_ago)).isoformat()

                validation = ValidationResult(
                    test_id=f"VAL-{test_counter:04d}",
                    test_name=test_name,
                    technique_id=tech["technique_id"],
                    technique_name=tech["name"],
                    tactic_name=tech.get("tactic_name") or "Unknown",
                    test_framework=framework_name,
                    result=result_val,
                    detection_time_sec=detection_time,
                    platform_tested=platform,
                    test_date=test_date,
                    notes=f"Automated test execution on {platform}" if result_val == "Detected" else None,
                )

                # Apply filters
                if technique_id and validation.technique_id != technique_id:
                    continue
                if result and validation.result != result:
                    continue
                if framework and validation.test_framework != framework:
                    continue

                validations.append(validation)
                test_counter += 1

                if len(validations) >= limit:
                    break

            if len(validations) >= limit:
                break

        return validations
    except Exception as e:
        logger.error(f"Failed to fetch validation results: {e}")
        raise HTTPException(status_code=500, detail=str(e))


class TrendDataPoint(BaseModel):
    date: str
    avg_coverage: float
    high_coverage_count: int
    critical_gaps_count: int
    technique_count: int


class TacticTrend(BaseModel):
    tactic_id: str
    tactic_name: str
    current_coverage: float
    previous_coverage: float
    change: float
    technique_count: int


class TrendsResponse(BaseModel):
    coverage_trend: List[TrendDataPoint]
    tactic_trends: List[TacticTrend]
    summary: Dict[str, Any]


@router.get("/trends", response_model=TrendsResponse)
async def get_coverage_trends(
    days: int = Query(90, description="Number of days of trend data"),
    db: Session = Depends(get_db)
):
    """Get coverage trends over time (sample data for demo)."""
    try:
        import datetime
        import random

        # Generate simulated trend data
        today = datetime.date.today()
        coverage_trend = []

        # Base coverage starts lower and improves over time
        base_coverage = 35
        current_coverage = base_coverage

        for i in range(days, -1, -7):  # Weekly data points
            date = today - datetime.timedelta(days=i)

            # Simulate gradual improvement with some variance
            improvement = random.uniform(0.3, 0.8)
            variance = random.uniform(-2, 2)
            current_coverage = min(100, current_coverage + improvement + variance)

            high_coverage = int(current_coverage * 2)  # Rough estimate
            critical_gaps = max(0, 200 - int(current_coverage * 2))

            coverage_trend.append(TrendDataPoint(
                date=date.isoformat(),
                avg_coverage=round(current_coverage, 1),
                high_coverage_count=high_coverage,
                critical_gaps_count=critical_gaps,
                technique_count=691,  # Total techniques in DB
            ))

        # Get tactic-level trends
        tactics_query = f"""
            SELECT tactic_id, name, kill_chain_order
            FROM {SCHEMA}.mitre_tactics
            ORDER BY kill_chain_order
        """
        tactics = execute_query(db, tactics_query)

        tactic_trends = []
        for tactic in tactics:
            # Simulate coverage per tactic
            import hashlib
            tactic_hash = int(hashlib.md5(tactic["tactic_id"].encode()).hexdigest(), 16)
            current = 30 + (tactic_hash % 50)
            previous = current - random.uniform(2, 10)
            change = current - previous

            tactic_trends.append(TacticTrend(
                tactic_id=tactic["tactic_id"],
                tactic_name=tactic["name"],
                current_coverage=round(current, 1),
                previous_coverage=round(previous, 1),
                change=round(change, 1),
                technique_count=20 + (tactic_hash % 40),
            ))

        # Summary stats
        final_coverage = coverage_trend[-1].avg_coverage if coverage_trend else 0
        initial_coverage = coverage_trend[0].avg_coverage if coverage_trend else 0
        improvement = final_coverage - initial_coverage

        summary = {
            "current_coverage": round(final_coverage, 1),
            "coverage_improvement": round(improvement, 1),
            "improvement_rate": round(improvement / max(days, 1) * 7, 2),  # Per week
            "high_coverage_techniques": coverage_trend[-1].high_coverage_count if coverage_trend else 0,
            "critical_gaps": coverage_trend[-1].critical_gaps_count if coverage_trend else 0,
            "total_techniques": 691,
            "period_days": days,
        }

        return TrendsResponse(
            coverage_trend=coverage_trend,
            tactic_trends=tactic_trends,
            summary=summary,
        )
    except Exception as e:
        logger.error(f"Failed to fetch coverage trends: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/navigator-export")
async def export_navigator_layer(db: Session = Depends(get_db)):
    """Export coverage data as ATT&CK Navigator layer JSON."""
    try:
        # Get techniques with coverage
        techniques = _fetch_techniques_internal(db, limit=2000)

        # Build Navigator layer
        layer = {
            "name": "CyberAnalytics Coverage",
            "versions": {
                "attack": "14",
                "navigator": "4.9.1",
                "layer": "4.5"
            },
            "domain": "enterprise-attack",
            "description": "MITRE ATT&CK coverage from CyberAnalytics platform",
            "filters": {
                "platforms": ["Windows", "Linux", "macOS", "Azure AD", "Office 365", "Google Workspace"]
            },
            "sorting": 0,
            "layout": {
                "layout": "side",
                "aggregateFunction": "average",
                "showID": True,
                "showName": True,
                "showAggregateScores": True,
                "countUnscored": False
            },
            "hideDisabled": False,
            "techniques": [],
            "gradient": {
                "colors": ["#ff6666", "#ffe766", "#8ec843"],
                "minValue": 0,
                "maxValue": 100
            },
            "legendItems": [
                {"label": "No coverage (0%)", "color": "#ff6666"},
                {"label": "Low coverage (<40%)", "color": "#ff9966"},
                {"label": "Medium coverage (40-70%)", "color": "#ffe766"},
                {"label": "High coverage (>70%)", "color": "#8ec843"}
            ],
            "showTacticRowBackground": True,
            "tacticRowBackground": "#dddddd",
            "selectTechniquesAcrossTactics": True,
            "selectSubtechniquesWithParent": False,
            "selectVisibleTechniques": False
        }

        # Add techniques with scores
        for tech in techniques:
            technique_entry = {
                "techniqueID": tech.technique_id,
                "score": tech.coverage_score,
                "comment": f"Coverage: {tech.coverage_score}%, Maturity: {tech.maturity_level}",
                "enabled": True,
                "showSubtechniques": False
            }

            # Add color based on score
            if tech.coverage_score == 0:
                technique_entry["color"] = "#ff6666"
            elif tech.coverage_score < 40:
                technique_entry["color"] = "#ff9966"
            elif tech.coverage_score < 70:
                technique_entry["color"] = "#ffe766"
            else:
                technique_entry["color"] = "#8ec843"

            layer["techniques"].append(technique_entry)

        return layer
    except Exception as e:
        logger.error(f"Failed to export Navigator layer: {e}")
        raise HTTPException(status_code=500, detail=str(e))
