"""Analytics API routes."""
from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from typing import Optional

from ..deps import get_db
from ...db.repository import RuleRepository

router = APIRouter()

# MITRE ATT&CK tactic order for Navigator
TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact"
]


@router.get("/coverage")
def get_mitre_coverage(db: Session = Depends(get_db)):
    """
    Get MITRE ATT&CK coverage statistics.
    
    Returns the number of rules covering each technique and tactic.
    """
    repository = RuleRepository(db)
    coverage = repository.get_mitre_coverage()
    
    return {
        "tactics": coverage["tactics"],
        "techniques": coverage["techniques"],
        "summary": {
            "total_techniques_covered": coverage["total_techniques"],
            "total_rules": coverage["total_rules"],
        }
    }


@router.get("/distribution")
def get_distribution(db: Session = Depends(get_db)):
    """
    Get distribution statistics for rules.
    
    Returns breakdown by format and severity.
    """
    repository = RuleRepository(db)
    
    return {
        "by_format": repository.get_format_distribution(),
        "by_severity": repository.get_severity_distribution(),
        "total_rules": repository.get_rule_count(),
    }


@router.get("/summary")
def get_summary(db: Session = Depends(get_db)):
    """
    Get a summary of the rule catalog.
    """
    repository = RuleRepository(db)
    coverage = repository.get_mitre_coverage()
    
    return {
        "total_rules": repository.get_rule_count(),
        "by_format": repository.get_format_distribution(),
        "by_severity": repository.get_severity_distribution(),
        "mitre_coverage": {
            "techniques_covered": coverage["total_techniques"],
            "top_tactics": dict(sorted(
                coverage["tactics"].items(),
                key=lambda x: x[1],
                reverse=True
            )[:5]),
        },
    }


@router.get("/navigator-layer")
def get_navigator_layer(
    db: Session = Depends(get_db),
    source_format: Optional[str] = Query(None, description="Filter by rule format (sigma, sentinel, elastic)"),
    layer_name: Optional[str] = Query("Detection Coverage", description="Name for the layer"),
):
    """
    Generate ATT&CK Navigator layer JSON for visualization.
    
    Returns a JSON file compatible with MITRE ATT&CK Navigator.
    Import this at: https://mitre-attack.github.io/attack-navigator/
    """
    repository = RuleRepository(db)
    
    # Get coverage data
    if source_format:
        rules = repository.get_rules_by_format(source_format)
        techniques_count = {}
        for rule in rules:
            for tech in (rule.mitre_techniques or []):
                techniques_count[tech] = techniques_count.get(tech, 0) + 1
    else:
        coverage = repository.get_mitre_coverage()
        techniques_count = coverage.get("techniques", {})
    
    # Find max count for gradient scaling
    max_count = max(techniques_count.values()) if techniques_count else 1
    
    # Build techniques array for Navigator
    techniques = []
    for tech_id, count in techniques_count.items():
        # Normalize score to 0-100 scale
        score = int((count / max_count) * 100)
        
        # Color gradient: light red to dark red based on coverage
        techniques.append({
            "techniqueID": tech_id,
            "score": score,
            "comment": f"{count} rule(s) cover this technique",
            "enabled": True,
            "showSubtechniques": True,
        })
    
    # Build Navigator layer
    layer = {
        "name": layer_name or "Detection Coverage",
        "versions": {
            "attack": "14",
            "navigator": "4.9.1",
            "layer": "4.5"
        },
        "domain": "enterprise-attack",
        "description": f"Detection rule coverage - {len(techniques_count)} techniques covered by {repository.get_rule_count()} rules",
        "filters": {
            "platforms": ["Windows", "Linux", "macOS", "Network", "Cloud"]
        },
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": True,
            "countUnscored": False
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffffff", "#ff9999", "#ff0000"],
            "minValue": 0,
            "maxValue": 100
        },
        "legendItems": [
            {"label": "No coverage", "color": "#ffffff"},
            {"label": "Low coverage (1-3 rules)", "color": "#ff9999"},
            {"label": "High coverage (4+ rules)", "color": "#ff0000"}
        ],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": True,
    }
    
    return JSONResponse(
        content=layer,
        headers={
            "Content-Disposition": f'attachment; filename="attack_coverage_layer.json"'
        }
    )
