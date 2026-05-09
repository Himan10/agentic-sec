"""Rules API routes."""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..deps import get_db
from ...db.repository import RuleRepository
from ...models.rule import RuleResponse, Severity, SourceFormat

router = APIRouter()


@router.get("", response_model=list[RuleResponse])
def list_rules(
    skip: int = Query(0, ge=0, description="Number of records to skip"),
    limit: int = Query(50, ge=1, le=100, description="Maximum records to return"),
    severity: Optional[str] = Query(None, description="Filter by severity (low, medium, high, critical)"),
    source_format: Optional[str] = Query(None, description="Filter by source format (sigma, sentinel, elastic)"),
    mitre_technique: Optional[str] = Query(None, description="Filter by MITRE technique ID (e.g., T1059)"),
    mitre_tactic: Optional[str] = Query(None, description="Filter by MITRE tactic (e.g., Execution)"),
    query_language: Optional[str] = Query(None, description="Filter by query language (sigma, kql, eql, esql)"),
    status: Optional[str] = Query(None, description="Filter by status (stable, test, experimental)"),
    author: Optional[str] = Query(None, description="Search by author name"),
    tag: Optional[str] = Query(None, description="Filter by tag"),
    search: Optional[str] = Query(None, description="Full-text search in title, description, and query"),
    db: Session = Depends(get_db),
):
    """
    List rules with advanced filtering and search capabilities.
    
    **Search & Filter Options:**
    - `search`: Full-text search across title, description, and query content
    - `severity`: Filter by risk level
    - `source_format`: Filter by original rule format
    - `mitre_technique`: Find rules detecting specific ATT&CK techniques
    - `mitre_tactic`: Find rules covering specific ATT&CK tactics
    - `query_language`: Filter by detection query language
    - `status`: Filter by rule maturity level
    - `author`: Search for rules by author
    - `tag`: Filter by specific tags
    
    **Pagination:**
    - `skip`: Offset for pagination
    - `limit`: Maximum results per page (1-100)
    """
    repository = RuleRepository(db)
    rules = repository.get_rules(
        skip=skip,
        limit=limit,
        severity=severity,
        source_format=source_format,
        mitre_technique=mitre_technique,
        mitre_tactic=mitre_tactic,
        query_language=query_language,
        status=status,
        author=author,
        tag=tag,
        search=search,
    )
    return rules


@router.get("/{rule_id}")
def get_rule(
    rule_id: str,
    db: Session = Depends(get_db),
):
    """Get a single rule by ID."""
    repository = RuleRepository(db)
    rule = repository.get_rule_by_id(rule_id)
    
    if not rule:
        raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
    
    # Return full rule details including raw content
    return {
        "id": rule.id,
        "title": rule.title,
        "description": rule.description,
        "severity": rule.severity,
        "source_format": rule.source_format,
        "source_file": rule.source_file,
        "raw_content": rule.raw_content,
        "query": rule.query,
        "query_language": rule.query_language,
        "mitre_tactics": rule.mitre_tactics,
        "mitre_techniques": rule.mitre_techniques,
        "author": rule.author,
        "references": rule.references,
        "status": rule.status,
        "tags": rule.tags,
        "created_date": rule.created_date,
        "modified_date": rule.modified_date,
        "ingested_at": rule.ingested_at,
        "mitre_mappings": [
            {
                "technique_id": m.technique_id,
                "technique_name": m.technique_name,
                "tactic": m.tactic,
            }
            for m in rule.mitre_mappings
        ],
        "data_sources": [
            {
                "category": ds.category,
                "product": ds.product,
                "service": ds.service,
            }
            for ds in rule.data_sources
        ],
    }


@router.delete("/{rule_id}")
def delete_rule(
    rule_id: str,
    db: Session = Depends(get_db),
):
    """Delete a rule by ID."""
    repository = RuleRepository(db)
    
    if not repository.rule_exists(rule_id):
        raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
    
    repository.delete_rule(rule_id)
    repository.commit()
    
    return {"message": f"Rule {rule_id} deleted successfully"}
