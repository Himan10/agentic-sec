"""Search and discovery API routes."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..deps import get_db
from ...db.repository import RuleRepository

router = APIRouter()


@router.get("/filters")
def get_available_filters(db: Session = Depends(get_db)):
    """
    Get all available filter values for search.
    
    Returns all unique values for filterable fields to help users
    build search queries and discover what's in the catalog.
    """
    repository = RuleRepository(db)
    
    return {
        "source_formats": ["sigma", "sentinel", "elastic"],
        "severities": ["informational", "low", "medium", "high", "critical"],
        "query_languages": ["sigma", "kql", "eql", "esql"],
        "statuses": ["stable", "test", "experimental", "deprecated"],
        "tags": repository.get_all_tags(),
        "authors": repository.get_all_authors(),
        "mitre_tactics": repository.get_all_tactics(),
        "mitre_techniques": repository.get_all_techniques(),
    }


@router.get("/techniques")
def get_techniques(db: Session = Depends(get_db)):
    """
    Get all MITRE ATT&CK techniques with rule counts.
    
    Useful for building MITRE coverage visualizations and filters.
    """
    repository = RuleRepository(db)
    return repository.get_all_techniques()


@router.get("/tactics")
def get_tactics(db: Session = Depends(get_db)):
    """
    Get all MITRE ATT&CK tactics with rule counts.
    
    Useful for building MITRE coverage visualizations and filters.
    """
    repository = RuleRepository(db)
    return repository.get_all_tactics()


@router.get("/tags")
def get_tags(db: Session = Depends(get_db)):
    """
    Get all unique tags used across rules.
    
    Useful for tag-based filtering and discovery.
    """
    repository = RuleRepository(db)
    return {"tags": repository.get_all_tags()}


@router.get("/authors")
def get_authors(db: Session = Depends(get_db)):
    """
    Get all unique rule authors.
    
    Useful for filtering rules by author.
    """
    repository = RuleRepository(db)
    return {"authors": repository.get_all_authors()}
