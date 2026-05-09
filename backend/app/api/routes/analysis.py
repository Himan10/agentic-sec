"""Rule analysis API routes - Classification & Duplicates."""
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..deps import get_db
from ...config import settings
from ...core.services.classification import ClassificationService, RuleType
from ...core.services.duplicates import DuplicateService
from ...models.database import RuleClassification

router = APIRouter()

@router.get("/classification/cached/atomic")
def get_cached_atomic_rules(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    """
    Get cached atomic rule classifications from database.
    
    This returns previously classified rules without calling LLM.
    Use /classification/refresh to update the cache.
    """
    cached = db.query(RuleClassification)\
        .filter(RuleClassification.classification == "atomic")\
        .order_by(RuleClassification.classified_at.desc())\
        .offset(skip)\
        .limit(limit)\
        .all()
    
    total = db.query(RuleClassification)\
        .filter(RuleClassification.classification == "atomic")\
        .count()
    
    return {
        "total": total,
        "showing": len(cached),
        "source": "cache",
        "rules": [
            {
                "rule_id": r.rule_id,
                "title": r.rule_title,
                "classification": r.classification,
                "confidence": float(r.confidence),
                "reasoning": r.reasoning,
                "indicators": r.indicators or [],
                "classified_at": r.classified_at.isoformat() if r.classified_at else None,
            }
            for r in cached
        ],
    }


@router.get("/classification/cached/composite")
def get_cached_composite_rules(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    """
    Get cached composite rule classifications from database.
    
    This returns previously classified rules without calling LLM.
    Use /classification/refresh to update the cache.
    """
    cached = db.query(RuleClassification)\
        .filter(RuleClassification.classification == "composite")\
        .order_by(RuleClassification.classified_at.desc())\
        .offset(skip)\
        .limit(limit)\
        .all()
    
    total = db.query(RuleClassification)\
        .filter(RuleClassification.classification == "composite")\
        .count()
    
    return {
        "total": total,
        "showing": len(cached),
        "source": "cache",
        "rules": [
            {
                "rule_id": r.rule_id,
                "title": r.rule_title,
                "classification": r.classification,
                "confidence": float(r.confidence),
                "reasoning": r.reasoning,
                "indicators": r.indicators or [],
                "classified_at": r.classified_at.isoformat() if r.classified_at else None,
            }
            for r in cached
        ],
    }


@router.get("/classification/cached/summary")
def get_cached_classification_summary(db: Session = Depends(get_db)):
    """
    Returns counts from database cache, not from fresh LLM classification.
    """
    atomic_count = db.query(RuleClassification)\
        .filter(RuleClassification.classification == "atomic").count()
    composite_count = db.query(RuleClassification)\
        .filter(RuleClassification.classification == "composite").count()
    unknown_count = db.query(RuleClassification)\
        .filter(RuleClassification.classification == "unknown").count()
    
    total = atomic_count + composite_count + unknown_count
    
    # Get last classification time
    last_classified = db.query(RuleClassification)\
        .order_by(RuleClassification.classified_at.desc())\
        .first()
    
    return {
        "total_classified": total,
        "atomic_count": atomic_count,
        "composite_count": composite_count,
        "unknown_count": unknown_count,
        "source": "cache",
        "last_updated": last_classified.classified_at.isoformat() if last_classified else None,
    }


@router.post("/classification/refresh")
def refresh_classification_cache(
    classification_type: Optional[str] = Query(None, description="Filter: 'atomic', 'composite', or None for all"),
    db: Session = Depends(get_db),
):
    """
    This calls the LLM to classify all rules and saves results to database.
    May take several minutes depending on number of rules.
    """
    service = ClassificationService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    
    # Get fresh classifications from LLM
    results = service.classify_all_rules()
    
    # Save to database cache
    saved_count = 0
    now = datetime.utcnow()
    
    all_rules = []
    if classification_type is None or classification_type == "atomic":
        all_rules.extend([(r, "atomic") for r in results.get("atomic", [])])
    if classification_type is None or classification_type == "composite":
        all_rules.extend([(r, "composite") for r in results.get("composite", [])])
    if classification_type is None:
        all_rules.extend([(r, "unknown") for r in results.get("unknown", [])])
    
    for rule_data, classification in all_rules:
        rule_id = rule_data.get("rule_id")
        if not rule_id:
            continue
            
        # Check if exists, update or create
        existing = db.query(RuleClassification).filter(
            RuleClassification.rule_id == rule_id
        ).first()
        
        if existing:
            existing.rule_title = rule_data.get("title", "")
            existing.classification = classification
            existing.confidence = str(rule_data.get("confidence", 0.0))
            existing.reasoning = rule_data.get("reasoning", "")
            existing.indicators = rule_data.get("indicators", [])
            existing.classified_at = now
        else:
            new_classification = RuleClassification(
                rule_id=rule_id,
                rule_title=rule_data.get("title", ""),
                classification=classification,
                confidence=str(rule_data.get("confidence", 0.0)),
                reasoning=rule_data.get("reasoning", ""),
                indicators=rule_data.get("indicators", []),
                classified_at=now,
            )
            db.add(new_classification)
        
        saved_count += 1
    
    db.commit()
    
    return {
        "message": "Classification cache refreshed",
        "total_classified": saved_count,
        "atomic_count": len(results.get("atomic", [])),
        "composite_count": len(results.get("composite", [])),
        "unknown_count": len(results.get("unknown", [])),
        "timestamp": now.isoformat(),
    }

@router.get("/classification/summary")
def get_classification_summary(db: Session = Depends(get_db)):
    """
    Get summary of Atomic vs Composite rule classification.
    
    **Atomic Rules**: Single indicator/event detection (IP, hash, single event)
    - Point-in-time detection without correlation
    - Lower on Pyramid of Pain
    
    **Composite Rules**: Multiple events correlated over time
    - Tell a "story" of attack progression
    - Detect behaviors/TTPs
    - Higher precision
    """
    service = ClassificationService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    return service.get_classification_summary()


@router.get("/classification/all")
def classify_all_rules(db: Session = Depends(get_db)):
    """
    Classify all rules as Atomic or Composite.
    
    Returns detailed classification for each rule including:
    - Classification type (atomic/composite/unknown)
    - Confidence score
    - Reasoning and indicators
    """
    service = ClassificationService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    return service.classify_all_rules()


@router.get("/classification/rule/{rule_id}")
def classify_single_rule(
    rule_id: str,
    db: Session = Depends(get_db),
):
    """
    Classify a single rule as Atomic or Composite.
    
    Returns detailed classification including:
    - Classification type
    - Confidence score
    - Reasoning and indicators
    """
    service = ClassificationService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    
    result = service.classify_rule_by_id(rule_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
    
    return {
        "rule_id": result.rule_id,
        "title": result.rule_title,
        "classification": result.classification.value,
        "confidence": result.confidence,
        "reasoning": result.reasoning,
        "indicators": result.indicators,
    }


@router.get("/classification/atomic")
def get_atomic_rules(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """
    Get all rules classified as Atomic.
    Atomic rules detect single indicators without correlation.
    """
    service = ClassificationService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    results = service.classify_all_rules()
    
    atomic_rules = results["atomic"][skip:skip+limit]
    return {
        "total": len(results["atomic"]),
        "showing": len(atomic_rules),
        "rules": atomic_rules,
    }


@router.get("/classification/composite")
def get_composite_rules(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """
    Get all rules classified as Composite.
    Composite rules correlate multiple events to detect behaviors.
    """
    service = ClassificationService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    results = service.classify_all_rules()
    
    composite_rules = results["composite"][skip:skip+limit]
    return {
        "total": len(results["composite"]),
        "showing": len(composite_rules),
        "rules": composite_rules,
    }

@router.get("/duplicates")
def find_all_duplicates(db: Session = Depends(get_db)):
    """
    Find all duplicate and overlapping rules.
    
    **Overlap Types:**
    - `exact_duplicate`: Identical detection logic
    - `near_duplicate`: Very similar query (>85% similarity)
    - `functional_overlap`: Same MITRE technique with similar logic
    - `mitre_overlap`: Same techniques across different formats
    - `partial_overlap`: Some detection coverage overlap
    
    Returns groups of overlapping rules with recommendations.
    """
    service = DuplicateService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    return service.find_all_duplicates()


@router.get("/duplicates/summary")
def get_duplicates_summary(db: Session = Depends(get_db)):
    """
    Get summary of duplicate/overlap analysis.
    
    Returns counts of each overlap type without full details.
    """
    service = DuplicateService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    results = service.find_all_duplicates()
    
    return {
        "total_rules": results["total_rules"],
        "total_overlap_groups": results["total_overlap_groups"],
        "summary": results["summary"],
    }


@router.get("/duplicates/rule/{rule_id}")
def find_duplicates_for_rule(
    rule_id: str,
    db: Session = Depends(get_db),
):
    """
    Find all rules that overlap with a specific rule.
    
    Useful to check if a new rule duplicates existing coverage.
    """
    service = DuplicateService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    
    result = service.find_duplicates_for_rule(rule_id)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    
    return result


@router.get("/duplicates/cross-format")
def get_cross_format_coverage(db: Session = Depends(get_db)):
    """
    Shows MITRE techniques that are covered by multiple SIEM formats
    (Sigma, Sentinel, Elastic). This helps identify:
    - Intentional redundancy for format flexibility
    - Potential consolidation opportunities
    - Coverage gaps in specific formats
    """
    service = DuplicateService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    return service.get_cross_format_coverage()


@router.get("/duplicates/type/{overlap_type}")
def get_duplicates_by_type(
    overlap_type: str,
    db: Session = Depends(get_db),
):
    """
    Get duplicates filtered by overlap type.
    
    Valid types: exact_duplicate, near_duplicate, functional_overlap, 
    mitre_overlap, partial_overlap
    """
    valid_types = ["exact_duplicate", "near_duplicate", "functional_overlap", 
                   "mitre_overlap", "partial_overlap"]
    
    if overlap_type not in valid_types:
        raise HTTPException(
            status_code=400, 
            detail=f"Invalid overlap_type. Must be one of: {valid_types}"
        )
    
    service = DuplicateService(
        db=db,
        llm_endpoint=settings.LLM_ENDPOINT,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )
    
    results = service.find_all_duplicates()
    filtered = results["groups_by_type"].get(overlap_type, [])
    
    return {
        "overlap_type": overlap_type,
        "count": len(filtered),
        "groups": filtered,
    }
