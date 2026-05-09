"""Rule Review Board API routes."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..deps import get_db
from ...config import settings
from ...core.services.review_service import ReviewService

router = APIRouter()


@router.post("/{rule_id}")
def generate_rule_review(
    rule_id: str,
    db: Session = Depends(get_db),
):
    """
    Generate an AI-powered interactive review manifest for a detection rule.

    Aggregates classification, duplicate analysis, and team comments, then
    calls Gemini to produce a structured manifest that drives a dynamic UI:
    - Verdict (approve / needs_work / reject)
    - Specific finding cards with inline actions
    - Suggested rewrite when improvements are available
    - Generated test scenarios to validate the rule
    - MITRE coverage notes
    """
    service = ReviewService(
        db=db,
        llm_api_key=settings.LLM_API_KEY,
        llm_model=settings.LLM_MODEL,
    )

    try:
        manifest = service.generate_review(rule_id)
        return manifest
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Review generation failed: {str(e)}")
