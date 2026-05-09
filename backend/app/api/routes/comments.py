"""Comments API routes for rule feedback."""
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..deps import get_db
from ...models.database import RuleComment, Rule

router = APIRouter()


class CommentCreate(BaseModel):
    """Request model for creating a comment."""
    author: str
    comment_type: str  # false_positive, true_positive, observation, suggestion, question
    comment_text: str


class CommentResponse(BaseModel):
    """Response model for a comment."""
    id: int
    rule_id: str
    author: str
    comment_type: str
    comment_text: str
    created_at: datetime

    class Config:
        from_attributes = True


@router.get("/{rule_id}", response_model=list[CommentResponse])
def get_comments(
    rule_id: str,
    comment_type: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """
    Get all comments for a rule.
    
    Optionally filter by comment_type.
    """
    # Verify rule exists
    rule = db.query(Rule).filter(Rule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
    
    query = db.query(RuleComment).filter(RuleComment.rule_id == rule_id)
    
    if comment_type:
        query = query.filter(RuleComment.comment_type == comment_type)
    
    comments = query.order_by(RuleComment.created_at.desc()).all()
    return comments


@router.post("/{rule_id}", response_model=CommentResponse)
def create_comment(
    rule_id: str,
    comment: CommentCreate,
    db: Session = Depends(get_db),
):
    """
    Add a comment to a rule.
    
    Comment types:
    - false_positive: Report that the rule generates false positives
    - true_positive: Confirm the rule detected real threats
    - observation: General observation about the rule
    - suggestion: Suggestion for improvement
    - question: Question about the rule
    """
    # Verify rule exists
    rule = db.query(Rule).filter(Rule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
    
    # Validate comment type
    valid_types = ["false_positive", "true_positive", "observation", "suggestion", "question", "tuning_note", "bug_report", "other"]
    if comment.comment_type not in valid_types:
        raise HTTPException(
            status_code=400, 
            detail=f"Invalid comment_type. Must be one of: {', '.join(valid_types)}"
        )
    
    db_comment = RuleComment(
        rule_id=rule_id,
        author=comment.author,
        comment_type=comment.comment_type,
        comment_text=comment.comment_text,
    )
    db.add(db_comment)
    db.commit()
    db.refresh(db_comment)
    
    return db_comment


@router.delete("/{rule_id}/{comment_id}")
def delete_comment(
    rule_id: str,
    comment_id: int,
    db: Session = Depends(get_db),
):
    """Delete a comment."""
    comment = db.query(RuleComment).filter(
        RuleComment.id == comment_id,
        RuleComment.rule_id == rule_id
    ).first()
    
    if not comment:
        raise HTTPException(status_code=404, detail="Comment not found")
    
    db.delete(comment)
    db.commit()
    
    return {"status": "deleted", "comment_id": comment_id}
