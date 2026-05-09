"""Pydantic models for rules."""
from datetime import datetime
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class SourceFormat(str, Enum):
    """Supported rule source formats."""
    SIGMA = "sigma"
    SENTINEL = "sentinel"
    ELASTIC = "elastic"


class QueryLanguage(str, Enum):
    """Query languages used in rules."""
    SIGMA = "sigma"
    KQL = "kql"
    EQL = "eql"
    ESQL = "esql"
    SPL = "spl"


class Severity(str, Enum):
    """Normalized severity levels."""
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RuleStatus(str, Enum):
    """Rule status."""
    STABLE = "stable"
    TEST = "test"
    EXPERIMENTAL = "experimental"
    DEPRECATED = "deprecated"


class MitreMapping(BaseModel):
    """MITRE ATT&CK mapping."""
    technique_id: str = Field(..., description="MITRE technique ID (e.g., T1059.001)")
    technique_name: Optional[str] = Field(None, description="Technique name")
    tactic: Optional[str] = Field(None, description="Tactic name (e.g., Execution)")
    subtechnique: bool = Field(False, description="Is this a subtechnique")


class DataSource(BaseModel):
    """Data source information."""
    category: Optional[str] = Field(None, description="Log category (e.g., process_creation)")
    product: Optional[str] = Field(None, description="Product (e.g., windows, linux)")
    service: Optional[str] = Field(None, description="Service (e.g., sysmon, security)")


class RuleModel(BaseModel):
    """Normalized rule model - common schema for all formats."""
    
    id: str = Field(..., description="Unique rule identifier")
    title: str = Field(..., description="Rule title/name")
    description: Optional[str] = Field(None, description="Rule description")
    severity: Severity = Field(Severity.MEDIUM, description="Normalized severity")
    
    # Source information
    source_format: SourceFormat = Field(..., description="Original format")
    source_file: Optional[str] = Field(None, description="Source file path")
    raw_content: str = Field(..., description="Original rule content")
    
    # Query
    query: Optional[str] = Field(None, description="Detection query/logic")
    query_language: Optional[QueryLanguage] = Field(None, description="Query language")
    
    # MITRE ATT&CK
    mitre_tactics: list[str] = Field(default_factory=list, description="MITRE tactics")
    mitre_techniques: list[str] = Field(default_factory=list, description="MITRE technique IDs")
    mitre_mappings: list[MitreMapping] = Field(default_factory=list, description="Full MITRE mappings")
    
    # Data sources
    data_sources: list[DataSource] = Field(default_factory=list, description="Required data sources")
    
    # Metadata
    author: Optional[str] = Field(None, description="Rule author")
    references: list[str] = Field(default_factory=list, description="External references")
    status: RuleStatus = Field(RuleStatus.TEST, description="Rule status")
    tags: list[str] = Field(default_factory=list, description="Additional tags")
    
    # Timestamps
    created_date: Optional[datetime] = Field(None, description="Creation date")
    modified_date: Optional[datetime] = Field(None, description="Last modification date")
    ingested_at: datetime = Field(default_factory=datetime.utcnow, description="Ingestion timestamp")


class RuleCreate(BaseModel):
    """Request model for creating/ingesting rules."""
    directory: str = Field(..., description="Directory path containing rules")
    recursive: bool = Field(True, description="Scan subdirectories")
    formats: Optional[list[SourceFormat]] = Field(None, description="Filter by formats")


class RuleResponse(BaseModel):
    """Response model for a single rule."""
    id: str
    title: str
    description: Optional[str]
    severity: Severity
    source_format: SourceFormat
    query_language: Optional[QueryLanguage]
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    author: Optional[str]
    status: RuleStatus
    tags: list[str]
    ingested_at: datetime
    
    class Config:
        from_attributes = True


class IngestionResult(BaseModel):
    """Result of rule ingestion."""
    total_files: int = Field(..., description="Total files processed")
    ingested: int = Field(..., description="Successfully ingested")
    failed: int = Field(..., description="Failed to ingest")
    skipped: int = Field(0, description="Skipped (unsupported format or already exists)")
    errors: list[dict] = Field(default_factory=list, description="Error details")


class CommentType(str, Enum):
    """Types of rule comments."""
    FALSE_POSITIVE = "false_positive"
    TRUE_POSITIVE = "true_positive"
    OBSERVATION = "observation"
    SUGGESTION = "suggestion"
    QUESTION = "question"
    TUNING_NOTE = "tuning_note"
    BUG_REPORT = "bug_report"
    OTHER = "other"


class RuleCommentCreate(BaseModel):
    """Request to create a rule comment."""
    rule_id: str = Field(..., description="ID of the rule to comment on")
    author: str = Field(..., description="Name of the SOC engineer")
    comment_type: CommentType = Field(..., description="Type of comment")
    comment_text: str = Field(..., description="Comment text")


class RuleCommentResponse(BaseModel):
    """Response model for a rule comment."""
    id: int
    rule_id: str
    author: str
    comment_type: str
    comment_text: str
    created_at: datetime
    
    class Config:
        from_attributes = True
