"""SQLAlchemy database models."""
from datetime import datetime
from sqlalchemy import (
    Column, String, Text, DateTime, ForeignKey, Enum, JSON, Integer
)
from sqlalchemy.orm import relationship, declarative_base

Base = declarative_base()


class Rule(Base):
    """Rule database model."""
    
    __tablename__ = "rules"
    
    id = Column(String(100), primary_key=True)
    title = Column(String(500), nullable=False, index=True)
    description = Column(Text, nullable=True)
    severity = Column(String(20), nullable=False, index=True)
    
    # Source information
    source_format = Column(String(20), nullable=False, index=True)
    source_file = Column(String(1000), nullable=True)
    raw_content = Column(Text, nullable=False)
    
    # Query
    query = Column(Text, nullable=True)
    query_language = Column(String(20), nullable=True)
    
    # Metadata
    author = Column(String(500), nullable=True)
    status = Column(String(20), nullable=False, default="test")
    tags = Column(JSON, nullable=True, default=list)
    references = Column(JSON, nullable=True, default=list)
    
    # MITRE (denormalized for quick access)
    mitre_tactics = Column(JSON, nullable=True, default=list)
    mitre_techniques = Column(JSON, nullable=True, default=list)
    
    # Timestamps
    created_date = Column(DateTime, nullable=True)
    modified_date = Column(DateTime, nullable=True)
    ingested_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    
    # Relationships
    mitre_mappings = relationship("MitreMappingDB", back_populates="rule", cascade="all, delete-orphan")
    data_sources = relationship("DataSourceDB", back_populates="rule", cascade="all, delete-orphan")
    
    def __repr__(self):
        return f"<Rule(id={self.id}, title={self.title[:50]})>"


class MitreMappingDB(Base):
    """MITRE ATT&CK mapping database model."""
    
    __tablename__ = "mitre_mappings"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(String(100), ForeignKey("rules.id", ondelete="CASCADE"), nullable=False, index=True)
    technique_id = Column(String(20), nullable=False, index=True)
    technique_name = Column(String(200), nullable=True)
    tactic = Column(String(50), nullable=True, index=True)
    subtechnique = Column(Integer, nullable=False, default=0)  # Boolean as int
    
    # Relationship
    rule = relationship("Rule", back_populates="mitre_mappings")
    
    def __repr__(self):
        return f"<MitreMapping(rule_id={self.rule_id}, technique={self.technique_id})>"


class DataSourceDB(Base):
    """Data source database model."""
    
    __tablename__ = "data_sources"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(String(100), ForeignKey("rules.id", ondelete="CASCADE"), nullable=False, index=True)
    category = Column(String(100), nullable=True, index=True)
    product = Column(String(100), nullable=True, index=True)
    service = Column(String(100), nullable=True)
    
    # Relationship
    rule = relationship("Rule", back_populates="data_sources")
    
    def __repr__(self):
        return f"<DataSource(rule_id={self.rule_id}, product={self.product})>"


class RuleComment(Base):
    """Rule comment/feedback database model for SOC engineers."""
    
    __tablename__ = "rule_comments"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(String(100), ForeignKey("rules.id", ondelete="CASCADE"), nullable=False, index=True)
    author = Column(String(200), nullable=False)  # SOC engineer name
    comment_type = Column(String(50), nullable=False, index=True)  # false_positive, true_positive, observation, etc.
    comment_text = Column(Text, nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    
    def __repr__(self):
        return f"<RuleComment(id={self.id}, rule_id={self.rule_id}, type={self.comment_type})>"


class RuleClassification(Base):
    """Cached rule classification (atomic/composite) from LLM analysis."""
    
    __tablename__ = "rule_classifications"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(String(100), ForeignKey("rules.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    rule_title = Column(String(500), nullable=False)
    classification = Column(String(20), nullable=False, index=True)  # atomic, composite, unknown
    confidence = Column(String(10), nullable=False, default="0.0")  # Store as string to avoid float issues
    reasoning = Column(Text, nullable=True)
    indicators = Column(JSON, nullable=True, default=list)  # List of key indicators
    classified_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    
    def __repr__(self):
        return f"<RuleClassification(rule_id={self.rule_id}, type={self.classification})>"


class SigmaConversion(Base):
    """Cached Sigma conversion to avoid repeated LLM calls."""
    
    __tablename__ = "sigma_conversions"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(String(100), ForeignKey("rules.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    rule_title = Column(String(500), nullable=False)
    source_format = Column(String(20), nullable=False)  # Original format (sentinel, elastic, sigma)
    status = Column(String(20), nullable=False)  # success, passthrough, failed
    sigma_yaml = Column(Text, nullable=True)  # The converted Sigma YAML
    error = Column(Text, nullable=True)  # Error message if conversion failed
    conversion_time_ms = Column(String(20), nullable=False, default="0")  # Store as string
    converted_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    
    def __repr__(self):
        return f"<SigmaConversion(rule_id={self.rule_id}, status={self.status})>"
