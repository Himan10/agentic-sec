"""Data access layer for rules."""
from typing import Optional
from sqlalchemy.orm import Session
from sqlalchemy import func, String

from ..models.database import Rule, MitreMappingDB, DataSourceDB
from ..models.rule import RuleModel


class RuleRepository:
    """Repository for rule database operations."""
    
    def __init__(self, db: Session):
        self.db = db
    
    def create_rule(self, rule: RuleModel) -> Rule:
        """Create a new rule in the database."""
        # Create rule record
        db_rule = Rule(
            id=rule.id,
            title=rule.title,
            description=rule.description,
            severity=rule.severity.value,
            source_format=rule.source_format.value,
            source_file=rule.source_file,
            raw_content=rule.raw_content,
            query=rule.query,
            query_language=rule.query_language.value if rule.query_language else None,
            author=rule.author,
            status=rule.status.value,
            tags=rule.tags,
            references=rule.references,
            mitre_tactics=rule.mitre_tactics,
            mitre_techniques=rule.mitre_techniques,
            created_date=rule.created_date,
            modified_date=rule.modified_date,
            ingested_at=rule.ingested_at,
        )
        
        # Add MITRE mappings
        for mapping in rule.mitre_mappings:
            db_mapping = MitreMappingDB(
                rule_id=rule.id,
                technique_id=mapping.technique_id,
                technique_name=mapping.technique_name,
                tactic=mapping.tactic,
                subtechnique=1 if mapping.subtechnique else 0,
            )
            db_rule.mitre_mappings.append(db_mapping)
        
        # Add data sources
        for ds in rule.data_sources:
            db_ds = DataSourceDB(
                rule_id=rule.id,
                category=ds.category,
                product=ds.product,
                service=ds.service,
            )
            db_rule.data_sources.append(db_ds)
        
        self.db.add(db_rule)
        return db_rule
    
    def get_rule_by_id(self, rule_id: str) -> Optional[Rule]:
        """Get a rule by ID."""
        return self.db.query(Rule).filter(Rule.id == rule_id).first()
    
    def get_rules(
        self,
        skip: int = 0,
        limit: int = 50,
        severity: Optional[str] = None,
        source_format: Optional[str] = None,
        mitre_technique: Optional[str] = None,
        mitre_tactic: Optional[str] = None,
        query_language: Optional[str] = None,
        status: Optional[str] = None,
        author: Optional[str] = None,
        tag: Optional[str] = None,
        search: Optional[str] = None,
    ) -> list[Rule]:
        """Get rules with optional filters."""
        query = self.db.query(Rule)
        
        if severity:
            query = query.filter(Rule.severity == severity)
        
        if source_format:
            query = query.filter(Rule.source_format == source_format)
        
        if mitre_technique:
            # Use text-based search for JSON array compatibility with SQLite
            query = query.filter(Rule.mitre_techniques.cast(String).contains(f'"{mitre_technique}"'))
        
        if mitre_tactic:
            # Use text-based search for JSON array compatibility with SQLite
            query = query.filter(Rule.mitre_tactics.cast(String).contains(f'"{mitre_tactic}"'))
        
        if query_language:
            query = query.filter(Rule.query_language == query_language)
        
        if status:
            query = query.filter(Rule.status == status)
        
        if author:
            author_term = f"%{author}%"
            query = query.filter(Rule.author.ilike(author_term))
        
        if tag:
            # Use text-based search for JSON array compatibility with SQLite
            query = query.filter(Rule.tags.cast(String).contains(f'"{tag}"'))
        
        if search:
            search_term = f"%{search}%"
            query = query.filter(
                (Rule.title.ilike(search_term)) |
                (Rule.description.ilike(search_term)) |
                (Rule.query.ilike(search_term))
            )
        
        return query.offset(skip).limit(limit).all()
    
    def get_rule_count(self) -> int:
        """Get total number of rules."""
        return self.db.query(func.count(Rule.id)).scalar()
    
    def rule_exists(self, rule_id: str) -> bool:
        """Check if a rule exists."""
        return self.db.query(Rule).filter(Rule.id == rule_id).first() is not None
    
    def delete_rule(self, rule_id: str) -> bool:
        """Delete a rule by ID."""
        rule = self.get_rule_by_id(rule_id)
        if rule:
            self.db.delete(rule)
            return True
        return False
    
    def get_mitre_coverage(self) -> dict:
        """Get MITRE ATT&CK coverage statistics."""
        # Get all technique counts
        technique_counts = {}
        tactic_counts = {}
        
        mappings = self.db.query(MitreMappingDB).all()
        
        for mapping in mappings:
            # Count techniques
            if mapping.technique_id:
                technique_counts[mapping.technique_id] = technique_counts.get(mapping.technique_id, 0) + 1
            
            # Count tactics
            if mapping.tactic:
                tactic_counts[mapping.tactic] = tactic_counts.get(mapping.tactic, 0) + 1
        
        return {
            "techniques": technique_counts,
            "tactics": tactic_counts,
            "total_techniques": len(technique_counts),
            "total_rules": self.get_rule_count(),
        }
    
    def get_format_distribution(self) -> dict:
        """Get distribution of rules by source format."""
        results = self.db.query(
            Rule.source_format,
            func.count(Rule.id)
        ).group_by(Rule.source_format).all()
        
        return {format: count for format, count in results}
    
    def get_severity_distribution(self) -> dict:
        """Get distribution of rules by severity."""
        results = self.db.query(
            Rule.severity,
            func.count(Rule.id)
        ).group_by(Rule.severity).all()
        
        return {severity: count for severity, count in results}
    
    def get_all_tags(self) -> list[str]:
        """Get all unique tags across all rules."""
        rules = self.db.query(Rule.tags).filter(Rule.tags.isnot(None)).all()
        tags = set()
        for (rule_tags,) in rules:
            if rule_tags:
                tags.update(rule_tags)
        return sorted(list(tags))
    
    def get_all_authors(self) -> list[str]:
        """Get all unique authors."""
        results = self.db.query(Rule.author).filter(
            Rule.author.isnot(None)
        ).distinct().all()
        return sorted([author for (author,) in results if author])
    
    def get_all_techniques(self) -> dict:
        """Get all MITRE techniques with their usage count."""
        mappings = self.db.query(MitreMappingDB).all()
        technique_counts = {}
        
        for mapping in mappings:
            if mapping.technique_id:
                if mapping.technique_id not in technique_counts:
                    technique_counts[mapping.technique_id] = {
                        "id": mapping.technique_id,
                        "name": mapping.technique_name,
                        "count": 0,
                    }
                technique_counts[mapping.technique_id]["count"] += 1
        
        return dict(sorted(technique_counts.items()))
    
    def get_all_tactics(self) -> dict:
        """Get all MITRE tactics with their usage count."""
        mappings = self.db.query(MitreMappingDB.tactic, func.count(MitreMappingDB.id)).filter(
            MitreMappingDB.tactic.isnot(None)
        ).group_by(MitreMappingDB.tactic).all()
        
        return {tactic: count for tactic, count in mappings}
    
    def search_advanced(
        self,
        filters: dict,
        skip: int = 0,
        limit: int = 50,
        sort_by: str = "ingested_at",
        sort_desc: bool = True,
    ) -> tuple[list[Rule], int]:
        """
        Advanced search with sorting and count.
        
        Returns:
            Tuple of (rules, total_count)
        """
        query = self.db.query(Rule)
        
        # Apply all filters from the filters dict
        for key, value in filters.items():
            if value is None:
                continue
            
            if key == "search":
                search_term = f"%{value}%"
                query = query.filter(
                    (Rule.title.ilike(search_term)) |
                    (Rule.description.ilike(search_term)) |
                    (Rule.query.ilike(search_term))
                )
            elif key in ["severity", "source_format", "query_language", "status"]:
                query = query.filter(getattr(Rule, key) == value)
            elif key == "mitre_technique":
                # Use text-based search for JSON array compatibility with SQLite
                query = query.filter(Rule.mitre_techniques.cast(String).contains(f'"{value}"'))
            elif key == "mitre_tactic":
                # Use text-based search for JSON array compatibility with SQLite
                query = query.filter(Rule.mitre_tactics.cast(String).contains(f'"{value}"'))
            elif key == "tag":
                # Use text-based search for JSON array compatibility with SQLite
                query = query.filter(Rule.tags.cast(String).contains(f'"{value}"'))
            elif key == "author":
                query = query.filter(Rule.author.ilike(f"%{value}%"))
        
        # Get total count before pagination
        total_count = query.count()
        
        # Apply sorting
        if hasattr(Rule, sort_by):
            sort_column = getattr(Rule, sort_by)
            if sort_desc:
                query = query.order_by(sort_column.desc())
            else:
                query = query.order_by(sort_column.asc())
        
        # Apply pagination
        rules = query.offset(skip).limit(limit).all()
        
        return rules, total_count
    
    def commit(self) -> None:
        """Commit the current transaction."""
        self.db.commit()
    
    def rollback(self) -> None:
        """Rollback the current transaction."""
        self.db.rollback()
