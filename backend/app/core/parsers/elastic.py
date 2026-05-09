"""Elastic Security rule parser."""
import re
from datetime import datetime
from pathlib import Path
from typing import Optional

import toml

from .base import BaseParser
from ...models.rule import (
    RuleModel, SourceFormat, QueryLanguage, Severity, RuleStatus,
    MitreMapping, DataSource
)


class ElasticParser(BaseParser):
    """Parser for Elastic Security rules (TOML format)."""
    
    # Severity mapping based on risk_score ranges
    # 0-21: low, 22-47: medium, 48-73: high, 74-100: critical
    SEVERITY_MAP = {
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
    }
    
    # Query language mapping
    LANGUAGE_MAP = {
        "eql": QueryLanguage.EQL,
        "esql": QueryLanguage.ESQL,
        "kuery": QueryLanguage.KQL,
        "lucene": QueryLanguage.KQL,
    }
    
    # Status mapping
    STATUS_MAP = {
        "production": RuleStatus.STABLE,
        "experimental": RuleStatus.EXPERIMENTAL,
        "deprecated": RuleStatus.DEPRECATED,
        "development": RuleStatus.TEST,
    }
    
    @property
    def source_format(self) -> SourceFormat:
        return SourceFormat.ELASTIC
    
    @property
    def supported_extensions(self) -> list[str]:
        return [".toml"]
    
    def can_parse(self, file_path: Path) -> bool:
        """Check if file is an Elastic Security rule."""
        if file_path.suffix.lower() not in self.supported_extensions:
            return False
        
        try:
            content = self.read_file(file_path)
            data = toml.loads(content)
            
            # Elastic rules have [rule] and [metadata] sections
            return "rule" in data or "metadata" in data
        except Exception:
            return False
    
    def parse(self, file_path: Path) -> Optional[RuleModel]:
        """Parse an Elastic Security rule file."""
        content = self.read_file(file_path)
        data = toml.loads(content)
        
        rule = data.get("rule", {})
        metadata = data.get("metadata", {})
        
        if not rule:
            raise ValueError(f"Invalid Elastic rule - no [rule] section: {file_path}")
        
        # Extract MITRE information from threat array
        mitre_tactics, mitre_techniques, mitre_mappings = self._extract_mitre(rule.get("threat", []))
        
        # Extract data sources from index patterns
        data_sources = self._extract_data_sources(rule.get("index", []))
        
        # Get severity
        severity_str = rule.get("severity", "medium").lower()
        severity = self.SEVERITY_MAP.get(severity_str, Severity.MEDIUM)
        
        # Get status from metadata
        maturity = metadata.get("maturity", "production").lower()
        status = self.STATUS_MAP.get(maturity, RuleStatus.STABLE)
        
        # Get query language
        language = rule.get("language", "eql").lower()
        query_language = self.LANGUAGE_MAP.get(language, QueryLanguage.EQL)
        
        # Get query
        query = rule.get("query")
        
        # Extract tags
        tags = rule.get("tags", []) or []
        
        # Parse dates
        created_date = self._parse_date(metadata.get("creation_date"))
        modified_date = self._parse_date(metadata.get("updated_date"))
        
        # Get author
        authors = rule.get("author", [])
        author = ", ".join(authors) if isinstance(authors, list) else authors
        
        return RuleModel(
            id=rule.get("rule_id", str(file_path.stem)),
            title=rule.get("name", file_path.stem),
            description=rule.get("description"),
            severity=severity,
            source_format=self.source_format,
            source_file=str(file_path),
            raw_content=content,
            query=query,
            query_language=query_language,
            mitre_tactics=mitre_tactics,
            mitre_techniques=mitre_techniques,
            mitre_mappings=mitre_mappings,
            data_sources=data_sources,
            author=author,
            references=rule.get("references", []) or [],
            status=status,
            tags=tags,
            created_date=created_date,
            modified_date=modified_date,
        )
    
    def _extract_mitre(self, threats: list) -> tuple[list[str], list[str], list[MitreMapping]]:
        """Extract MITRE ATT&CK information from Elastic threat array."""
        tactics = []
        techniques = []
        mappings = []
        
        for threat in threats:
            if not isinstance(threat, dict):
                continue
            
            # Check framework
            framework = threat.get("framework", "")
            if "MITRE" not in framework.upper() and "ATT&CK" not in framework.upper():
                continue
            
            # Extract tactic
            tactic_info = threat.get("tactic", {})
            tactic_name = tactic_info.get("name")
            if tactic_name and tactic_name not in tactics:
                tactics.append(tactic_name)
            
            # Extract techniques
            technique_list = threat.get("technique", [])
            for tech in technique_list:
                if not isinstance(tech, dict):
                    continue
                
                tech_id = tech.get("id")
                tech_name = tech.get("name")
                
                if tech_id:
                    if tech_id not in techniques:
                        techniques.append(tech_id)
                        mappings.append(MitreMapping(
                            technique_id=tech_id,
                            technique_name=tech_name,
                            tactic=tactic_name,
                            subtechnique="." in tech_id,
                        ))
                
                # Check for subtechniques
                subtechniques = tech.get("subtechnique", [])
                for subtech in subtechniques:
                    if not isinstance(subtech, dict):
                        continue
                    
                    subtech_id = subtech.get("id")
                    subtech_name = subtech.get("name")
                    
                    if subtech_id and subtech_id not in techniques:
                        techniques.append(subtech_id)
                        mappings.append(MitreMapping(
                            technique_id=subtech_id,
                            technique_name=subtech_name,
                            tactic=tactic_name,
                            subtechnique=True,
                        ))
        
        return tactics, techniques, mappings
    
    def _extract_data_sources(self, indices: list) -> list[DataSource]:
        """Extract data source information from index patterns."""
        data_sources = []
        
        for index in indices:
            # parse index pattern to extract product info
            # for eg: ogs-endpoint.events.process* -> product=endpoint, category=process
            parts = index.replace("*", "").split(".")
            
            product = None
            category = None
            
            if len(parts) >= 2:
                product = parts[1] if parts[0] == "logs" else parts[0]
            if len(parts) >= 4:
                category = parts[3]
            elif len(parts) >= 3:
                category = parts[2]
            
            data_sources.append(DataSource(
                category=category,
                product=product,
                service=index,
            ))
        
        return data_sources
    
    def _parse_date(self, date_str: Optional[str]) -> Optional[datetime]:
        """Parse date from Elastic format (YYYY/MM/DD)."""
        if not date_str:
            return None
        
        for fmt in ["%Y/%m/%d", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"]:
            try:
                return datetime.strptime(date_str, fmt)
            except ValueError:
                continue
        
        return None
