"""Sigma rule parser."""
import re
from datetime import datetime
from pathlib import Path
from typing import Optional

import yaml

from .base import BaseParser
from ...models.rule import (
    RuleModel, SourceFormat, QueryLanguage, Severity, RuleStatus,
    MitreMapping, DataSource
)


class SigmaParser(BaseParser):
    """Parser for Sigma detection rules (YAML format)."""
    
    # MITRE ATT&CK tag pattern: attack.t1059.001 or attack.execution
    MITRE_TECHNIQUE_PATTERN = re.compile(r"attack\.t(\d{4})(?:\.(\d{3}))?", re.IGNORECASE)
    MITRE_TACTIC_PATTERN = re.compile(r"attack\.([a-z_]+)", re.IGNORECASE)
    
    # Map Sigma tactics to MITRE tactic names
    TACTIC_MAP = {
        "reconnaissance": "Reconnaissance",
        "resource_development": "Resource Development",
        "initial_access": "Initial Access",
        "execution": "Execution",
        "persistence": "Persistence",
        "privilege_escalation": "Privilege Escalation",
        "defense_evasion": "Defense Evasion",
        "credential_access": "Credential Access",
        "discovery": "Discovery",
        "lateral_movement": "Lateral Movement",
        "collection": "Collection",
        "command_and_control": "Command and Control",
        "exfiltration": "Exfiltration",
        "impact": "Impact",
    }
    
    # severity mapping
    SEVERITY_MAP = {
        "informational": Severity.INFORMATIONAL,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
    }
    
    # status mapping
    STATUS_MAP = {
        "stable": RuleStatus.STABLE,
        "test": RuleStatus.TEST,
        "experimental": RuleStatus.EXPERIMENTAL,
        "deprecated": RuleStatus.DEPRECATED,
        "unsupported": RuleStatus.DEPRECATED,
    }
    
    @property
    def source_format(self) -> SourceFormat:
        return SourceFormat.SIGMA
    
    @property
    def supported_extensions(self) -> list[str]:
        return [".yml", ".yaml"]
    
    def can_parse(self, file_path: Path) -> bool:
        """Check if file is a Sigma rule."""
        if file_path.suffix.lower() not in self.supported_extensions:
            return False
        
        try:
            content = self.read_file(file_path)
            data = yaml.safe_load(content)
            
            # sigma rules have 'logsource' and 'detection' keys
            return isinstance(data, dict) and "logsource" in data and "detection" in data
        except Exception:
            return False
    
    def parse(self, file_path: Path) -> Optional[RuleModel]:
        """Parse a Sigma rule file."""
        content = self.read_file(file_path)
        data = yaml.safe_load(content)
        
        if not isinstance(data, dict):
            raise ValueError(f"Invalid Sigma rule: {file_path}")
        
        # extract MITRE information from tags
        tags = data.get("tags", []) or []
        mitre_tactics, mitre_techniques, mitre_mappings = self._extract_mitre(tags)
        
        logsource = data.get("logsource", {})
        data_sources = self._extract_data_sources(logsource)
        
        # convert detection to string for storage
        detection = data.get("detection", {})
        query = yaml.dump(detection, default_flow_style=False) if detection else None
        
        created_date = self._parse_date(data.get("date"))
        modified_date = self._parse_date(data.get("modified"))
        
        level = data.get("level", "medium").lower()
        severity = self.SEVERITY_MAP.get(level, Severity.MEDIUM)
    
        status_str = data.get("status", "test").lower()
        status = self.STATUS_MAP.get(status_str, RuleStatus.TEST)
        
        # filter out MITRE tags from general tags
        general_tags = [t for t in tags if not t.startswith("attack.")]
        
        return RuleModel(
            id=data.get("id", str(file_path.stem)),
            title=data.get("title", file_path.stem),
            description=data.get("description"),
            severity=severity,
            source_format=self.source_format,
            source_file=str(file_path),
            raw_content=content,
            query=query,
            query_language=QueryLanguage.SIGMA,
            mitre_tactics=mitre_tactics,
            mitre_techniques=mitre_techniques,
            mitre_mappings=mitre_mappings,
            data_sources=data_sources,
            author=data.get("author"),
            references=data.get("references", []) or [],
            status=status,
            tags=general_tags,
            created_date=created_date,
            modified_date=modified_date,
        )
    
    def _extract_mitre(self, tags: list[str]) -> tuple[list[str], list[str], list[MitreMapping]]:
        """Extract MITRE ATT&CK information from Sigma tags."""
        tactics = []
        techniques = []
        mappings = []
        
        for tag in tags:
            tag_lower = tag.lower()
            
            # check for technique (e.g., attack.t1059.001)
            tech_match = self.MITRE_TECHNIQUE_PATTERN.match(tag_lower)
            if tech_match:
                tech_id = f"T{tech_match.group(1)}"
                if tech_match.group(2):
                    tech_id += f".{tech_match.group(2)}"
                    subtechnique = True
                else:
                    subtechnique = False
                
                if tech_id not in techniques:
                    techniques.append(tech_id)
                    mappings.append(MitreMapping(
                        technique_id=tech_id,
                        subtechnique=subtechnique,
                    ))
                continue
            
            # check for tactic (e.g., attack.execution)
            tactic_match = self.MITRE_TACTIC_PATTERN.match(tag_lower)
            if tactic_match:
                tactic_key = tactic_match.group(1).replace("-", "_")
                tactic_name = self.TACTIC_MAP.get(tactic_key)
                if tactic_name and tactic_name not in tactics:
                    tactics.append(tactic_name)
        
        return tactics, techniques, mappings
    
    def _extract_data_sources(self, logsource: dict) -> list[DataSource]:
        """Extract data source information from logsource."""
        if not logsource:
            return []
        
        return [DataSource(
            category=logsource.get("category"),
            product=logsource.get("product"),
            service=logsource.get("service"),
        )]
    
    def _parse_date(self, date_value) -> Optional[datetime]:
        """Parse date from various formats."""
        if not date_value:
            return None
        
        if isinstance(date_value, datetime):
            return date_value
        
        if isinstance(date_value, str):
            # Try common formats
            for fmt in ["%Y-%m-%d", "%Y/%m/%d", "%d/%m/%Y", "%Y-%m-%dT%H:%M:%S"]:
                try:
                    return datetime.strptime(date_value, fmt)
                except ValueError:
                    continue
        
        return None
