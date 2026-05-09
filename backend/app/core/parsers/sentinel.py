"""Sentinel KQL rule parser."""
import re
from pathlib import Path
from typing import Optional

import yaml

from .base import BaseParser
from ...models.rule import (
    RuleModel, SourceFormat, QueryLanguage, Severity, RuleStatus,
    MitreMapping, DataSource
)


class SentinelParser(BaseParser):
    """Parser for Microsoft Sentinel KQL rules (YAML format)."""
    
    # MITRE technique pattern
    TECHNIQUE_PATTERN = re.compile(r"T(\d{4})(?:\.(\d{3}))?", re.IGNORECASE)
    
    # Severity mapping
    SEVERITY_MAP = {
        "informational": Severity.INFORMATIONAL,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
    }
    
    # Tactic name normalization
    TACTIC_MAP = {
        "reconnaissance": "Reconnaissance",
        "resourcedevelopment": "Resource Development",
        "initialaccess": "Initial Access",
        "execution": "Execution",
        "persistence": "Persistence",
        "privilegeescalation": "Privilege Escalation",
        "defenseevasion": "Defense Evasion",
        "credentialaccess": "Credential Access",
        "discovery": "Discovery",
        "lateralmovement": "Lateral Movement",
        "collection": "Collection",
        "commandandcontrol": "Command and Control",
        "exfiltration": "Exfiltration",
        "impact": "Impact",
    }
    
    @property
    def source_format(self) -> SourceFormat:
        return SourceFormat.SENTINEL
    
    @property
    def supported_extensions(self) -> list[str]:
        return [".yml", ".yaml"]
    
    def can_parse(self, file_path: Path) -> bool:
        """Check if file is a Sentinel KQL rule."""
        if file_path.suffix.lower() not in self.supported_extensions:
            return False
        
        try:
            content = self.read_file(file_path)
            data = yaml.safe_load(content)
            
            # sentinel rules have 'query' and 'tactics' keys (not logsource/detection like sigma)
            return (
                isinstance(data, dict) and 
                "query" in data and 
                ("tactics" in data or "relevantTechniques" in data)
            )
        except Exception:
            return False
    
    def parse(self, file_path: Path) -> Optional[RuleModel]:
        """Parse a Sentinel KQL rule file."""
        content = self.read_file(file_path)
        data = yaml.safe_load(content)
        
        if not isinstance(data, dict):
            raise ValueError(f"Invalid Sentinel rule: {file_path}")
        
        # extract MITRE information
        mitre_tactics, mitre_techniques, mitre_mappings = self._extract_mitre(data)
        
        # extract data sources from requiredDataConnectors
        data_sources = self._extract_data_sources(data.get("requiredDataConnectors", []))
        
        # get severity
        severity_str = data.get("severity", "Medium").lower()
        severity = self.SEVERITY_MAP.get(severity_str, Severity.MEDIUM)
        
        # get status
        status_str = data.get("status", "Available").lower()
        if status_str == "available":
            status = RuleStatus.STABLE
        else:
            status = RuleStatus.TEST
        
        # Extract tags from kind and other fields
        tags = []
        if data.get("kind"):
            tags.append(data["kind"])
        
        return RuleModel(
            id=data.get("id", str(file_path.stem)),
            title=data.get("name", file_path.stem),
            description=data.get("description"),
            severity=severity,
            source_format=self.source_format,
            source_file=str(file_path),
            raw_content=content,
            query=data.get("query"),
            query_language=QueryLanguage.KQL,
            mitre_tactics=mitre_tactics,
            mitre_techniques=mitre_techniques,
            mitre_mappings=mitre_mappings,
            data_sources=data_sources,
            author=None,  # Sentinel rules typically don't have author field
            references=[],
            status=status,
            tags=tags,
            created_date=None,
            modified_date=None,
        )
    
    def _extract_mitre(self, data: dict) -> tuple[list[str], list[str], list[MitreMapping]]:
        """Extract MITRE ATT&CK information from Sentinel rule."""
        tactics = []
        techniques = []
        mappings = []
        
        # extract tactics
        raw_tactics = data.get("tactics", []) or []
        for tactic in raw_tactics:
            # normalize tactic name
            tactic_key = tactic.lower().replace(" ", "").replace("_", "")
            tactic_name = self.TACTIC_MAP.get(tactic_key, tactic)
            if tactic_name not in tactics:
                tactics.append(tactic_name)
        
        # extract techniques
        raw_techniques = data.get("relevantTechniques", []) or []
        for tech in raw_techniques:
            tech_match = self.TECHNIQUE_PATTERN.match(tech)
            if tech_match:
                tech_id = f"T{tech_match.group(1)}"
                subtechnique = False
                if tech_match.group(2):
                    tech_id += f".{tech_match.group(2)}"
                    subtechnique = True
                
                if tech_id not in techniques:
                    techniques.append(tech_id)
                    mappings.append(MitreMapping(
                        technique_id=tech_id,
                        subtechnique=subtechnique,
                    ))
        
        return tactics, techniques, mappings
    
    def _extract_data_sources(self, connectors: list) -> list[DataSource]:
        """Extract data source information from requiredDataConnectors."""
        data_sources = []
        
        for connector in connectors:
            if isinstance(connector, dict):
                connector_id = connector.get("connectorId", "")
                data_types = connector.get("dataTypes", [])
                
                for dt in data_types:
                    data_sources.append(DataSource(
                        category=dt if isinstance(dt, str) else None,
                        product=connector_id,
                        service=None,
                    ))
        
        return data_sources
