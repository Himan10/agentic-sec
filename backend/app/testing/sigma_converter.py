"""Sigma Converter - Convert any rule format to Sigma using LLM.

This module provides LLM-powered conversion of detection rules from various
formats (KQL, EQL, Lucene) to Sigma YAML for unified testing.

## How It Works

1. **Sigma Rules**: Pass through directly (use raw_content)
2. **KQL/EQL/Lucene**: Send to LLM with structured prompt for conversion

## LLM Prompt Structure

The LLM receives:
- Rule title, description, ID
- Original query and query language
- MITRE mappings (tactics, techniques)
- Data sources (logsource inference)
- Severity and status

It returns a complete, valid Sigma YAML rule.
"""

import logging
import re
import time
from typing import Optional

import yaml
import google.generativeai as genai

from ..config import settings
from ..models.rule import RuleModel, SourceFormat
from .models import ConversionResult, ConversionStatus

logger = logging.getLogger(__name__)


class SigmaConverter:
    """Convert detection rules to Sigma format using LLM."""
    
    def __init__(
        self,
        llm_endpoint: Optional[str] = None,
        llm_api_key: Optional[str] = None,
        llm_model: Optional[str] = None,
    ):
        """
        Initialize the Sigma converter.
        
        Args:
            llm_endpoint: LLM API endpoint URL
            llm_api_key: API key for LLM service
            llm_model: Model to use for conversion
        """
        self.llm_endpoint = llm_endpoint or settings.LLM_ENDPOINT
        self.llm_api_key = llm_api_key or settings.LLM_API_KEY
        self.llm_model = llm_model or settings.LLM_MODEL
        self.use_llm = bool(self.llm_api_key)
        
        if self.use_llm:
            genai.configure(api_key=self.llm_api_key)
    
    def convert(self, rule: RuleModel) -> str:
        """
        Convert a rule to Sigma YAML format.
        
        Args:
            rule: The normalized rule to convert
            
        Returns:
            Sigma YAML string
            
        Raises:
            ValueError: If conversion fails
        """
        result = self.convert_with_result(rule)
        
        if result.status == ConversionStatus.FAILED:
            raise ValueError(f"Conversion failed: {result.error}")
        
        return result.sigma_yaml
    
    def convert_with_result(self, rule: RuleModel) -> ConversionResult:
        """
        Convert a rule and return detailed result.
        
        Args:
            rule: The normalized rule to convert
            
        Returns:
            ConversionResult with status and sigma_yaml
        """
        start_time = time.time()
        
        # Handle source_format - could be enum or string
        source_format = rule.source_format
        if hasattr(source_format, 'value'):
            source_format_str = source_format.value
        else:
            source_format_str = str(source_format)
        
        # Sigma rules: pass through directly
        if source_format_str == "sigma":
            return ConversionResult(
                rule_id=rule.id,
                status=ConversionStatus.PASSTHROUGH,
                sigma_yaml=rule.raw_content,
                source_format=source_format_str,
                conversion_time_ms=(time.time() - start_time) * 1000,
            )
        
        # Other formats: use LLM conversion
        if not self.use_llm:
            return ConversionResult(
                rule_id=rule.id,
                status=ConversionStatus.FAILED,
                error="LLM client not configured",
                source_format=source_format_str,
                conversion_time_ms=(time.time() - start_time) * 1000,
            )
        
        try:
            sigma_yaml = self._convert_with_llm(rule)
            
            # Validate the generated YAML
            self._validate_sigma_yaml(sigma_yaml)
            
            return ConversionResult(
                rule_id=rule.id,
                status=ConversionStatus.SUCCESS,
                sigma_yaml=sigma_yaml,
                source_format=source_format_str,
                conversion_time_ms=(time.time() - start_time) * 1000,
            )
            
        except Exception as e:
            logger.error(f"Failed to convert rule {rule.id}: {e}")
            return ConversionResult(
                rule_id=rule.id,
                status=ConversionStatus.FAILED,
                error=str(e),
                source_format=source_format_str,
                conversion_time_ms=(time.time() - start_time) * 1000,
            )
    
    def convert_batch(
        self, 
        rules: list[RuleModel],
        skip_on_error: bool = True,
    ) -> list[ConversionResult]:
        """
        Convert multiple rules to Sigma format.
        
        Args:
            rules: List of rules to convert
            skip_on_error: If True, continue on conversion errors
            
        Returns:
            List of ConversionResults
        """
        results = []
        
        for rule in rules:
            result = self.convert_with_result(rule)
            results.append(result)
            
            if not skip_on_error and result.status == ConversionStatus.FAILED:
                break
        
        return results
    
    def _convert_with_llm(self, rule: RuleModel) -> str:
        """Use LLM to convert rule to Sigma format."""
        model = genai.GenerativeModel(
            model_name=self.llm_model,
            system_instruction=self._system_prompt()
        )
        
        response = model.generate_content(
            self._build_prompt(rule),
            generation_config=genai.types.GenerationConfig(
                temperature=0.1,
                max_output_tokens=8192,
            )
        )
        
        sigma_yaml = response.text
        
        # Clean up markdown code blocks if present
        sigma_yaml = self._clean_yaml_response(sigma_yaml)
        
        return sigma_yaml
    
    def _system_prompt(self) -> str:
        """System prompt for LLM conversion."""
        return """You are a detection engineering expert specializing in Sigma rules with deep knowledge of KQL, EQL, Lucene, and SPL query languages.

Your task: Convert detection rules from various SIEM formats to valid, production-ready Sigma YAML format.

## Sigma Rule Structure

```yaml
title: Rule Title (concise, descriptive)
id: uuid-here (preserve original if provided)
status: experimental|test|stable
description: |
  Detailed description of what the rule detects,
  including attack context and potential impact.
author: Author Name
date: YYYY/MM/DD
modified: YYYY/MM/DD
references:
  - https://attack.mitre.org/techniques/TXXXX/
  - https://example.com/threat-report
logsource:
  category: process_creation|network_connection|file_event|registry_event|dns_query|image_load|pipe_created|driver_load
  product: windows|linux|macos|azure|aws|gcp
  service: sysmon|security|powershell|windefend|applocker
detection:
  selection:
    FieldName: value
    FieldName|contains: partial_value
    FieldName|startswith: prefix
    FieldName|endswith: suffix
    FieldName|re: regex_pattern
  filter_legitimate:
    FieldName: excluded_value
  condition: selection and not filter_legitimate
falsepositives:
  - Legitimate admin activity
  - Specific application behavior
level: informational|low|medium|high|critical
tags:
  - attack.tactic_name
  - attack.t1234.001
```

## Field Modifiers (CRITICAL for accurate conversion)

| Modifier | Usage | Example |
|----------|-------|--------|
| `|contains` | Substring match | `CommandLine|contains: '-enc'` |
| `|contains|all` | ALL substrings must match | `CommandLine|contains|all: ['-enc', 'powershell']` |
| `|startswith` | Prefix match | `Image|startswith: 'C:\\Windows\\'` |
| `|endswith` | Suffix match | `Image|endswith: '\\powershell.exe'` |
| `|re` | Regex pattern | `CommandLine|re: '.*-e(nc)?\\s+[A-Za-z0-9+/=]+'` |
| `|cidr` | IP range match | `DestinationIp|cidr: '10.0.0.0/8'` |
| `|base64` | Base64 decode first | `CommandLine|base64|contains: 'malware'` |
| `|base64offset` | Base64 with offset | Used for obfuscated strings |
| `|windash` | Match -/-- variations | `CommandLine|windash|contains: 'encoded'` |
| `|wide` | UTF-16 LE encoding | For memory/binary analysis |
| `|all` | All list items must match | Use with arrays |

## Query Language Conversion Guide

### KQL (Kusto) → Sigma
| KQL Operator | Sigma Equivalent |
|--------------|------------------|
| `has` | `|contains` |
| `has_any` | List with OR (default) |
| `has_all` | `|contains|all` |
| `startswith` | `|startswith` |
| `endswith` | `|endswith` |
| `matches regex` | `|re` |
| `==` | Direct value match |
| `!=` | Filter/exclusion |
| `in~` | Case-insensitive list |
| `contains` | `|contains` |
| `!contains` | Filter with `|contains` |
| `isnotempty()` | Field exists check |
| `where ... and ...` | Multiple selections or `condition: sel1 and sel2` |
| `where ... or ...` | List values or `condition: sel1 or sel2` |
| `project` | Ignore (display only) |
| `extend` | May indicate computed field |

### EQL (Elastic) → Sigma
| EQL Construct | Sigma Equivalent |
|---------------|------------------|
| `process where ...` | `logsource.category: process_creation` |
| `file where ...` | `logsource.category: file_event` |
| `network where ...` | `logsource.category: network_connection` |
| `registry where ...` | `logsource.category: registry_event` |
| `process.name == "x"` | `Image|endswith: '\\x'` |
| `process.command_line : "*x*"` | `CommandLine|contains: 'x'` |
| `process.args : "x"` | `CommandLine|contains: 'x'` |
| `wildcard(field, "*pat*")` | `Field|contains: 'pat'` |
| `match(field, "regex")` | `Field|re: 'regex'` |
| `stringContains` | `|contains` |
| `length(x) > 100` | Consider `|re` with `.{100,}` |
| `sequence by ...` | Multi-rule correlation (note in description) |
| `descendant of` | Parent-child process (note limitation) |

### Lucene/Elasticsearch → Sigma
| Lucene Syntax | Sigma Equivalent |
|---------------|------------------|
| `field:value` | `Field: value` |
| `field:*value*` | `Field|contains: value` |
| `field:value*` | `Field|startswith: value` |
| `field:*value` | `Field|endswith: value` |
| `field:/regex/` | `Field|re: regex` |
| `field:(A OR B)` | `Field: [A, B]` |
| `field:(A AND B)` | `Field|contains|all: [A, B]` |
| `NOT field:value` | Filter exclusion |
| `-field:value` | Filter exclusion |
| `_exists_:field` | Field presence check |

### SPL (Splunk) → Sigma
| SPL Construct | Sigma Equivalent |
|---------------|------------------|
| `index=... sourcetype=...` | `logsource` definition |
| `field=value` | Direct match |
| `field="*value*"` | `|contains` |
| `field IN (a,b,c)` | `Field: [a, b, c]` |
| `| where match(field, "regex")` | `|re` |
| `| search field!=value` | Filter exclusion |
| `| stats`, `| table` | Ignore (aggregation/display) |

## Common Field Mappings

### Windows Process Events
| Source Field | Sigma Field |
|--------------|-------------|
| `process.executable`, `ProcessName`, `Image` | `Image` |
| `process.command_line`, `CommandLine`, `ProcessCommandLine` | `CommandLine` |
| `process.parent.executable`, `ParentImage` | `ParentImage` |
| `process.parent.command_line`, `ParentCommandLine` | `ParentCommandLine` |
| `process.pid`, `ProcessId` | `ProcessId` |
| `process.parent.pid`, `ParentProcessId` | `ParentProcessId` |
| `user.name`, `UserName`, `SubjectUserName` | `User` |
| `process.hash.sha256`, `Hashes` | `Hashes` |
| `file.path`, `TargetFilename` | `TargetFilename` |
| `source.ip`, `SourceAddress` | `SourceIp` |
| `destination.ip`, `DestinationAddress` | `DestinationIp` |
| `destination.port`, `DestinationPort` | `DestinationPort` |
| `registry.path`, `TargetObject` | `TargetObject` |
| `registry.value`, `Details` | `Details` |
| `dns.question.name`, `QueryName` | `QueryName` |

## Logsource Categories (Detailed)

| Category | Use When | Example Event Sources |
|----------|----------|----------------------|
| `process_creation` | Process start/spawn | Sysmon 1, Security 4688 |
| `process_termination` | Process exit | Sysmon 5 |
| `network_connection` | TCP/UDP connections | Sysmon 3, Zeek |
| `firewall` | FW allow/block | Windows Firewall |
| `dns_query` | DNS lookups | Sysmon 22, DNS logs |
| `file_event` | File create/modify | Sysmon 11, 23 |
| `file_delete` | File deletion | Sysmon 23, 26 |
| `file_access` | File read | Audit logs |
| `file_rename` | File rename | Sysmon 11 |
| `registry_event` | Registry changes | Sysmon 12, 13, 14 |
| `registry_set` | Registry value set | Sysmon 13 |
| `registry_add` | Registry key create | Sysmon 12 |
| `registry_delete` | Registry delete | Sysmon 12 |
| `image_load` | DLL/module loads | Sysmon 7 |
| `driver_load` | Driver loads | Sysmon 6 |
| `pipe_created` | Named pipe creation | Sysmon 17, 18 |
| `ps_script` | PowerShell scripts | PowerShell 4104 |
| `ps_module` | PowerShell modules | PowerShell 4103 |
| `wmi_event` | WMI activity | Sysmon 19, 20, 21 |
| `sysmon_error` | Sysmon errors | Sysmon 255 |
| `create_remote_thread` | Thread injection | Sysmon 8 |
| `raw_access_thread` | Raw disk access | Sysmon 9 |
| `process_access` | Process memory access | Sysmon 10 |
| `create_stream_hash` | ADS creation | Sysmon 15 |
| `clipboard_capture` | Clipboard access | Sysmon 24 |

## Detection Logic Best Practices

1. **Preserve Logic Exactly**: The converted Sigma rule must detect the same things as the original
2. **Use Named Selections**: `selection_process`, `selection_cmdline`, `filter_legitimate`
3. **Logical Grouping**: Group related conditions in named selections
4. **Avoid Over-Matching**: Be specific to reduce false positives
5. **Escape Backslashes**: Use `\\\\` for literal backslash in paths
6. **Case Sensitivity**: Sigma is case-insensitive by default
7. **Wildcards in Paths**: Use `|endswith` for executable names: `Image|endswith: '\\cmd.exe'`
8. **Multiple Values**: Use YAML lists for OR logic: `Image|endswith: ['\\cmd.exe', '\\powershell.exe']`
9. **AND Within Selection**: Multiple fields in same selection = AND
10. **Complex Conditions**: Use condition field: `selection1 and (selection2 or selection3) and not filter`

## Output Requirements

1. Output ONLY valid Sigma YAML - no explanations, no markdown
2. Ensure proper YAML indentation (2 spaces)
3. Quote strings with special characters
4. Use block scalar `|` for multi-line descriptions
5. Include all relevant metadata from source rule
6. Add appropriate false positives based on detection logic
7. Map severity correctly: critical→critical, high→high, medium→medium, low→low, info→informational
"""

    def _build_prompt(self, rule: RuleModel) -> str:
        """Build the conversion prompt for a rule."""
        
        # Handle query_language - could be enum or string
        query_language = rule.query_language
        if hasattr(query_language, 'value'):
            query_language_str = query_language.value
        else:
            query_language_str = str(query_language) if query_language else "unknown"
        
        # Handle source_format
        source_format = rule.source_format
        if hasattr(source_format, 'value'):
            source_format_str = source_format.value
        else:
            source_format_str = str(source_format)
        
        # Handle severity
        severity = rule.severity
        if hasattr(severity, 'value'):
            severity_str = severity.value
        else:
            severity_str = str(severity) if severity else "medium"
        
        # Handle status
        status = rule.status
        if hasattr(status, 'value'):
            status_str = status.value
        else:
            status_str = str(status) if status else "experimental"
        
        # Build data sources string
        data_sources_str = "N/A"
        if rule.data_sources:
            ds_list = []
            for ds in rule.data_sources:
                parts = [p for p in [ds.product, ds.category, ds.service] if p]
                ds_list.append("/".join(parts) if parts else "unknown")
            data_sources_str = ", ".join(ds_list)
        
        # Build MITRE tags
        mitre_tags = []
        if rule.mitre_tactics:
            for tactic in rule.mitre_tactics:
                mitre_tags.append(f"attack.{tactic.lower().replace(' ', '_')}")
        if rule.mitre_techniques:
            for tech in rule.mitre_techniques:
                mitre_tags.append(f"attack.{tech.lower()}")
        mitre_tags_str = ', '.join(mitre_tags) if mitre_tags else 'N/A'
        
        return f"""Convert this {source_format_str.upper()} detection rule to Sigma format.

## RULE METADATA

| Field | Value |
|-------|-------|
| Title | {rule.title} |
| ID | {rule.id} |
| Author | {rule.author or 'Unknown'} |
| Status | {status_str} |
| Severity | {severity_str} |

## DESCRIPTION

{rule.description or 'No description provided'}

## ORIGINAL QUERY

**Query Language**: {query_language_str.upper()}
**Source Format**: {source_format_str.upper()}

```{query_language_str}
{rule.query or 'No query available'}
```

## CONVERSION INSTRUCTIONS

1. Analyze the query syntax and identify:
   - Target fields and their values
   - Logical operators (AND, OR, NOT)
   - Wildcards and pattern matching
   - Negations and exclusions

2. Map to appropriate Sigma logsource based on:
   - Data sources: {data_sources_str}
   - Query context (process, network, file, registry, etc.)

3. Convert operators using the reference guide:
   - Wildcards (*value*) → |contains
   - Prefix match (value*) → |startswith  
   - Suffix match (*value) → |endswith
   - Regex patterns → |re
   - List membership → YAML array

4. Structure detection logic:
   - Group related conditions into named selections
   - Create filter sections for exclusions/negations
   - Build condition string combining selections

## MITRE ATT&CK MAPPING

- **Tactics**: {', '.join(rule.mitre_tactics) if rule.mitre_tactics else 'N/A'}
- **Techniques**: {', '.join(rule.mitre_techniques) if rule.mitre_techniques else 'N/A'}
- **Suggested Tags**: {mitre_tags_str}

## DATA SOURCES

{data_sources_str}

## REFERENCES

{chr(10).join(['- ' + ref for ref in rule.references]) if rule.references else 'N/A'}

---

Now generate the complete, valid Sigma YAML rule:"""

    def _clean_yaml_response(self, response: str) -> str:
        """Clean up LLM response to extract valid YAML."""
        response = response.strip()
        
        # Remove markdown code blocks
        if response.startswith("```yaml"):
            response = response[7:]
        elif response.startswith("```yml"):
            response = response[6:]
        elif response.startswith("```"):
            response = response[3:]
        
        if response.endswith("```"):
            response = response[:-3]
        
        return response.strip()
    
    def _validate_sigma_yaml(self, sigma_yaml: str) -> None:
        """
        Validate that the generated YAML is valid Sigma format.
        
        Raises:
            ValueError: If YAML is invalid or missing required fields
        """
        try:
            data = yaml.safe_load(sigma_yaml)
        except yaml.YAMLError as e:
            raise ValueError(f"Invalid YAML syntax: {e}")
        
        if not isinstance(data, dict):
            raise ValueError("Sigma rule must be a YAML dictionary")
        
        # Check required fields
        required_fields = ["title", "logsource", "detection"]
        missing = [f for f in required_fields if f not in data]
        if missing:
            raise ValueError(f"Missing required Sigma fields: {missing}")
        
        # Check detection has condition
        detection = data.get("detection", {})
        if "condition" not in detection:
            raise ValueError("Detection block must have a 'condition' field")
