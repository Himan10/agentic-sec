"""Rule classification service - Atomic vs Composite detection.

This module provides AI-powered classification of detection rules into two categories:

1. **Atomic Rules**: Single indicator/event detection without correlation
   - Examples: IP blocklists, hash matching, single EventID
   - Lower on Pyramid of Pain, prone to false positives

2. **Composite Rules**: Multiple events correlated over time
   - Examples: Login → CreateUser → AttachPolicy sequences
   - Behavioral detection, higher precision

## LLM Integration

When heuristic confidence is below 0.8, the classifier uses an LLM for semantic
analysis. The LLM receives rule metadata (title, description, query, MITRE mappings) and
returns a structured classification with confidence score and reasoning.
```
"""
import json
import logging
import re
from enum import Enum
from typing import Optional
from dataclasses import dataclass

import google.generativeai as genai
from sqlalchemy.orm import Session

from ...db.repository import RuleRepository
from ...models.database import Rule

logger = logging.getLogger(__name__)


class RuleType(str, Enum):
    """Classification of detection rule types."""
    ATOMIC = "atomic"
    COMPOSITE = "composite"
    UNKNOWN = "unknown"


@dataclass
class ClassificationResult:
    """Result of rule classification."""
    rule_id: str
    rule_title: str
    classification: RuleType
    confidence: float  # 0.0 to 1.0
    reasoning: str
    indicators: list[str]  # What led to this classification


class RuleClassifier:
    """
    Classifies detection rules as Atomic or Composite.
    
    Atomic Rules:
    - Single indicator detection (IP, hash, domain, single event)
    - Lack environmental context
    - Point-in-time detection
    - Lower Pyramid of Pain (indicators, artifacts)
    
    Composite Rules:
    - Multiple events correlated
    - Time windowing / sequence detection
    - Tell a "story" of attack progression
    - Behavioral detection (TTPs)
    """
    
    # Patterns indicating atomic rules
    ATOMIC_PATTERNS = [
        # Single hash detection
        r'\b[a-fA-F0-9]{32}\b',  # MD5
        r'\b[a-fA-F0-9]{40}\b',  # SHA1
        r'\b[a-fA-F0-9]{64}\b',  # SHA256
        # IP address detection
        r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
        # Simple domain matching
        r'domain\s*[=:]\s*["\'][^"\']+["\']',
        # Single event type without correlation
        r'EventID\s*[=:]\s*\d+(?!\s*(?:AND|OR|and|or))',
    ]
    
    # Patterns indicating composite rules
    COMPOSITE_PATTERNS = [
        # Time-based correlation
        r'(?:timespan|within|window|span)\s*[=:]\s*\d+[smhd]',
        r'(?:maxspan|timeframe)\s*[=:]\s*\d+[smhd]',
        # Sequence detection
        r'sequence\s*(?:by|with)',
        r'\|\s*sequence',
        # Aggregation/correlation
        r'(?:count|sum|avg|min|max)\s*\(',
        r'(?:join|union|correlate)',
        r'(?:group\s+by|summarize)',
        # Multiple conditions with correlation
        r'(?:AND|and).*(?:AND|and)',
        # Chained operations
        r'\|\s*where.*\|\s*where',
    ]
    
    # Keywords for heuristic classification
    ATOMIC_KEYWORDS = [
        'hash', 'md5', 'sha1', 'sha256', 'ioc', 'indicator',
        'ip address', 'blocklist', 'blacklist', 'known malicious',
        'specific file', 'exact match', 'signature'
    ]
    
    COMPOSITE_KEYWORDS = [
        'followed by', 'then', 'sequence', 'chain', 'correlation',
        'within', 'timespan', 'window', 'multiple events',
        'after', 'before', 'lateral movement', 'progression',
        'behavior', 'pattern', 'tactic', 'campaign'
    ]
    
    def __init__(
        self,
        llm_endpoint: Optional[str] = None,
        llm_api_key: Optional[str] = None,
        llm_model: str = "gemini-1.5-flash",
        use_llm: bool = True,
    ):
        """
        Initialize the classifier.
        
        Args:
            llm_endpoint: LLM API endpoint URL
            llm_api_key: API key for LLM service
            llm_model: Model to use for classification
            use_llm: Whether to use LLM (falls back to heuristics if False)
        """
        self.llm_endpoint = llm_endpoint
        self.llm_api_key = llm_api_key
        self.llm_model = llm_model
        self.use_llm = use_llm and bool(llm_api_key)
        
        if self.use_llm:
            genai.configure(api_key=self.llm_api_key)
    
    def classify_rule(self, rule: Rule) -> ClassificationResult:
        """
        Classify a single rule as atomic or composite.
        
        Args:
            rule: Rule database model to classify
            
        Returns:
            ClassificationResult with classification and reasoning
        """
        # First try heuristic classification
        heuristic_result = self._classify_heuristic(rule)
        
        # If confidence is high enough or LLM not available, return heuristic
        if heuristic_result.confidence >= 0.8 or not self.use_llm:
            return heuristic_result
        
        # Use LLM for uncertain cases
        try:
            llm_result = self._classify_with_llm(rule)
            return llm_result
        except Exception as e:
            logger.warning(f"LLM classification failed for {rule.id}: {e}")
            return heuristic_result
    
    def _classify_heuristic(self, rule: Rule) -> ClassificationResult:
        """
        Classify rule using pattern matching heuristics.
        """
        query = rule.query or ""
        description = rule.description or ""
        title = rule.title or ""
        content = f"{title} {description} {query}".lower()
        
        atomic_score = 0.0
        composite_score = 0.0
        indicators = []
        
        for pattern in self.ATOMIC_PATTERNS:
            if re.search(pattern, query, re.IGNORECASE):
                atomic_score += 0.2
                indicators.append(f"Atomic pattern: {pattern[:30]}...")
        
        for pattern in self.COMPOSITE_PATTERNS:
            if re.search(pattern, query, re.IGNORECASE):
                composite_score += 0.25
                indicators.append(f"Composite pattern: {pattern[:30]}...")
        
        for keyword in self.ATOMIC_KEYWORDS:
            if keyword in content:
                atomic_score += 0.1
                indicators.append(f"Atomic keyword: {keyword}")
        
        for keyword in self.COMPOSITE_KEYWORDS:
            if keyword in content:
                composite_score += 0.15
                indicators.append(f"Composite keyword: {keyword}")
        
        query_lines = len(query.split('\n'))
        query_length = len(query)
        
        if query_lines <= 3 and query_length < 200:
            atomic_score += 0.15
            indicators.append("Simple query structure")
        elif query_lines > 5 or query_length > 500:
            composite_score += 0.15
            indicators.append("Complex query structure")
        
        if rule.mitre_techniques and len(rule.mitre_techniques) > 1:
            composite_score += 0.2
            indicators.append(f"Multiple techniques: {len(rule.mitre_techniques)}")
        
        if rule.query_language == "eql" and "sequence" in query.lower():
            composite_score += 0.4
            indicators.append("EQL sequence detection")
        
        total_score = atomic_score + composite_score
        if total_score == 0:
            return ClassificationResult(
                rule_id=rule.id,
                rule_title=rule.title,
                classification=RuleType.UNKNOWN,
                confidence=0.5,
                reasoning="Insufficient signals for classification",
                indicators=indicators,
            )
        
        if atomic_score > composite_score:
            confidence = min(atomic_score / (total_score + 0.1), 0.95)
            return ClassificationResult(
                rule_id=rule.id,
                rule_title=rule.title,
                classification=RuleType.ATOMIC,
                confidence=confidence,
                reasoning=f"Atomic signals ({atomic_score:.2f}) > Composite ({composite_score:.2f})",
                indicators=indicators,
            )
        else:
            confidence = min(composite_score / (total_score + 0.1), 0.95)
            return ClassificationResult(
                rule_id=rule.id,
                rule_title=rule.title,
                classification=RuleType.COMPOSITE,
                confidence=confidence,
                reasoning=f"Composite signals ({composite_score:.2f}) > Atomic ({atomic_score:.2f})",
                indicators=indicators,
            )
    
    def _classify_with_llm(self, rule: Rule) -> ClassificationResult:
        """
        Classify rule using LLM for semantic understanding.
        
        This method is called when heuristic classification has low confidence (<0.8).
        It sends the rule's metadata to the LLM and parses the structured response.
        
        LLM Prompt Structure:
        - System: Instructions for classification criteria
        - User: Rule title, description, query, MITRE mappings
        
        Expected Response Format:
        {
            "classification": "atomic" | "composite",
            "confidence": 0.0-1.0,
            "reasoning": "explanation"
        }
        """
        if not self.use_llm:
            raise ValueError("LLM client not configured")
        
        prompt = self._build_classification_prompt(rule)
        
        system_instruction = """You are a detection engineering expert. Classify security detection rules as either ATOMIC or COMPOSITE.

ATOMIC rules:
- Detect single indicators (hashes, IPs, domains, single events)
- Point-in-time detection without correlation
- Lack environmental context
- Example: Alert on specific IP address or file hash

COMPOSITE rules:
- Correlate multiple events over time
- Use time windowing or sequences
- Tell a "story" of attack progression
- Detect behaviors/TTPs rather than indicators
- Example: Alert when admin login → create user → attach admin policy within 5 minutes

Respond with JSON only:
{
  "classification": "atomic" or "composite",
  "confidence": 0.0 to 1.0,
  "reasoning": "Brief explanation"
}"""

        try:
            model = genai.GenerativeModel(
                model_name=self.llm_model,
                system_instruction=system_instruction
            )
            response = model.generate_content(
                prompt,
                generation_config=genai.types.GenerationConfig(
                    temperature=0.1,
                    max_output_tokens=300,
                    response_mime_type="application/json",
                )
            )
            content = response.text
        except Exception as e:
            logger.error(f"LLM API call failed for rule {rule.id}: {e}")
            raise RuntimeError(f"LLM connection failed: {str(e)}")
        
        # Parse JSON response
        try:
            parsed = json.loads(content)
            classification = RuleType(parsed["classification"].lower())
            confidence = float(parsed["confidence"])
            reasoning = parsed["reasoning"]
        except (json.JSONDecodeError, KeyError, ValueError):
            # Fallback parsing
            if "atomic" in content.lower():
                classification = RuleType.ATOMIC
            elif "composite" in content.lower():
                classification = RuleType.COMPOSITE
            else:
                classification = RuleType.UNKNOWN
            confidence = 0.7
            reasoning = content[:200]
        
        return ClassificationResult(
            rule_id=rule.id,
            rule_title=rule.title,
            classification=classification,
            confidence=confidence,
            reasoning=f"LLM: {reasoning}",
            indicators=["LLM classification"],
        )
    
    def _build_classification_prompt(self, rule: Rule) -> str:
        """Build prompt for LLM classification."""
        return f"""Classify this detection rule:

Title: {rule.title}
Description: {rule.description or 'N/A'}
Source Format: {rule.source_format}
Query Language: {rule.query_language or 'N/A'}
MITRE Techniques: {', '.join(rule.mitre_techniques or []) or 'N/A'}
MITRE Tactics: {', '.join(rule.mitre_tactics or []) or 'N/A'}

Detection Query:
```
{rule.query or 'N/A'}
```

Is this an ATOMIC rule (single indicator/event) or COMPOSITE rule (correlated events/behaviors)?"""


class ClassificationService:
    """Service for classifying rules in the database."""
    
    def __init__(
        self,
        db: Session,
        llm_endpoint: Optional[str] = None,
        llm_api_key: Optional[str] = None,
        llm_model: str = "gemini-1.5-flash",
    ):
        self.db = db
        self.repository = RuleRepository(db)
        self.classifier = RuleClassifier(
            llm_endpoint=llm_endpoint,
            llm_api_key=llm_api_key,
            llm_model=llm_model,
        )
    
    def classify_all_rules(self) -> dict:
        """
        Classify all rules in the database.
        
        Returns:
            Summary statistics and detailed results
        """
        rules = self.repository.get_rules(skip=0, limit=10000)
        
        results = {
            "total": len(rules),
            "atomic": [],
            "composite": [],
            "unknown": [],
            "summary": {
                "atomic_count": 0,
                "composite_count": 0,
                "unknown_count": 0,
                "average_confidence": 0.0,
            }
        }
        
        total_confidence = 0.0
        
        for rule in rules:
            classification = self.classifier.classify_rule(rule)
            
            result_item = {
                "rule_id": classification.rule_id,
                "title": classification.rule_title,
                "confidence": classification.confidence,
                "reasoning": classification.reasoning,
                "indicators": classification.indicators,
                "source_format": rule.source_format,
            }
            
            if classification.classification == RuleType.ATOMIC:
                results["atomic"].append(result_item)
                results["summary"]["atomic_count"] += 1
            elif classification.classification == RuleType.COMPOSITE:
                results["composite"].append(result_item)
                results["summary"]["composite_count"] += 1
            else:
                results["unknown"].append(result_item)
                results["summary"]["unknown_count"] += 1
            
            total_confidence += classification.confidence
        
        if results["total"] > 0:
            results["summary"]["average_confidence"] = total_confidence / results["total"]
        
        return results
    
    def classify_rule_by_id(self, rule_id: str) -> Optional[ClassificationResult]:
        """Classify a single rule by ID."""
        rule = self.repository.get_rule_by_id(rule_id)
        if not rule:
            return None
        return self.classifier.classify_rule(rule)
    
    def get_classification_summary(self) -> dict:
        """Get summary of rule classifications."""
        results = self.classify_all_rules()
        
        return {
            "total_rules": results["total"],
            "atomic": {
                "count": results["summary"]["atomic_count"],
                "percentage": (results["summary"]["atomic_count"] / results["total"] * 100) if results["total"] > 0 else 0,
                "rules": [r["rule_id"] for r in results["atomic"][:10]],  # Top 10
            },
            "composite": {
                "count": results["summary"]["composite_count"],
                "percentage": (results["summary"]["composite_count"] / results["total"] * 100) if results["total"] > 0 else 0,
                "rules": [r["rule_id"] for r in results["composite"][:10]],
            },
            "unknown": {
                "count": results["summary"]["unknown_count"],
                "percentage": (results["summary"]["unknown_count"] / results["total"] * 100) if results["total"] > 0 else 0,
            },
            "average_confidence": results["summary"]["average_confidence"],
        }
