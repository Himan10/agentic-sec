"""Duplicate and overlap detection service.

This module identifies duplicate and overlapping detection rules to help
optimize rule catalogs and reduce false positives.

## Overlap Types

| Type | Description | Similarity |
|------|-------------|------------|
| `exact_duplicate` | Identical normalized query | 100% |
| `near_duplicate` | Very similar query text | >85% |
| `functional_overlap` | Same MITRE + similar logic | High combined |
| `mitre_overlap` | Same techniques, different format | MITRE match |
| `partial_overlap` | Some detection coverage overlap | >40% combined |
"""
import json
import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from collections import defaultdict

import google.generativeai as genai
from sqlalchemy.orm import Session

from ...db.repository import RuleRepository
from ...models.database import Rule

logger = logging.getLogger(__name__)


class OverlapType(str, Enum):
    """Type of rule overlap/similarity."""
    EXACT_DUPLICATE = "exact_duplicate"      # Same query, different ID
    NEAR_DUPLICATE = "near_duplicate"        # Very similar query (>90%)
    FUNCTIONAL_OVERLAP = "functional_overlap" # Same MITRE technique, similar logic
    MITRE_OVERLAP = "mitre_overlap"          # Same techniques across formats
    PARTIAL_OVERLAP = "partial_overlap"      # Some detection overlap

@dataclass
class RuleSimilarity:
    """Similarity between two rules."""
    rule1_id: str
    rule1_title: str
    rule2_id: str
    rule2_title: str
    overlap_type: OverlapType
    similarity_score: float  # 0.0 to 1.0
    shared_elements: dict = field(default_factory=dict)
    reasoning: str = ""


@dataclass
class DuplicateGroup:
    """A group of duplicate/similar rules."""
    group_id: int
    overlap_type: OverlapType
    rules: list[dict]
    similarity_score: float
    recommendation: str


class DuplicateDetector:
    """
    Detects duplicate and overlapping detection rules.
    
    Detection Methods:
    1. Exact Query Match - Same query text
    2. Normalized Query Match - Same query after normalization
    3. MITRE Overlap - Same techniques detected
    4. Semantic Similarity - LLM-based similarity scoring
    """
    
    def __init__(
        self,
        llm_endpoint: Optional[str] = None,
        llm_api_key: Optional[str] = None,
        llm_model: str = "gpt-4o-mini",
    ):
        self.llm_endpoint = llm_endpoint
        self.llm_api_key = llm_api_key
        self.llm_model = llm_model
        self.use_llm = bool(llm_api_key)
        
        if self.use_llm:
            genai.configure(api_key=self.llm_api_key)
    
    def normalize_query(self, query: str) -> str:
        """
        Normalize a query for comparison.
        
        - Remove comments
        - Lowercase
        - Remove extra whitespace
        - Sort conditions alphabetically
        """
        if not query:
            return ""
        
        query = re.sub(r'#.*$', '', query, flags=re.MULTILINE)
        query = re.sub(r'//.*$', '', query, flags=re.MULTILINE)
        query = re.sub(r'/\*.*?\*/', '', query, flags=re.DOTALL)
        
        query = query.lower().strip()
        
        query = re.sub(r'\s+', ' ', query)
        
        query = re.sub(r'["\'][^"\']+["\']', '""', query)
        
        return query
    
    def calculate_text_similarity(self, text1: str, text2: str) -> float:
        """
        Calculate Jaccard similarity between two texts.
        """
        if not text1 or not text2:
            return 0.0
        
        # Tokenize
        tokens1 = set(re.findall(r'\w+', text1.lower()))
        tokens2 = set(re.findall(r'\w+', text2.lower()))
        
        if not tokens1 or not tokens2:
            return 0.0
        
        intersection = tokens1 & tokens2
        union = tokens1 | tokens2
        
        return len(intersection) / len(union)
    
    def calculate_mitre_overlap(self, rule1: Rule, rule2: Rule) -> tuple[float, dict]:
        """
        Calculate MITRE ATT&CK overlap between rules.
        
        Returns:
            Tuple of (overlap_score, shared_elements)
        """
        techniques1 = set(rule1.mitre_techniques or [])
        techniques2 = set(rule2.mitre_techniques or [])
        
        tactics1 = set(rule1.mitre_tactics or [])
        tactics2 = set(rule2.mitre_tactics or [])
        
        shared_techniques = techniques1 & techniques2
        shared_tactics = tactics1 & tactics2
        
        # Calculate overlap scores
        tech_overlap = 0.0
        if techniques1 or techniques2:
            tech_overlap = len(shared_techniques) / len(techniques1 | techniques2)
        
        tactic_overlap = 0.0
        if tactics1 or tactics2:
            tactic_overlap = len(shared_tactics) / len(tactics1 | tactics2)
        
        # Combined score (techniques weighted more)
        overall_score = (tech_overlap * 0.7) + (tactic_overlap * 0.3)
        
        shared_elements = {
            "techniques": list(shared_techniques),
            "tactics": list(shared_tactics),
        }
        
        return overall_score, shared_elements
    
    def find_duplicates(self, rules: list[Rule]) -> list[DuplicateGroup]:
        """
        Find all duplicate and overlapping rules.
        
        Returns:
            List of DuplicateGroups
        """
        groups: list[DuplicateGroup] = []
        processed_pairs = set()
        group_id = 0
        
        query_index: dict[str, list[Rule]] = defaultdict(list)
        for rule in rules:
            normalized = self.normalize_query(rule.query or "")
            if normalized:
                query_index[normalized].append(rule)
        
        # Find exact duplicates (same normalized query)
        for normalized_query, matching_rules in query_index.items():
            if len(matching_rules) > 1:
                group_id += 1
                groups.append(DuplicateGroup(
                    group_id=group_id,
                    overlap_type=OverlapType.EXACT_DUPLICATE,
                    rules=[{
                        "id": r.id,
                        "title": r.title,
                        "source_format": r.source_format,
                    } for r in matching_rules],
                    similarity_score=1.0,
                    recommendation="These rules have identical detection logic. Consider keeping only one or consolidating.",
                ))
                # Mark as processed
                for r in matching_rules:
                    for r2 in matching_rules:
                        if r.id != r2.id:
                            processed_pairs.add((min(r.id, r2.id), max(r.id, r2.id)))
        
        # Find near-duplicates and overlaps
        for i, rule1 in enumerate(rules):
            for j, rule2 in enumerate(rules[i+1:], i+1):
                pair_key = (min(rule1.id, rule2.id), max(rule1.id, rule2.id))
                if pair_key in processed_pairs:
                    continue
                
                # Calculate similarities
                query_similarity = self.calculate_text_similarity(
                    self.normalize_query(rule1.query or ""),
                    self.normalize_query(rule2.query or "")
                )
                
                mitre_overlap, shared_mitre = self.calculate_mitre_overlap(rule1, rule2)
                
                title_similarity = self.calculate_text_similarity(rule1.title, rule2.title)
                
                # Determine overlap type
                combined_score = (query_similarity * 0.5) + (mitre_overlap * 0.3) + (title_similarity * 0.2)
                
                if query_similarity > 0.85:
                    overlap_type = OverlapType.NEAR_DUPLICATE
                    recommendation = "Very similar detection logic. Review for potential consolidation."
                elif query_similarity > 0.5 and mitre_overlap > 0.5:
                    overlap_type = OverlapType.FUNCTIONAL_OVERLAP
                    recommendation = "Similar functionality. May provide redundant coverage."
                elif mitre_overlap > 0.8:
                    overlap_type = OverlapType.MITRE_OVERLAP
                    recommendation = "Detect same MITRE techniques. Could be intentional cross-format coverage."
                elif combined_score > 0.4:
                    overlap_type = OverlapType.PARTIAL_OVERLAP
                    recommendation = "Some detection overlap. Review for coverage optimization."
                else:
                    continue  # No significant overlap
                
                group_id += 1
                groups.append(DuplicateGroup(
                    group_id=group_id,
                    overlap_type=overlap_type,
                    rules=[
                        {
                            "id": rule1.id,
                            "title": rule1.title,
                            "source_format": rule1.source_format,
                        },
                        {
                            "id": rule2.id,
                            "title": rule2.title,
                            "source_format": rule2.source_format,
                        }
                    ],
                    similarity_score=combined_score,
                    recommendation=recommendation,
                ))
                processed_pairs.add(pair_key)
        
        # Sort by similarity score (highest first)
        groups.sort(key=lambda g: g.similarity_score, reverse=True)
        
        return groups
    
    def compare_rules_with_llm(self, rule1: Rule, rule2: Rule) -> Optional[RuleSimilarity]:
        """        
        This method provides deep semantic analysis of rule pairs when
        heuristic methods are insufficient. It's useful for:
        
        - Comparing rules across different query languages
        - Understanding functional equivalence despite syntax differences
        - Identifying subtle overlaps in detection logic
        
        Expected Response Format:
        {
            "overlap_type": "exact_duplicate" | ... | "none",
            "similarity_score": 0.0-1.0,
            "reasoning": "explanation",
            "shared_elements": ["list of shared elements"]
        }
                
        Returns:
            RuleSimilarity if overlap found, None otherwise
        """
        if not self.use_llm:
            raise ValueError("LLM client not configured")
        
        prompt = f"""Compare these two detection rules and determine if they have overlapping functionality:

Rule 1:
- Title: {rule1.title}
- Description: {rule1.description or 'N/A'}
- Query: {rule1.query or 'N/A'}
- MITRE Techniques: {', '.join(rule1.mitre_techniques or [])}

Rule 2:
- Title: {rule2.title}
- Description: {rule2.description or 'N/A'}
- Query: {rule2.query or 'N/A'}
- MITRE Techniques: {', '.join(rule2.mitre_techniques or [])}

Respond with JSON:
{{
  "overlap_type": "exact_duplicate" | "near_duplicate" | "functional_overlap" | "mitre_overlap" | "partial_overlap" | "none",
  "similarity_score": 0.0 to 1.0,
  "reasoning": "Brief explanation of similarity/differences",
  "shared_elements": ["list of shared detection elements"]
}}"""

        try:
            model = genai.GenerativeModel(
                model_name=self.llm_model,
                system_instruction="You are a detection engineering expert analyzing rule similarities."
            )
            response = model.generate_content(
                prompt,
                generation_config=genai.types.GenerationConfig(
                    temperature=0.1,
                    max_output_tokens=400,
                    response_mime_type="application/json",
                )
            )
            content = response.text
        except Exception as e:
            logger.error(f"LLM API call failed: {e}")
            return None
        
        try:
            parsed = json.loads(content)
            overlap_type = OverlapType(parsed["overlap_type"]) if parsed["overlap_type"] != "none" else None
            
            if not overlap_type:
                return None
            
            return RuleSimilarity(
                rule1_id=rule1.id,
                rule1_title=rule1.title,
                rule2_id=rule2.id,
                rule2_title=rule2.title,
                overlap_type=overlap_type,
                similarity_score=float(parsed["similarity_score"]),
                shared_elements={"elements": parsed.get("shared_elements", [])},
                reasoning=parsed["reasoning"],
            )
        except (json.JSONDecodeError, KeyError, ValueError) as e:
            logger.warning(f"Failed to parse LLM response: {e}")
            return None


class DuplicateService:
    """Service for finding duplicates in the rule database."""
    
    def __init__(
        self,
        db: Session,
        llm_endpoint: Optional[str] = None,
        llm_api_key: Optional[str] = None,
        llm_model: str = "gemini-1.5-flash",
    ):
        self.db = db
        self.repository = RuleRepository(db)
        self.detector = DuplicateDetector(
            llm_endpoint=llm_endpoint,
            llm_api_key=llm_api_key,
            llm_model=llm_model,
        )
    
    def find_all_duplicates(self) -> dict:
        """
        Find all duplicates and overlaps in the database.
        
        Returns:
            Analysis results with groups and summary
        """
        rules = self.repository.get_rules(skip=0, limit=10000)
        groups = self.detector.find_duplicates(rules)
        
        # Organize by type
        by_type = defaultdict(list)
        for group in groups:
            by_type[group.overlap_type.value].append({
                "group_id": group.group_id,
                "rules": group.rules,
                "similarity_score": group.similarity_score,
                "recommendation": group.recommendation,
            })
        
        return {
            "total_rules": len(rules),
            "total_overlap_groups": len(groups),
            "summary": {
                "exact_duplicates": len(by_type.get("exact_duplicate", [])),
                "near_duplicates": len(by_type.get("near_duplicate", [])),
                "functional_overlaps": len(by_type.get("functional_overlap", [])),
                "mitre_overlaps": len(by_type.get("mitre_overlap", [])),
                "partial_overlaps": len(by_type.get("partial_overlap", [])),
            },
            "groups_by_type": dict(by_type),
            "all_groups": [
                {
                    "group_id": g.group_id,
                    "overlap_type": g.overlap_type.value,
                    "rules": g.rules,
                    "similarity_score": g.similarity_score,
                    "recommendation": g.recommendation,
                }
                for g in groups
            ],
        }
    
    def find_duplicates_for_rule(self, rule_id: str) -> dict:
        """
        Find all rules that overlap with a specific rule.
        """
        target_rule = self.repository.get_rule_by_id(rule_id)
        if not target_rule:
            return {"error": f"Rule not found: {rule_id}"}
        
        all_rules = self.repository.get_rules(skip=0, limit=10000)
        
        overlaps = []
        for rule in all_rules:
            if rule.id == rule_id:
                continue
            
            # Calculate similarities
            query_similarity = self.detector.calculate_text_similarity(
                self.detector.normalize_query(target_rule.query or ""),
                self.detector.normalize_query(rule.query or "")
            )
            
            mitre_overlap, shared_mitre = self.detector.calculate_mitre_overlap(target_rule, rule)
            
            combined_score = (query_similarity * 0.6) + (mitre_overlap * 0.4)
            
            if combined_score > 0.3:
                overlaps.append({
                    "rule_id": rule.id,
                    "title": rule.title,
                    "source_format": rule.source_format,
                    "query_similarity": query_similarity,
                    "mitre_overlap": mitre_overlap,
                    "combined_score": combined_score,
                    "shared_techniques": shared_mitre["techniques"],
                    "shared_tactics": shared_mitre["tactics"],
                })
        
        # Sort by combined score
        overlaps.sort(key=lambda x: x["combined_score"], reverse=True)
        
        return {
            "target_rule": {
                "id": target_rule.id,
                "title": target_rule.title,
                "source_format": target_rule.source_format,
            },
            "overlap_count": len(overlaps),
            "overlapping_rules": overlaps,
        }
    
    def get_cross_format_coverage(self) -> dict:
        """
        Analyze rules that detect the same thing across different formats.
        
        Helps identify if you have Sigma, Sentinel, and Elastic rules
        that all detect the same technique.
        """
        rules = self.repository.get_rules(skip=0, limit=10000)
        
        # Group by MITRE technique
        technique_coverage: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))
        
        for rule in rules:
            for tech in (rule.mitre_techniques or []):
                technique_coverage[tech][rule.source_format].append({
                    "id": rule.id,
                    "title": rule.title,
                })
        
        # Find techniques covered by multiple formats
        multi_format_coverage = {}
        for tech, formats in technique_coverage.items():
            if len(formats) > 1:
                multi_format_coverage[tech] = {
                    "formats_covered": list(formats.keys()),
                    "format_count": len(formats),
                    "rules_by_format": dict(formats),
                    "total_rules": sum(len(rules) for rules in formats.values()),
                }
        
        return {
            "total_techniques": len(technique_coverage),
            "multi_format_techniques": len(multi_format_coverage),
            "coverage_details": dict(sorted(
                multi_format_coverage.items(),
                key=lambda x: x[1]["total_rules"],
                reverse=True
            )),
        }
