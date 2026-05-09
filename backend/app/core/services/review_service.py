"""Rule Review Board service — AI-generated interactive review manifest for detection rules."""
import json
import logging
import time
from typing import Optional

import google.generativeai as genai
from sqlalchemy.orm import Session

from ...db.repository import RuleRepository
from ...models.database import Rule, RuleComment

logger = logging.getLogger(__name__)

SYSTEM_INSTRUCTION = """You are a senior detection engineer reviewing security detection rules for production deployment.

Analyze the provided rule and generate a structured review manifest as JSON.

Card types you must choose from:
- "logic_gap": Detection logic issues — missing conditions, wrong operators, incomplete coverage
- "false_positive_risk": Conditions that will trigger on benign/legitimate activity
- "evasion_risk": How an attacker could trivially bypass this rule
- "performance": Expensive operations, overly broad wildcards, query inefficiency at scale
- "coverage_gap": Missing MITRE sub-techniques, platforms, or data sources not covered
- "improvement": Specific concrete enhancements for precision or reliability
- "duplicate_alert": Overlapping or redundant coverage with other rules in the library

Return ONLY valid JSON matching this exact schema — no markdown, no explanation:
{
  "verdict": "approve" | "needs_work" | "reject",
  "verdict_reason": "one sentence explaining the verdict",
  "confidence": 0.0-1.0,
  "summary": "2-3 sentence overall assessment of the rule quality",
  "cards": [
    {
      "id": "c1",
      "type": "one of the card types above",
      "severity": "critical" | "high" | "medium" | "low" | "info",
      "title": "Short specific finding title (max 8 words)",
      "body": "Detailed explanation referencing specific field names, conditions, or values from the rule",
      "line_hint": "The specific field name or condition this applies to, or null",
      "actions": [
        {"label": "Apply Fix", "type": "apply_rewrite"},
        {"label": "Dismiss", "type": "dismiss"}
      ]
    }
  ],
  "suggested_rewrite": {
    "available": true or false,
    "explanation": "What was changed and why",
    "improved": "The complete improved query or rule YAML — empty string if not available"
  },
  "test_scenarios": [
    {
      "id": "ts-1",
      "name": "True Positive: what the rule should catch",
      "expected": "match",
      "event_fields": {"field_name": "example_value"}
    },
    {
      "id": "ts-2",
      "name": "False Positive Check: benign scenario description",
      "expected": "no_match",
      "event_fields": {"field_name": "benign_value"}
    }
  ],
  "mitre_notes": {
    "techniques_covered": ["T1234"],
    "gaps": ["Description of coverage gap, or empty array if none"]
  }
}

Verdict criteria:
- "approve": Production-ready. Only info or low-severity findings.
- "needs_work": Medium issues present. Should be fixed before deployment.
- "reject": Critical logic errors, unacceptably high false positive potential, or fundamental design problems.

Generate 3-6 specific, actionable cards. Always reference actual field names, operators, and values from the provided rule content. Do not write generic advice."""


class ReviewService:
    def __init__(
        self,
        db: Session,
        llm_api_key: Optional[str] = None,
        llm_model: str = "gemini-1.5-flash",
    ):
        self.db = db
        self.repository = RuleRepository(db)
        self.llm_api_key = llm_api_key
        self.llm_model = llm_model
        self.use_llm = bool(llm_api_key)

        if self.use_llm:
            genai.configure(api_key=llm_api_key)

    def generate_review(self, rule_id: str) -> dict:
        rule = self.repository.get_rule_by_id(rule_id)
        if not rule:
            raise ValueError(f"Rule {rule_id} not found")

        classification = self._get_classification(rule)
        duplicates = self._get_duplicates(rule_id)
        comments = self._get_comments(rule_id)
        context = self._build_context(rule, classification, duplicates, comments)

        if self.use_llm:
            return self._generate_with_llm(rule, context, classification, duplicates)
        return self._generate_fallback(rule, classification)

    def _get_classification(self, rule: Rule) -> dict:
        from .classification import RuleClassifier
        classifier = RuleClassifier(
            llm_api_key=self.llm_api_key,
            llm_model=self.llm_model,
        )
        result = classifier.classify_rule(rule)
        return {
            "classification": result.classification.value,
            "confidence": result.confidence,
            "reasoning": result.reasoning,
            "indicators": result.indicators,
        }

    def _get_duplicates(self, rule_id: str) -> list:
        from .duplicates import DuplicateService
        service = DuplicateService(
            db=self.db,
            llm_api_key=self.llm_api_key,
            llm_model=self.llm_model,
        )
        result = service.find_duplicates_for_rule(rule_id)
        if "error" in result:
            return []
        return result.get("groups", [])

    def _get_comments(self, rule_id: str) -> list:
        comments = (
            self.db.query(RuleComment)
            .filter(RuleComment.rule_id == rule_id)
            .all()
        )
        return [{"type": c.comment_type, "text": c.comment_text} for c in comments]

    def _build_context(
        self, rule: Rule, classification: dict, duplicates: list, comments: list
    ) -> str:
        lines = [
            f"Title: {rule.title}",
            f"Description: {rule.description or 'N/A'}",
            f"Severity: {rule.severity}",
            f"Status: {rule.status}",
            f"Source Format: {rule.source_format}",
            f"Query Language: {rule.query_language or 'N/A'}",
            f"Author: {rule.author or 'Unknown'}",
            f"MITRE Tactics: {', '.join(rule.mitre_tactics or []) or 'None'}",
            f"MITRE Techniques: {', '.join(rule.mitre_techniques or []) or 'None'}",
            f"Tags: {', '.join(rule.tags or []) or 'None'}",
            f"\nDetection Query / Rule Content:\n```\n{rule.query or rule.raw_content}\n```",
            f"\nAI Classification: {classification['classification']} "
            f"(confidence: {classification['confidence']:.0%})",
            f"Classification Reasoning: {classification['reasoning']}",
        ]

        if duplicates:
            lines.append(f"\nOverlapping Rules Found: {len(duplicates)} group(s)")
            for d in duplicates[:3]:
                lines.append(
                    f"  - Type: {d.get('overlap_type', 'unknown')}, "
                    f"Score: {d.get('similarity_score', 0):.0%}"
                )
        else:
            lines.append("\nNo overlapping rules detected in the library.")

        if comments:
            lines.append(f"\nExisting Team Feedback ({len(comments)} comment(s)):")
            for c in comments[:5]:
                lines.append(f"  [{c['type']}]: {c['text'][:120]}")

        return "\n".join(lines)

    def _generate_with_llm(
        self, rule: Rule, context: str, classification: dict, duplicates: list
    ) -> dict:
        prompt = (
            f"Review this detection rule and generate a structured JSON review manifest:\n\n"
            f"{context}\n\n"
            f"Be specific — reference actual field names, conditions, and values from the rule content above."
        )

        try:
            model = genai.GenerativeModel(
                model_name=self.llm_model,
                system_instruction=SYSTEM_INSTRUCTION,
            )
            response = model.generate_content(
                prompt,
                generation_config=genai.types.GenerationConfig(
                    temperature=0.2,
                    max_output_tokens=2500,
                    response_mime_type="application/json",
                ),
            )
            manifest = json.loads(response.text)
        except Exception as e:
            logger.error(f"LLM review failed for rule {rule.id}: {e}")
            return self._generate_fallback(rule, classification)

        manifest["rule_id"] = rule.id
        manifest["rule_title"] = rule.title
        manifest["raw_content"] = rule.query or rule.raw_content or ""
        manifest["classification"] = classification
        manifest["duplicates_found"] = len(duplicates)
        manifest["generated_at"] = time.time()
        manifest.setdefault("cards", [])
        manifest.setdefault("test_scenarios", [])
        manifest.setdefault(
            "suggested_rewrite", {"available": False, "explanation": "", "improved": ""}
        )
        manifest.setdefault(
            "mitre_notes",
            {"techniques_covered": rule.mitre_techniques or [], "gaps": []},
        )
        return manifest

    def _generate_fallback(self, rule: Rule, classification: dict) -> dict:
        return {
            "rule_id": rule.id,
            "rule_title": rule.title,
            "verdict": "needs_work",
            "verdict_reason": "AI analysis unavailable — manual review required",
            "confidence": 0.5,
            "summary": "Automated review could not be completed. Please review this rule manually against your organization's detection engineering standards.",
            "cards": [
                {
                    "id": "c-manual",
                    "type": "improvement",
                    "severity": "info",
                    "title": "Manual Review Required",
                    "body": "The AI review service is currently unavailable. Manually verify the rule logic, false positive potential, and MITRE coverage.",
                    "line_hint": None,
                    "actions": [{"label": "Dismiss", "type": "dismiss"}],
                }
            ],
            "raw_content": rule.query or rule.raw_content or "",
            "classification": classification,
            "duplicates_found": 0,
            "suggested_rewrite": {"available": False, "explanation": "", "improved": ""},
            "test_scenarios": [],
            "mitre_notes": {
                "techniques_covered": rule.mitre_techniques or [],
                "gaps": [],
            },
            "generated_at": time.time(),
        }
