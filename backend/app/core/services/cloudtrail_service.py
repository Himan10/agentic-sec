"""CloudTrail attack chain analyser — Gemini-powered graph extraction from log events."""
import json
import logging
from typing import Optional

import google.generativeai as genai

logger = logging.getLogger(__name__)

PHASE_ORDER = [
    "initial_access",
    "discovery",
    "privilege_escalation",
    "lateral_movement",
    "collection",
    "persistence",
    "exfiltration",
    "impact",
]

# CloudTrail eventName → attack phase heuristic (agent can override with LLM)
PHASE_HINTS: dict[str, str] = {
    "ConsoleLogin": "initial_access",
    "GetFederationToken": "initial_access",
    "SwitchRole": "initial_access",
    "GetSessionToken": "initial_access",
    "ListBuckets": "discovery",
    "ListObjects": "discovery",
    "ListUsers": "discovery",
    "ListRoles": "discovery",
    "ListPolicies": "discovery",
    "DescribeInstances": "discovery",
    "DescribeSecurityGroups": "discovery",
    "GetCallerIdentity": "discovery",
    "DescribeRegions": "discovery",
    "ListFunctions": "discovery",
    "GetAccountSummary": "discovery",
    "AssumeRole": "lateral_movement",
    "AssumeRoleWithSAML": "lateral_movement",
    "AssumeRoleWithWebIdentity": "lateral_movement",
    "AttachUserPolicy": "privilege_escalation",
    "AttachRolePolicy": "privilege_escalation",
    "PutUserPolicy": "privilege_escalation",
    "PutRolePolicy": "privilege_escalation",
    "CreatePolicy": "privilege_escalation",
    "CreatePolicyVersion": "privilege_escalation",
    "SetDefaultPolicyVersion": "privilege_escalation",
    "AddUserToGroup": "privilege_escalation",
    "GetObject": "collection",
    "GetSecretValue": "collection",
    "GetParameter": "collection",
    "BatchGetItem": "collection",
    "Invoke": "collection",
    "CreateUser": "persistence",
    "CreateAccessKey": "persistence",
    "CreateLoginProfile": "persistence",
    "UpdateLoginProfile": "persistence",
    "CreateRole": "persistence",
    "PutBucketReplication": "exfiltration",
    "PutBucketPolicy": "exfiltration",
    "ModifySnapshotAttribute": "exfiltration",
    "CreateSnapshot": "exfiltration",
    "DeleteBucket": "impact",
    "DeleteObject": "impact",
    "TerminateInstances": "impact",
    "StopInstances": "impact",
    "RunInstances": "impact",
    "DeleteUser": "impact",
    "DeleteAccessKey": "impact",
}

SYSTEM_PROMPT = """You are a cloud security expert specialising in AWS CloudTrail forensics.

Analyse the provided CloudTrail events and extract the attacker's kill-chain as a directed graph.

Return ONLY valid JSON with this exact schema:
{
  "nodes": [
    {
      "id": "n1",
      "phase": "initial_access|discovery|privilege_escalation|lateral_movement|collection|persistence|exfiltration|impact",
      "label": "Short action label (max 5 words)",
      "event_name": "CloudTrail API event name",
      "timestamp": "ISO 8601 timestamp",
      "severity": "critical|high|medium|low",
      "actor": "IAM ARN or username",
      "source_ip": "IP address or null",
      "region": "AWS region",
      "summary": "1-2 sentence explanation of why this is suspicious",
      "risk_indicators": ["indicator 1", "indicator 2"],
      "mitre_technique": "T-number or null",
      "raw_event": {}
    }
  ],
  "edges": [
    {"id": "e1", "source": "n1", "target": "n2", "label": "led to"}
  ],
  "attack_summary": "2-3 sentence narrative of the full attack chain",
  "attack_techniques": ["T1078", "T1087"],
  "risk_score": 0-100,
  "attacker_goal": "Data exfiltration|Persistence|Cryptomining|Ransomware|Unknown",
  "timeline_start": "ISO 8601",
  "timeline_end": "ISO 8601"
}

Rules:
- Include ONLY events that are part of the attack chain — skip benign noise
- Order nodes chronologically; connect them in the order they occurred
- Edges should follow the logical attacker progression (A enabled B)
- severity: critical=active exploitation, high=clear attacker action, medium=suspicious, low=worth noting
- If events are from the same actor in quick succession, they are likely the same attacker
- risk_score: 0=no risk, 100=active ongoing breach
- Keep labels short — they appear in graph nodes"""


class CloudTrailService:
    def __init__(self, llm_api_key: Optional[str] = None, llm_model: str = "gemini-1.5-flash"):
        self.llm_api_key = llm_api_key
        self.llm_model = llm_model

    def analyse(self, events: list[dict]) -> dict:
        """Analyse CloudTrail events and return attack graph JSON."""
        if not events:
            return self._empty_graph("No events provided.")

        if not self.llm_api_key:
            return self._heuristic_graph(events)

        # Pre-filter: keep only events with suspicious names or errors
        suspicious = self._prefilter(events)
        if not suspicious:
            suspicious = events[:50]  # Fall back to first 50

        # Trim to avoid token overflow (keep latest 60 events)
        batch = suspicious[-60:]

        # Strip large/noisy fields before sending to LLM
        slim = [self._slim_event(e) for e in batch]

        try:
            genai.configure(api_key=self.llm_api_key)
            model = genai.GenerativeModel(
                model_name=self.llm_model,
                system_instruction=SYSTEM_PROMPT,
            )
            prompt = (
                f"Analyse these {len(slim)} CloudTrail events and extract the attack chain graph.\n\n"
                f"Events (JSON array):\n{json.dumps(slim, default=str)}"
            )
            response = model.generate_content(
                prompt,
                generation_config=genai.types.GenerationConfig(
                    temperature=0.1,
                    max_output_tokens=8192,
                    response_mime_type="application/json",
                ),
            )
            graph = json.loads(response.text)
            # Attach full raw events back to nodes by event_name + timestamp match
            graph = self._enrich_nodes(graph, events)
            return graph
        except Exception as exc:
            logger.error(f"CloudTrail LLM analysis failed: {exc}")
            return self._heuristic_graph(events)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _slim_event(self, e: dict) -> dict:
        """Keep only fields the LLM needs; drop large responseElements."""
        return {
            "eventTime": e.get("eventTime"),
            "eventName": e.get("eventName"),
            "eventSource": e.get("eventSource"),
            "awsRegion": e.get("awsRegion"),
            "sourceIPAddress": e.get("sourceIPAddress"),
            "userAgent": e.get("userAgent"),
            "userIdentity": e.get("userIdentity"),
            "requestParameters": e.get("requestParameters"),
            "errorCode": e.get("errorCode"),
            "errorMessage": e.get("errorMessage"),
        }

    def _prefilter(self, events: list[dict]) -> list[dict]:
        """Return events that match known suspicious patterns."""
        out = []
        for e in events:
            name = e.get("eventName", "")
            if name in PHASE_HINTS:
                out.append(e)
            elif e.get("errorCode"):  # Failed calls are interesting too
                out.append(e)
        return out

    def _enrich_nodes(self, graph: dict, raw_events: list[dict]) -> dict:
        """Attach matching raw event back to each graph node."""
        raw_by_name: dict[str, list[dict]] = {}
        for e in raw_events:
            raw_by_name.setdefault(e.get("eventName", ""), []).append(e)

        for node in graph.get("nodes", []):
            candidates = raw_by_name.get(node.get("event_name", ""), [])
            if candidates:
                node["raw_event"] = candidates[0]
        return graph

    def _heuristic_graph(self, events: list[dict]) -> dict:
        """Build a basic graph from heuristic phase mapping when LLM unavailable."""
        nodes = []
        edges = []
        phase_counters: dict[str, int] = {}

        suspicious = self._prefilter(events) or events[:30]

        for i, e in enumerate(suspicious[:20]):
            name = e.get("eventName", "Unknown")
            phase = PHASE_HINTS.get(name, "discovery")
            phase_counters[phase] = phase_counters.get(phase, 0) + 1

            node_id = f"n{i + 1}"
            nodes.append({
                "id": node_id,
                "phase": phase,
                "label": name[:30],
                "event_name": name,
                "timestamp": e.get("eventTime", ""),
                "severity": "medium",
                "actor": (e.get("userIdentity") or {}).get("arn", "unknown"),
                "source_ip": e.get("sourceIPAddress"),
                "region": e.get("awsRegion", ""),
                "summary": f"Detected {name} event from {e.get('sourceIPAddress', 'unknown IP')}",
                "risk_indicators": [],
                "mitre_technique": None,
                "raw_event": e,
            })

            if i > 0:
                edges.append({
                    "id": f"e{i}",
                    "source": f"n{i}",
                    "target": node_id,
                    "label": "→",
                })

        times = [e.get("eventTime", "") for e in suspicious if e.get("eventTime")]
        return {
            "nodes": nodes,
            "edges": edges,
            "attack_summary": f"Heuristic analysis: {len(nodes)} suspicious events detected.",
            "attack_techniques": [],
            "risk_score": min(len(nodes) * 10, 100),
            "attacker_goal": "Unknown",
            "timeline_start": min(times) if times else "",
            "timeline_end": max(times) if times else "",
        }

    def _empty_graph(self, reason: str) -> dict:
        return {
            "nodes": [],
            "edges": [],
            "attack_summary": reason,
            "attack_techniques": [],
            "risk_score": 0,
            "attacker_goal": "Unknown",
            "timeline_start": "",
            "timeline_end": "",
        }
