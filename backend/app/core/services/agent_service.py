"""Generative UI agent — Gemini with function calling that emits structured UI events."""
import asyncio
import logging
from typing import Optional

import google.generativeai as genai
import google.generativeai.protos as protos
from sqlalchemy.orm import Session

from ...db.repository import RuleRepository

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a security operations AI agent for Angetic.sec, a detection rule management platform.

You help security engineers investigate, review, and improve detection rules.

You have tools that fetch data AND render interactive UI components directly in the chat. ALWAYS use at least one tool — rendered widgets are far more useful than plain text descriptions.

Tool selection guide:
- User wants to see / list / search / find rules → search_rules
- User mentions a specific rule by name and wants a review / analysis → review_rule
- User asks about MITRE coverage, technique gaps, what tactics are missing → get_coverage_gaps
- User asks about duplicates, overlapping rules, redundancy → find_duplicate_rules
- User asks for overview / stats / summary / how many rules → get_statistics

Keep your text response to 1–2 sentences. The widget tells the full story.
If the user greets you or asks what you can do, respond briefly and call get_statistics to show the library state.
If the user asks for a rule ID, a random rule, or an example rule — call search_rules (optionally with source_format) and the widget will display each rule's ID with a copy button."""

TOOL_DECLARATIONS = [
    {
        "function_declarations": [
            {
                "name": "search_rules",
                "description": "Search and list detection rules. Renders a filterable rule list widget inline in chat.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "query": {
                            "type": "STRING",
                            "description": "Keyword to search in rule titles and descriptions",
                        },
                        "severity": {
                            "type": "STRING",
                            "description": "Filter by severity: low, medium, high, critical",
                        },
                        "source_format": {
                            "type": "STRING",
                            "description": "Filter by format: sigma, sentinel, elastic",
                        },
                        "highlight": {
                            "type": "STRING",
                            "description": "Optional highlight mode to surface in the widget: fp_risk, evasion, coverage",
                        },
                    },
                    "required": [],
                },
            },
            {
                "name": "review_rule",
                "description": "Run a full AI review of a specific detection rule. Renders an interactive review board with verdict, findings, and suggested fixes. Use whenever the user wants to review or analyse a rule.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "rule_id": {
                            "type": "STRING",
                            "description": "Rule UUID — use when you already know the ID",
                        },
                        "rule_name": {
                            "type": "STRING",
                            "description": "Rule title / partial name — the agent will search for it if ID is unknown",
                        },
                    },
                    "required": [],
                },
            },
            {
                "name": "get_coverage_gaps",
                "description": "Show MITRE ATT&CK coverage across all detection rules. Renders an interactive heatmap of covered and missing tactics/techniques.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "tactic": {
                            "type": "STRING",
                            "description": "Optional: filter to a specific tactic name (e.g. Lateral Movement)",
                        },
                    },
                    "required": [],
                },
            },
            {
                "name": "find_duplicate_rules",
                "description": "Find overlapping or duplicate detection rules. Renders duplicate group cards with similarity scores and recommendations.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "rule_id": {
                            "type": "STRING",
                            "description": "Optional: check duplicates for one specific rule only",
                        },
                    },
                    "required": [],
                },
            },
            {
                "name": "get_statistics",
                "description": "Get a full overview of the rule library — total rules, severity breakdown, format distribution, MITRE coverage counts. Renders a statistics dashboard widget.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {},
                    "required": [],
                },
            },
            {
                "name": "lookup_mitre_technique",
                "description": "Look up a MITRE ATT&CK technique by ID or name. Opens a rich dashboard with description, detection guidance, sub-techniques, and threat groups. Use when the user asks about a specific technique or wants to know more about a T-number.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "technique_id": {"type": "STRING", "description": "MITRE technique ID e.g. T1078, T1059"},
                        "query": {"type": "STRING", "description": "Technique name or keyword if ID is unknown"},
                    },
                    "required": [],
                },
            },
            {
                "name": "check_ip_reputation",
                "description": "Check the reputation and geolocation of an IP address. Opens an IP intelligence dashboard showing risk score, usage type (Tor/VPN/cloud), country, and ASN. Use when an IP appears in CloudTrail logs or the user asks about a specific IP.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "ip": {"type": "STRING", "description": "IP address to investigate"},
                    },
                    "required": ["ip"],
                },
            },
            {
                "name": "lookup_cve",
                "description": "Look up a CVE from the NIST National Vulnerability Database. Opens a dashboard with CVSS score, severity, affected products, and description. Use when the user mentions a CVE ID.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "cve_id": {"type": "STRING", "description": "CVE identifier e.g. CVE-2021-44228"},
                    },
                    "required": ["cve_id"],
                },
            },
            {
                "name": "search_community_rules",
                "description": "Search the SigmaHQ community repository for detection rules related to a MITRE technique. Opens a dashboard comparing community rules vs local library. Use when the user wants to find existing community coverage.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "technique_id": {"type": "STRING", "description": "MITRE technique ID to search for"},
                    },
                    "required": ["technique_id"],
                },
            },
            {
                "name": "show_library_overview",
                "description": "Show a full executive dashboard of the detection rule library — severity breakdown, format distribution, MITRE tactic coverage charts. Use when the user wants a high-level view or executive summary.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {},
                    "required": [],
                },
            },
            {
                "name": "analyze_cloudtrail",
                "description": "Analyse uploaded CloudTrail logs to extract the attacker's kill-chain and render an interactive attack graph. Call this whenever the user asks to analyse, visualise, or investigate CloudTrail logs that have been uploaded.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {},
                    "required": [],
                },
            },
        ]
    }
]


class AgentService:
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
        self._cloudtrail_events: list[dict] = []

    async def stream(
        self,
        message: str,
        history: list[dict],
        cloudtrail_events: list[dict] | None = None,
    ) -> list[dict]:
        """Run the agent synchronously in a thread, return ordered SSE events."""
        self._cloudtrail_events = cloudtrail_events or []
        return await asyncio.to_thread(self._run, message, history)

    # ── Core agent loop ───────────────────────────────────────────────────────

    def _run(self, message: str, history: list[dict]) -> list[dict]:
        if not self.llm_api_key:
            return [
                {
                    "type": "text",
                    "content": "AI is not configured. Please set LLM_API_KEY in the environment.",
                }
            ]

        events: list[dict] = []

        try:
            genai.configure(api_key=self.llm_api_key)
            system = SYSTEM_PROMPT
            if self._cloudtrail_events:
                system += (
                    f"\n\nIMPORTANT: {len(self._cloudtrail_events)} CloudTrail log events are loaded and ready. "
                    "When the user asks to analyse, visualise, investigate, or show the logs, "
                    "immediately call analyze_cloudtrail — do not ask for clarification."
                )
            model = genai.GenerativeModel(
                model_name=self.llm_model,
                system_instruction=system,
                tools=TOOL_DECLARATIONS,
            )

            # Build Gemini-format history (last 12 turns, text only)
            gemini_history = []
            for h in history[-12:]:
                role = "user" if h.get("role") == "user" else "model"
                content = h.get("content", "").strip()
                if content:
                    gemini_history.append({"role": role, "parts": [content]})

            chat = model.start_chat(history=gemini_history)
            response = chat.send_message(message)

            # Function-calling loop (up to 5 rounds)
            for _ in range(5):
                fn_calls = [
                    p
                    for p in response.parts
                    if hasattr(p, "function_call") and p.function_call.name
                ]

                if not fn_calls:
                    try:
                        text = response.text.strip()
                        if text:
                            events.append({"type": "text", "content": text})
                    except Exception:
                        pass
                    break

                result_parts = []
                for part in response.parts:
                    if not (hasattr(part, "function_call") and part.function_call.name):
                        continue

                    fc = part.function_call
                    name = fc.name
                    args = dict(fc.args) if fc.args else {}

                    events.append(
                        {"type": "thinking", "content": self._thinking_msg(name, args)}
                    )

                    try:
                        summary, ui_event = self._execute(name, args)
                    except Exception as exc:
                        logger.error(f"Tool {name} raised: {exc}")
                        summary = f"Tool error: {exc}"
                        ui_event = None

                    if ui_event:
                        events.append(ui_event)

                    result_parts.append(
                        protos.Part(
                            function_response=protos.FunctionResponse(
                                name=name,
                                response={"result": summary},
                            )
                        )
                    )

                response = chat.send_message(result_parts)

        except Exception as exc:
            logger.error(f"Agent error: {exc}")
            events.append({"type": "error", "content": str(exc)})

        return events

    # ── Tool dispatch ─────────────────────────────────────────────────────────

    def _thinking_msg(self, name: str, args: dict) -> str:
        msgs = {
            "search_rules": "Searching rules"
            + (f' for "{args["query"]}"' if args.get("query") else "")
            + "…",
            "review_rule": "Generating AI review — this may take a moment…",
            "get_coverage_gaps": "Loading MITRE ATT&CK coverage data…",
            "find_duplicate_rules": "Scanning for duplicate and overlapping rules…",
            "get_statistics": "Fetching library statistics…",
            "lookup_mitre_technique": f"Looking up MITRE ATT&CK technique…",
            "check_ip_reputation": f"Checking IP reputation via threat intel…",
            "lookup_cve": f"Querying NIST NVD for CVE details…",
            "search_community_rules": f"Searching SigmaHQ community repository…",
            "show_library_overview": "Building library overview dashboard…",
            "analyze_cloudtrail": f"Analysing {len(self._cloudtrail_events)} CloudTrail events for attack patterns…",
        }
        return msgs.get(name, f"Running {name}…")

    def _execute(self, name: str, args: dict) -> tuple[str, dict | None]:
        dispatch = {
            "search_rules": self._search_rules,
            "review_rule": self._review_rule,
            "get_coverage_gaps": self._get_coverage,
            "find_duplicate_rules": self._find_duplicates,
            "get_statistics": self._get_stats,
            "lookup_mitre_technique": self._lookup_mitre,
            "check_ip_reputation": self._check_ip,
            "lookup_cve": self._lookup_cve,
            "search_community_rules": self._search_community_rules,
            "show_library_overview": self._show_overview,
            "analyze_cloudtrail": self._analyze_cloudtrail,
        }
        fn = dispatch.get(name)
        if fn is None:
            return f"Unknown tool: {name}", None
        return fn(args)

    # ── Tool implementations ──────────────────────────────────────────────────

    def _search_rules(self, args: dict) -> tuple[str, dict]:
        rules = self.repository.get_rules(
            skip=0,
            limit=25,
            search=args.get("query"),
            severity=args.get("severity"),
            source_format=args.get("source_format"),
        )
        rules_data = [
            {
                "id": r.id,
                "title": r.title,
                "severity": r.severity,
                "source_format": r.source_format,
                "status": r.status,
                "mitre_tactics": r.mitre_tactics or [],
                "mitre_techniques": r.mitre_techniques or [],
                "description": (r.description or "")[:100],
                "author": r.author or "",
            }
            for r in rules
        ]
        ui = {
            "type": "tool_call",
            "name": "renderRuleList",
            "args": {"rules": rules_data, "highlight": args.get("highlight", "")},
        }
        return f"Found {len(rules_data)} rules", ui

    def _review_rule(self, args: dict) -> tuple[str, dict | None]:
        from .review_service import ReviewService

        rule_id = args.get("rule_id")
        if not rule_id and args.get("rule_name"):
            hits = self.repository.get_rules(skip=0, limit=3, search=args["rule_name"])
            if hits:
                rule_id = hits[0].id

        if not rule_id:
            return "No matching rule found. Try search_rules first.", None

        manifest = ReviewService(
            db=self.db,
            llm_api_key=self.llm_api_key,
            llm_model=self.llm_model,
        ).generate_review(rule_id)

        verdict = manifest.get("verdict", "unknown")
        n_cards = len(manifest.get("cards", []))
        ui = {
            "type": "tool_call",
            "name": "renderRuleReview",
            "args": {"manifest": manifest},
        }
        return f"Review done — verdict: {verdict}, {n_cards} findings", ui

    def _get_coverage(self, args: dict) -> tuple[str, dict]:
        coverage = self.repository.get_mitre_coverage()
        tactic_filter = (args.get("tactic") or "").lower()

        tactic_list = [
            {"tactic_name": name, "rule_count": count}
            for name, count in coverage.get("tactics", {}).items()
            if not tactic_filter or tactic_filter in name.lower()
        ]

        techniques = sorted(
            [{"id": k, "count": v} for k, v in coverage.get("techniques", {}).items()],
            key=lambda x: x["count"],
            reverse=True,
        )[:20]

        standard_tactics = [
            "Initial Access", "Execution", "Persistence", "Privilege Escalation",
            "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
            "Collection", "Command and Control", "Exfiltration", "Impact",
        ]
        covered_names = {t["tactic_name"].lower() for t in tactic_list}
        gaps = [t for t in standard_tactics if not any(t.lower() in c for c in covered_names)]

        ui = {
            "type": "tool_call",
            "name": "renderCoverageMap",
            "args": {
                "tactics": tactic_list,
                "techniques": techniques,
                "total_techniques": coverage.get("total_techniques", 0),
                "total_rules": coverage.get("total_rules", 0),
                "gaps": gaps,
            },
        }
        return f"{coverage.get('total_techniques', 0)} techniques across {len(tactic_list)} tactics", ui

    def _find_duplicates(self, args: dict) -> tuple[str, dict]:
        from .duplicates import DuplicateService

        svc = DuplicateService(
            db=self.db,
            llm_api_key=self.llm_api_key,
            llm_model=self.llm_model,
        )

        rule_id = args.get("rule_id")
        if rule_id:
            result = svc.find_duplicates_for_rule(rule_id)
            if "error" in result:
                return result["error"], None
            groups = [
                {
                    "group_id": i,
                    "overlap_type": o.get("query_similarity", 0) > 0.85
                    and "near_duplicate"
                    or "partial_overlap",
                    "rules": [
                        {"id": o["rule_id"], "title": o["title"], "source_format": o["source_format"]}
                    ],
                    "similarity_score": o.get("combined_score", 0),
                    "recommendation": "Review for possible consolidation",
                }
                for i, o in enumerate(result.get("overlaps", []))
            ]
            total = len(groups)
            summary = {}
        else:
            result = svc.find_all_duplicates()
            groups = result.get("all_groups", [])[:15]
            total = result.get("total_overlap_groups", 0)
            summary = result.get("summary", {})

        ui = {
            "type": "tool_call",
            "name": "renderDuplicateGroups",
            "args": {"groups": groups, "total": total, "summary": summary},
        }
        return f"{total} duplicate/overlap group(s) found", ui

    def _get_stats(self, _args: dict = {}) -> tuple[str, dict]:
        count = self.repository.get_rule_count()
        by_format = self.repository.get_format_distribution()
        by_severity = self.repository.get_severity_distribution()
        coverage = self.repository.get_mitre_coverage()
        ui = {
            "type": "tool_call",
            "name": "renderStats",
            "args": {
                "total_rules": count,
                "by_format": by_format,
                "by_severity": by_severity,
                "techniques_covered": coverage.get("total_techniques", 0),
                "tactics_covered": len(coverage.get("tactics", {})),
            },
        }
        return f"{count} rules in library", ui

    def _analyze_cloudtrail(self, args: dict) -> tuple[str, dict | None]:
        from .cloudtrail_service import CloudTrailService

        if not self._cloudtrail_events:
            return "No CloudTrail events loaded. Upload a log file first.", None

        svc = CloudTrailService(
            llm_api_key=self.llm_api_key,
            llm_model=self.llm_model,
        )
        graph = svc.analyse(self._cloudtrail_events)

        n_nodes = len(graph.get("nodes", []))
        risk = graph.get("risk_score", 0)
        ui = {
            "type": "tool_call",
            "name": "renderAttackGraph",
            "args": {"graph": graph},
        }
        return f"Attack graph built: {n_nodes} nodes, risk score {risk}/100", ui

    def _lookup_mitre(self, args: dict) -> tuple[str, dict | None]:
        from .mcp.mitre_service import get_technique, search_techniques

        tid = (args.get("technique_id") or "").strip()
        query = (args.get("query") or "").strip()

        if not tid and query:
            results = search_techniques(query)
            if results:
                tid = results[0]["id"]

        if not tid:
            return "No technique ID found. Try providing a T-number.", None

        tech = get_technique(tid)
        if not tech:
            return f"Technique {tid} not in local database.", None

        ui = {
            "type": "tool_call",
            "name": "renderDashboard",
            "args": {
                "url": f"/api/v1/dashboard/technique/{tid.upper()}",
                "title": f"{tid.upper()} · {tech['name']}",
                "height": 560,
            },
        }
        return f"Loaded MITRE technique {tid}: {tech['name']}", ui

    def _check_ip(self, args: dict) -> tuple[str, dict | None]:
        from .mcp.threatintel_service import check_ip

        ip = (args.get("ip") or "").strip()
        if not ip:
            return "No IP address provided.", None

        info = check_ip(ip)
        risk = info.get("risk_score", 0)
        usage = info.get("usage_type", "Unknown")

        ui = {
            "type": "tool_call",
            "name": "renderDashboard",
            "args": {
                "url": f"/api/v1/dashboard/ip/{ip}",
                "title": f"IP Intelligence: {ip}",
                "height": 480,
            },
        }
        return f"IP {ip}: {usage}, risk score {risk}/100", ui

    def _lookup_cve(self, args: dict) -> tuple[str, dict | None]:
        from .mcp.cve_service import get_cve

        cve_id = (args.get("cve_id") or "").strip().upper()
        if not cve_id:
            return "No CVE ID provided.", None

        data = get_cve(cve_id)
        if "error" in data:
            return data["error"], None

        score = data.get("cvss_score", "?")
        sev = data.get("cvss_severity", "?")

        ui = {
            "type": "tool_call",
            "name": "renderDashboard",
            "args": {
                "url": f"/api/v1/dashboard/cve/{cve_id}",
                "title": f"{cve_id} · CVSS {score} {sev}",
                "height": 520,
            },
        }
        return f"{cve_id}: CVSS {score} ({sev})", ui

    def _search_community_rules(self, args: dict) -> tuple[str, dict | None]:
        technique_id = (args.get("technique_id") or "").strip().upper()
        if not technique_id:
            return "No technique ID provided.", None

        ui = {
            "type": "tool_call",
            "name": "renderDashboard",
            "args": {
                "url": f"/api/v1/dashboard/sigma/{technique_id}",
                "title": f"SigmaHQ Community Rules · {technique_id}",
                "height": 500,
            },
        }
        return f"Loaded community rules dashboard for {technique_id}", ui

    def _show_overview(self, args: dict = {}) -> tuple[str, dict]:
        ui = {
            "type": "tool_call",
            "name": "renderDashboard",
            "args": {
                "url": "/api/v1/dashboard/overview",
                "title": "Detection Library Overview",
                "height": 620,
            },
        }
        return "Library overview dashboard loaded", ui
