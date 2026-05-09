"""SigmaHQ community rules MCP service — GitHub search API (no auth needed for light use)."""
from __future__ import annotations
import logging

import httpx

logger = logging.getLogger(__name__)

_rule_cache: dict[str, list[dict]] = {}

GITHUB_SEARCH = "https://api.github.com/search/code"
RAW_BASE = "https://raw.githubusercontent.com/SigmaHQ/sigma/master"


def search_rules_for_technique(technique_id: str, github_token: str | None = None) -> list[dict]:
    """Search SigmaHQ repo for rules referencing a MITRE technique ID."""
    key = technique_id.upper()
    if key in _rule_cache:
        return _rule_cache[key]

    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    try:
        resp = httpx.get(
            GITHUB_SEARCH,
            params={"q": f"{key} repo:SigmaHQ/sigma extension:yml", "per_page": 10},
            headers=headers,
            timeout=8,
        )
        if resp.status_code == 403:
            return [{"error": "GitHub rate limit reached. Add GITHUB_TOKEN env var for higher limits."}]
        if resp.status_code != 200:
            return []

        items = resp.json().get("items", [])
        rules = []
        for item in items:
            path = item.get("path", "")
            name = path.split("/")[-1].replace(".yml", "").replace("_", " ").title()
            rules.append({
                "name": name,
                "path": path,
                "url": item.get("html_url", ""),
                "raw_url": f"{RAW_BASE}/{path}",
                "repository": "SigmaHQ/sigma",
            })

        _rule_cache[key] = rules
        return rules

    except Exception as exc:
        logger.warning(f"SigmaHQ search failed for {technique_id}: {exc}")
        return []


def fetch_rule_yaml(path: str) -> str | None:
    """Fetch raw YAML for a specific community rule."""
    try:
        resp = httpx.get(f"{RAW_BASE}/{path}", timeout=6)
        return resp.text if resp.status_code == 200 else None
    except Exception:
        return None
