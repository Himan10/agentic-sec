"""CVE/NVD MCP service — free NIST NVD REST API v2, no key required."""
from __future__ import annotations
import logging

import httpx

logger = logging.getLogger(__name__)

_cve_cache: dict[str, dict] = {}

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def get_cve(cve_id: str) -> dict:
    cve_id = cve_id.upper().strip()
    if cve_id in _cve_cache:
        return _cve_cache[cve_id]

    try:
        resp = httpx.get(NVD_BASE, params={"cveId": cve_id}, timeout=10,
                         headers={"User-Agent": "angetic-sec/1.0"})
        if resp.status_code != 200:
            return {"error": f"NVD returned {resp.status_code}", "cve_id": cve_id}

        data = resp.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return {"error": "CVE not found", "cve_id": cve_id}

        cve = vulns[0]["cve"]
        descriptions = cve.get("descriptions", [])
        desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "No description available.")

        # Parse CVSS v3.1 or v3.0
        metrics = cve.get("metrics", {})
        cvss_score = None
        cvss_vector = None
        cvss_severity = None

        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                m = metrics[key][0].get("cvssData", {})
                cvss_score = m.get("baseScore")
                cvss_vector = m.get("vectorString")
                cvss_severity = m.get("baseSeverity") or metrics[key][0].get("baseSeverity")
                break

        published = cve.get("published", "")[:10]
        modified = cve.get("lastModified", "")[:10]

        # Affected products
        configs = cve.get("configurations", [])
        affected: list[str] = []
        for cfg in configs[:3]:
            for node in cfg.get("nodes", []):
                for match in node.get("cpeMatch", [])[:3]:
                    cpe = match.get("criteria", "")
                    parts = cpe.split(":")
                    if len(parts) >= 5:
                        affected.append(f"{parts[3]} {parts[4]}")

        references = [r["url"] for r in cve.get("references", [])[:4]]

        result = {
            "cve_id": cve_id,
            "description": desc,
            "published": published,
            "modified": modified,
            "cvss_score": cvss_score,
            "cvss_severity": cvss_severity,
            "cvss_vector": cvss_vector,
            "affected_products": list(set(affected))[:6],
            "references": references,
        }
        _cve_cache[cve_id] = result
        return result

    except Exception as exc:
        logger.error(f"NVD lookup failed for {cve_id}: {exc}")
        return {"error": str(exc), "cve_id": cve_id}
