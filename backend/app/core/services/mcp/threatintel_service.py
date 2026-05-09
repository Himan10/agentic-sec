"""Threat Intel MCP service — IP/domain reputation via ipinfo.io (free, no key)."""
from __future__ import annotations
import logging
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

# Known malicious / Tor ASN prefixes (offline list, supplemented by ipinfo)
TOR_ASN_HINTS = {"AS60729", "AS4224", "AS209650", "AS396507"}
CLOUD_ORG_KEYWORDS = ["amazon", "google", "microsoft", "digitalocean", "linode", "hetzner", "ovh", "vultr", "cloudflare"]
VPN_ORG_KEYWORDS = ["mullvad", "nordvpn", "proton", "expressvpn", "surfshark", "torguard", "perfect privacy"]

# Simple in-memory cache to avoid hammering the free API
_ip_cache: dict[str, dict] = {}


def check_ip(ip: str) -> dict:
    """Return enriched IP context using ipinfo.io (free tier)."""
    ip = ip.strip()
    if not ip or ip in ("127.0.0.1", "::1", "0.0.0.0"):
        return {"ip": ip, "error": "Local / reserved address"}

    if ip in _ip_cache:
        return _ip_cache[ip]

    result: dict = {"ip": ip}

    try:
        resp = httpx.get(f"https://ipinfo.io/{ip}/json", timeout=6)
        if resp.status_code == 200:
            data = resp.json()
            org = data.get("org", "")
            hostname = data.get("hostname", "")
            bogon = data.get("bogon", False)

            risk_flags: list[str] = []
            usage_type = "Unknown"

            org_lower = org.lower()
            hostname_lower = hostname.lower()

            # Classify the IP
            if bogon:
                risk_flags.append("Bogon / reserved address")
                usage_type = "Reserved"
            elif any(k in org_lower for k in VPN_ORG_KEYWORDS):
                risk_flags.append("Known VPN provider")
                usage_type = "VPN"
            elif any(k in org_lower for k in CLOUD_ORG_KEYWORDS):
                usage_type = "Cloud / Datacenter"
                risk_flags.append("Cloud/datacenter — unusual for human login")
            elif "tor" in hostname_lower or "exit" in hostname_lower:
                risk_flags.append("Hostname suggests Tor exit node")
                usage_type = "Tor"

            # Risk score heuristic (0–100)
            risk_score = 0
            if usage_type == "Tor":
                risk_score = 95
            elif usage_type == "VPN":
                risk_score = 70
            elif usage_type == "Cloud / Datacenter":
                risk_score = 40
            else:
                risk_score = 20

            result = {
                "ip": ip,
                "country": data.get("country", "Unknown"),
                "city": data.get("city", "Unknown"),
                "region": data.get("region", "Unknown"),
                "org": org,
                "hostname": hostname,
                "timezone": data.get("timezone", ""),
                "usage_type": usage_type,
                "risk_score": risk_score,
                "risk_flags": risk_flags,
                "loc": data.get("loc", ""),
            }
    except Exception as exc:
        logger.warning(f"ipinfo lookup failed for {ip}: {exc}")
        result = {"ip": ip, "error": str(exc), "risk_score": 0, "risk_flags": [], "usage_type": "Unknown"}

    _ip_cache[ip] = result
    return result
