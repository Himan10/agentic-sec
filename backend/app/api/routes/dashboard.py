"""Dashboard HTML endpoints — rendered pages embedded as iframes in the chat."""
import json
import os
from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from ..deps import get_db
from ...db.repository import RuleRepository
from ...core.services.mcp.mitre_service import get_technique, search_techniques
from ...core.services.mcp.threatintel_service import check_ip
from ...core.services.mcp.cve_service import get_cve
from ...core.services.mcp.sigma_community_service import search_rules_for_technique

router = APIRouter()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")

# ── Shared HTML shell ─────────────────────────────────────────────────────────

def _shell(title: str, body: str, extra_head: str = "") -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{title}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
{extra_head}
<style>
  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background: #0f1117; color: #e2e8f0; font-size: 13px; line-height: 1.5; }}
  .page {{ padding: 16px; }}
  .header {{ display: flex; align-items: flex-start; justify-content: space-between;
             margin-bottom: 16px; padding-bottom: 12px; border-bottom: 1px solid #1e2433; }}
  .title {{ font-size: 18px; font-weight: 700; color: #f1f5f9; }}
  .subtitle {{ font-size: 11px; color: #64748b; margin-top: 2px; }}
  .badge {{ display: inline-flex; align-items: center; padding: 3px 8px; border-radius: 99px;
            font-size: 11px; font-weight: 600; }}
  .badge-red    {{ background: #450a0a; color: #fca5a5; }}
  .badge-orange {{ background: #431407; color: #fdba74; }}
  .badge-yellow {{ background: #422006; color: #fde68a; }}
  .badge-green  {{ background: #052e16; color: #86efac; }}
  .badge-blue   {{ background: #0c1a2e; color: #93c5fd; }}
  .badge-gray   {{ background: #1e2433; color: #94a3b8; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
  .grid-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }}
  .card {{ background: #151b27; border: 1px solid #1e2433; border-radius: 10px; padding: 14px; }}
  .card-title {{ font-size: 11px; font-weight: 600; color: #64748b; text-transform: uppercase;
                 letter-spacing: .05em; margin-bottom: 8px; }}
  .kpi {{ font-size: 28px; font-weight: 800; color: #f1f5f9; }}
  .kpi-label {{ font-size: 11px; color: #64748b; margin-top: 2px; }}
  .tag {{ display: inline-block; background: #1e2433; color: #94a3b8; border-radius: 4px;
          padding: 2px 7px; font-size: 11px; margin: 2px; }}
  .tag-blue {{ background: #0c1a2e; color: #93c5fd; }}
  .list-item {{ padding: 8px 0; border-bottom: 1px solid #1e2433; }}
  .list-item:last-child {{ border-bottom: none; }}
  .row {{ display: flex; align-items: center; gap: 8px; }}
  .dot {{ width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }}
  .dot-red    {{ background: #ef4444; }}
  .dot-orange {{ background: #f97316; }}
  .dot-yellow {{ background: #eab308; }}
  .dot-green  {{ background: #22c55e; }}
  .dot-blue   {{ background: #3b82f6; }}
  .dot-gray   {{ background: #6b7280; }}
  .muted {{ color: #64748b; }}
  .link {{ color: #60a5fa; text-decoration: none; }}
  .link:hover {{ text-decoration: underline; }}
  a {{ color: #60a5fa; }}
  .progress-bar {{ height: 6px; background: #1e2433; border-radius: 3px; overflow: hidden; }}
  .progress-fill {{ height: 100%; border-radius: 3px; transition: width .3s; }}
  .section {{ margin-top: 12px; }}
  .mono {{ font-family: 'SFMono-Regular', Consolas, monospace; font-size: 11px; }}
  canvas {{ max-height: 200px; }}
  /* ── Recommendation section ── */
  .rec-section {{ margin-top:16px; padding-top:14px; border-top:1px solid #1e2433; }}
  .rec-title {{ font-size:11px; font-weight:600; color:#64748b; text-transform:uppercase; letter-spacing:.05em; margin-bottom:10px; }}
  .rec-grid {{ display:flex; gap:8px; flex-wrap:wrap; }}
  .btn {{ display:inline-flex; align-items:center; gap:6px; padding:6px 14px; border-radius:7px;
          font-size:12px; font-weight:500; cursor:pointer; border:1px solid; text-decoration:none;
          transition:opacity .15s; white-space:nowrap; }}
  .btn:hover {{ opacity:.75; }}
  .btn-primary  {{ background:#1d4ed8; border-color:#2563eb; color:#eff6ff; }}
  .btn-danger   {{ background:#450a0a; border-color:#7f1d1d; color:#fca5a5; }}
  .btn-success  {{ background:#052e16; border-color:#14532d; color:#86efac; }}
  .btn-gray     {{ background:#1e2433; border-color:#334155; color:#94a3b8; }}
  .btn-purple   {{ background:#2e1065; border-color:#4c1d95; color:#c4b5fd; }}
  /* ── Modal ── */
  .modal-overlay {{ display:none; position:fixed; inset:0; background:rgba(0,0,0,.75);
                    z-index:100; align-items:center; justify-content:center; }}
  .modal-overlay.open {{ display:flex; }}
  .modal {{ background:#151b27; border:1px solid #334155; border-radius:12px; padding:20px;
            max-width:500px; width:92%; max-height:80vh; overflow-y:auto; }}
  .modal-header {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:14px; }}
  .modal-title {{ font-weight:700; color:#f1f5f9; font-size:14px; }}
  .modal-close {{ background:none; border:none; color:#64748b; cursor:pointer; font-size:18px; }}
  .modal-close:hover {{ color:#e2e8f0; }}
  .code-block {{ background:#0a0d14; border:1px solid #1e2433; border-radius:6px;
                 padding:10px 12px; font-family:monospace; font-size:11px; color:#86efac;
                 margin:6px 0; word-break:break-all; white-space:pre-wrap; cursor:pointer; }}
  .code-block:hover {{ border-color:#334155; }}
  .code-label {{ font-size:10px; color:#64748b; margin-top:10px; margin-bottom:2px; text-transform:uppercase; }}
</style>
<script>
function sendToChat(msg) {{
  window.parent.postMessage({{ type: 'angetic_chat_query', message: msg }}, '*');
}}
function copyCode(el) {{
  navigator.clipboard.writeText(el.innerText.trim()).then(() => {{
    const prev = el.style.borderColor;
    el.style.borderColor = '#22c55e';
    setTimeout(() => el.style.borderColor = prev, 1200);
  }});
}}
function openModal(id) {{ document.getElementById(id).classList.add('open'); }}
function closeModal(id) {{ document.getElementById(id).classList.remove('open'); }}
document.addEventListener('click', e => {{
  if (e.target.classList.contains('modal-overlay')) closeModal(e.target.id);
}});
</script>
</head>
<body>
<div class="page">
{body}
</div>
</body>
</html>"""


def _sev_badge(sev: str | None) -> str:
    s = (sev or "").upper()
    cls = {"CRITICAL": "badge-red", "HIGH": "badge-orange", "MEDIUM": "badge-yellow",
           "LOW": "badge-green"}.get(s, "badge-gray")
    return f'<span class="badge {cls}">{s or "UNKNOWN"}</span>'


def _risk_badge(score: int) -> str:
    if score >= 80: cls = "badge-red"
    elif score >= 50: cls = "badge-orange"
    elif score >= 25: cls = "badge-yellow"
    else: cls = "badge-green"
    return f'<span class="badge {cls}">Risk {score}/100</span>'


def _rec_section(buttons_html: str, modals_html: str = "") -> str:
    return f"""
{modals_html}
<div class="rec-section">
  <div class="rec-title">⚡ Recommended Actions</div>
  <div class="rec-grid">{buttons_html}</div>
</div>"""


def _chat_btn(label: str, query: str, cls: str = "btn-primary") -> str:
    q = query.replace("'", "\\'")
    return f'<button class="btn {cls}" onclick="sendToChat(\'{q}\')">{label}</button>'


def _link_btn(label: str, href: str, cls: str = "btn-gray") -> str:
    return f'<a class="btn {cls}" href="{href}" target="_blank" rel="noreferrer">{label}</a>'


def _modal_btn(label: str, modal_id: str, cls: str = "btn-danger") -> str:
    return f'<button class="btn {cls}" onclick="openModal(\'{modal_id}\')">{label}</button>'


def _block_ip_modal(ip: str) -> str:
    return (
        '<div class="modal-overlay" id="block-modal">'
        '<div class="modal">'
        '<div class="modal-header">'
        '<span class="modal-title">Block IP: ' + ip + '</span>'
        '<button class="modal-close" onclick="closeModal(\'block-modal\')">&#x2715;</button>'
        '</div>'
        '<p style="color:#94a3b8;margin-bottom:12px;font-size:12px">Click any rule to copy it to clipboard.</p>'
        '<div class="code-label">Linux &mdash; iptables</div>'
        '<div class="code-block" onclick="copyCode(this)">iptables -A INPUT -s ' + ip + ' -j DROP\n'
        'iptables -A OUTPUT -d ' + ip + ' -j DROP</div>'
        '<div class="code-label">Linux &mdash; ufw</div>'
        '<div class="code-block" onclick="copyCode(this)">ufw deny from ' + ip + ' to any</div>'
        '<div class="code-label">Nginx</div>'
        '<div class="code-block" onclick="copyCode(this)">deny ' + ip + ';</div>'
        '<div class="code-label">Windows Firewall (cmd as admin)</div>'
        '<div class="code-block" onclick="copyCode(this)">netsh advfirewall firewall add rule name="Block ' + ip + '" dir=in action=block remoteip=' + ip + '/32</div>'
        '<div class="code-label">AWS &mdash; Network ACL (deny inbound)</div>'
        '<div class="code-block" onclick="copyCode(this)">aws ec2 create-network-acl-entry --network-acl-id acl-REPLACE --rule-number 10 --protocol -1 --rule-action deny --ingress --cidr-block ' + ip + '/32</div>'
        '<div style="margin-top:12px">'
        '<button class="btn btn-gray" onclick="closeModal(\'block-modal\')">Close</button>'
        '</div>'
        '</div>'
        '</div>'
    )


# ── MITRE Technique Dashboard ─────────────────────────────────────────────────

@router.get("/technique/{technique_id}", response_class=HTMLResponse)
def technique_dashboard(technique_id: str, db: Session = Depends(get_db)):
    tech = get_technique(technique_id)
    repo = RuleRepository(db)
    coverage = repo.get_mitre_coverage()
    rule_count = coverage.get("techniques", {}).get(technique_id.upper(), 0)

    if not tech:
        return HTMLResponse(_shell("Unknown Technique", f"<p>Technique {technique_id} not found in local database.</p>"))

    tactics_html = " ".join(f'<span class="tag tag-blue">{t}</span>' for t in tech["tactics"])
    platforms_html = " ".join(f'<span class="tag">{p}</span>' for p in tech["platforms"])
    subtechs_html = "".join(f'<div class="list-item mono">{s}</div>' for s in tech["sub_techniques"]) or "<p class='muted'>No sub-techniques.</p>"
    groups_html = " ".join(f'<span class="tag">{g}</span>' for g in tech["threat_groups"])
    detections_html = "".join(f'<div class="list-item"><div class="row"><div class="dot dot-blue"></div><span>{d.strip()}</span></div></div>'
                              for d in tech["detection"].split(".") if d.strip())

    chart_data = json.dumps({
        "labels": ["Rules in Library", "Community Rules (est.)", "Sub-techniques"],
        "datasets": [{"data": [rule_count, max(len(tech["sub_techniques"]), 1), len(tech["sub_techniques"])],
                      "backgroundColor": ["#3b82f6", "#22c55e", "#f97316"],
                      "borderWidth": 0}]
    })

    body = f"""
<div class="header">
  <div>
    <div class="title">{technique_id.upper()} · {tech["name"]}</div>
    <div class="subtitle">MITRE ATT&amp;CK Enterprise · <a href="{tech['url']}" target="_blank">View on MITRE ↗</a></div>
    <div style="margin-top:8px">{tactics_html}</div>
  </div>
  <div style="text-align:right">
    <div class="badge badge-blue" style="font-size:13px;padding:4px 12px">{rule_count} rule{"s" if rule_count != 1 else ""} in library</div>
    <div class="muted" style="margin-top:4px;font-size:11px">{", ".join(tech["platforms"])}</div>
  </div>
</div>

<div class="grid-2">
  <div>
    <div class="card">
      <div class="card-title">Description</div>
      <p style="color:#cbd5e1;line-height:1.6">{tech["description"]}</p>
    </div>
    <div class="card section">
      <div class="card-title">Detection Guidance</div>
      {detections_html}
    </div>
  </div>
  <div>
    <div class="card">
      <div class="card-title">Coverage Overview</div>
      <canvas id="cvgChart"></canvas>
    </div>
    <div class="card section">
      <div class="card-title">Sub-techniques</div>
      {subtechs_html}
    </div>
  </div>
</div>

<div class="grid-2 section">
  <div class="card">
    <div class="card-title">Known Threat Groups</div>
    <div style="margin-top:4px">{groups_html}</div>
  </div>
  <div class="card">
    <div class="card-title">Data Sources to Monitor</div>
    {"".join(f'<div class="list-item"><div class="row"><div class="dot dot-green"></div><span>{s}</span></div></div>' for s in tech["data_sources"])}
  </div>
</div>

<script>
new Chart(document.getElementById('cvgChart'), {{
  type: 'doughnut',
  data: {chart_data},
  options: {{ plugins: {{ legend: {{ labels: {{ color: '#94a3b8', font: {{ size: 11 }} }} }} }},
             cutout: '65%' }}
}});
</script>
{_rec_section(
    _link_btn("🧭 ATT&CK Navigator", f"https://mitre-attack.github.io/attack-navigator/enterprise/#selection={technique_id.upper()}", "btn-purple") +
    _link_btn("🔗 View on MITRE.org", tech["url"], "btn-gray") +
    _chat_btn("🔍 Find Community Rules", f"Search community Sigma rules for {technique_id.upper()}", "btn-primary") +
    _chat_btn("✍️ Create Detection Rule", f"Create a detection rule for MITRE technique {technique_id.upper()} - {tech['name']}", "btn-success") +
    _chat_btn("🔎 Who uses this technique?", f"Which threat actor groups commonly use {technique_id.upper()} {tech['name']}?", "btn-gray")
)}
"""
    return HTMLResponse(_shell(f"{technique_id} · {tech['name']}", body))


# ── IP Reputation Dashboard ───────────────────────────────────────────────────

@router.get("/ip/{ip}", response_class=HTMLResponse)
def ip_dashboard(ip: str):
    info = check_ip(ip)

    if "error" in info and not info.get("country"):
        return HTMLResponse(_shell("IP Dashboard", f"<p>Could not resolve {ip}: {info['error']}</p>"))

    risk = info.get("risk_score", 0)
    usage = info.get("usage_type", "Unknown")
    flags = info.get("risk_flags", [])
    flags_html = "".join(f'<div class="list-item"><div class="row"><div class="dot dot-orange"></div><span>{f}</span></div></div>' for f in flags) or "<p class='muted'>No risk flags detected.</p>"

    risk_color = "#ef4444" if risk >= 80 else "#f97316" if risk >= 50 else "#eab308" if risk >= 25 else "#22c55e"
    usage_badge_cls = {"Tor": "badge-red", "VPN": "badge-orange", "Cloud / Datacenter": "badge-yellow"}.get(usage, "badge-gray")

    gauge_data = json.dumps({
        "labels": ["Risk", "Safe"],
        "datasets": [{"data": [risk, 100 - risk],
                      "backgroundColor": [risk_color, "#1e2433"],
                      "borderWidth": 0}]
    })

    body = f"""
<div class="header">
  <div>
    <div class="title">IP Intelligence: {ip}</div>
    <div class="subtitle">{info.get('org', 'Unknown org')} · {info.get('hostname', '')}</div>
  </div>
  <div style="display:flex;gap:8px;align-items:center">
    <span class="badge {usage_badge_cls}">{usage}</span>
    {_risk_badge(risk)}
  </div>
</div>

<div class="grid-3">
  <div class="card" style="text-align:center">
    <div class="card-title">Location</div>
    <div class="kpi" style="font-size:22px">{info.get('country','?')}</div>
    <div class="kpi-label">{info.get('city','')}, {info.get('region','')}</div>
  </div>
  <div class="card" style="text-align:center">
    <div class="card-title">Usage Type</div>
    <div class="kpi" style="font-size:20px;color:{risk_color}">{usage}</div>
    <div class="kpi-label">{info.get('org','')[:40]}</div>
  </div>
  <div class="card" style="text-align:center">
    <div class="card-title">Timezone</div>
    <div class="kpi" style="font-size:18px">{info.get('timezone','?')}</div>
    <div class="kpi-label">Local timezone</div>
  </div>
</div>

<div class="grid-2 section">
  <div class="card">
    <div class="card-title">Risk Score</div>
    <canvas id="riskChart"></canvas>
    <div style="text-align:center;margin-top:8px">
      <span style="font-size:24px;font-weight:800;color:{risk_color}">{risk}</span>
      <span class="muted">/100</span>
    </div>
  </div>
  <div class="card">
    <div class="card-title">Risk Indicators</div>
    {flags_html}
    <div class="section">
      <div class="card-title">ASN / Network</div>
      <p class="mono" style="color:#94a3b8">{info.get('org','—')}</p>
    </div>
  </div>
</div>

<script>
new Chart(document.getElementById('riskChart'), {{
  type: 'doughnut',
  data: {gauge_data},
  options: {{ plugins: {{ legend: {{ display: false }} }}, cutout: '72%', rotation: -90, circumference: 180 }}
}});
</script>
{_rec_section(
    _modal_btn("Block This IP", "block-modal", "btn-danger") +
    _link_btn("Lookup on Shodan", f"https://www.shodan.io/host/{ip}", "btn-gray") +
    _link_btn("Report to AbuseIPDB", f"https://www.abuseipdb.com/report?ip={ip}", "btn-gray") +
    _chat_btn("Search CloudTrail for this IP", f"Search the CloudTrail logs for any activity from IP {ip}", "btn-primary") +
    _chat_btn("Who owns this IP?", f"Tell me more about the IP {ip} and its owner organisation", "btn-gray"),
    modals_html=_block_ip_modal(ip)
)}
"""
    return HTMLResponse(_shell(f"IP: {ip}", body))


# ── CVE Dashboard ─────────────────────────────────────────────────────────────

@router.get("/cve/{cve_id}", response_class=HTMLResponse)
def cve_dashboard(cve_id: str, db: Session = Depends(get_db)):
    cve_id = cve_id.upper()
    data = get_cve(cve_id)

    if "error" in data:
        return HTMLResponse(_shell("CVE Dashboard", f"<p>Could not fetch {cve_id}: {data['error']}</p>"))

    score = data.get("cvss_score") or 0
    sev = data.get("cvss_severity") or "UNKNOWN"
    score_color = "#ef4444" if score >= 9 else "#f97316" if score >= 7 else "#eab308" if score >= 4 else "#22c55e"

    products_html = "".join(f'<div class="list-item"><div class="row"><div class="dot dot-blue"></div><span class="mono">{p}</span></div></div>'
                            for p in data.get("affected_products", [])) or "<p class='muted'>Not parsed.</p>"
    refs_html = "".join(f'<div class="list-item"><a href="{r}" target="_blank" class="link mono" style="font-size:10px">{r[:70]}…</a></div>'
                        for r in data.get("references", []))

    # CVSS component scores from vector string (rough parse)
    vector = data.get("cvss_vector", "") or ""

    gauge_data = json.dumps({
        "labels": ["Score", "Remaining"],
        "datasets": [{"data": [score, 10 - score],
                      "backgroundColor": [score_color, "#1e2433"],
                      "borderWidth": 0}]
    })

    body = f"""
<div class="header">
  <div>
    <div class="title">{cve_id}</div>
    <div class="subtitle">Published: {data.get('published','?')} · Modified: {data.get('modified','?')}</div>
  </div>
  <div style="display:flex;gap:8px;align-items:center">
    {_sev_badge(sev)}
    <span class="badge badge-gray">CVSS {score}</span>
  </div>
</div>

<div class="grid-2">
  <div>
    <div class="card">
      <div class="card-title">Description</div>
      <p style="color:#cbd5e1;line-height:1.6">{data.get('description','')}</p>
    </div>
    <div class="card section">
      <div class="card-title">CVSS Vector</div>
      <p class="mono" style="color:#94a3b8;word-break:break-all">{vector or '—'}</p>
    </div>
    <div class="card section">
      <div class="card-title">Affected Products</div>
      {products_html}
    </div>
  </div>
  <div>
    <div class="card">
      <div class="card-title">CVSS Base Score</div>
      <canvas id="cveChart"></canvas>
      <div style="text-align:center;margin-top:8px">
        <span style="font-size:32px;font-weight:800;color:{score_color}">{score}</span>
        <span class="muted">/10</span>
        <div>{_sev_badge(sev)}</div>
      </div>
    </div>
    <div class="card section">
      <div class="card-title">References</div>
      {refs_html}
    </div>
  </div>
</div>

<script>
new Chart(document.getElementById('cveChart'), {{
  type: 'doughnut',
  data: {gauge_data},
  options: {{ plugins: {{ legend: {{ display: false }} }}, cutout: '70%' }}
}});
</script>
{_rec_section(
    _link_btn("📖 View on NVD", f"https://nvd.nist.gov/vuln/detail/{cve_id}", "btn-gray") +
    _link_btn("💻 Search Exploit-DB", f"https://www.exploit-db.com/search?cve={cve_id.replace('CVE-','')}", "btn-gray") +
    _link_btn("🐙 GitHub Advisory", f"https://github.com/advisories?query={cve_id}", "btn-gray") +
    _chat_btn("🔍 Find Detection Rules", f"Find detection rules in our library related to {cve_id}", "btn-primary") +
    _chat_btn("🛡️ How do I detect this?", f"How can I detect exploitation of {cve_id}? What MITRE techniques does it map to?", "btn-success") +
    _chat_btn("📋 Affected systems", f"Which of our monitored systems might be vulnerable to {cve_id}?", "btn-gray")
)}
"""
    return HTMLResponse(_shell(f"{cve_id}", body))


# ── SigmaHQ Community Rules Dashboard ────────────────────────────────────────

@router.get("/sigma/{technique_id}", response_class=HTMLResponse)
def sigma_dashboard(technique_id: str, db: Session = Depends(get_db)):
    rules = search_rules_for_technique(technique_id, GITHUB_TOKEN)
    tech = get_technique(technique_id)
    tech_name = tech["name"] if tech else technique_id

    # Also count local rules
    repo = RuleRepository(db)
    coverage = repo.get_mitre_coverage()
    local_count = coverage.get("techniques", {}).get(technique_id.upper(), 0)

    if rules and "error" in rules[0]:
        error_msg = rules[0]["error"]
        rules_html = f'<div class="card"><p style="color:#f97316">{error_msg}</p></div>'
    elif not rules:
        rules_html = '<div class="card"><p class="muted">No community rules found for this technique.</p></div>'
    else:
        rules_html = "".join(f"""
<div class="card list-item" style="margin-bottom:8px;border-radius:8px">
  <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:4px">
    <div>
      <div style="font-weight:600;color:#e2e8f0">{r['name']}</div>
      <div class="mono muted" style="margin-top:2px">{r['path']}</div>
    </div>
    <a href="{r['url']}" target="_blank" class="badge badge-blue link">View on GitHub ↗</a>
  </div>
</div>""" for r in rules)

    bar_data = json.dumps({
        "labels": ["Local Library", "Community (SigmaHQ)"],
        "datasets": [{"label": "Rules", "data": [local_count, len(rules) if not (rules and "error" in rules[0]) else 0],
                      "backgroundColor": ["#3b82f6", "#22c55e"], "borderRadius": 4, "borderWidth": 0}]
    })

    body = f"""
<div class="header">
  <div>
    <div class="title">SigmaHQ Community Rules</div>
    <div class="subtitle">{technique_id.upper()} · {tech_name}</div>
  </div>
  <div>
    <span class="badge badge-green">{len([r for r in rules if "error" not in r])} community rules</span>
    <span class="badge badge-blue" style="margin-left:4px">{local_count} local rules</span>
  </div>
</div>

<div class="grid-2">
  <div class="card">
    <div class="card-title">Coverage Comparison</div>
    <canvas id="barChart"></canvas>
  </div>
  <div class="card">
    <div class="card-title">About this Technique</div>
    {f'<p style="color:#cbd5e1;line-height:1.6">{tech["description"][:280]}…</p>' if tech else '<p class="muted">Unknown technique.</p>'}
  </div>
</div>

<div class="section">
  <div class="card-title" style="margin-bottom:8px">Community Rules from SigmaHQ/sigma</div>
  {rules_html}
</div>

<script>
new Chart(document.getElementById('barChart'), {{
  type: 'bar',
  data: {bar_data},
  options: {{
    plugins: {{ legend: {{ display: false }} }},
    scales: {{
      x: {{ ticks: {{ color: '#94a3b8' }}, grid: {{ color: '#1e2433' }} }},
      y: {{ ticks: {{ color: '#94a3b8' }}, grid: {{ color: '#1e2433' }}, beginAtZero: true }}
    }}
  }}
}});
</script>
{_rec_section(
    _link_btn("🐙 Browse SigmaHQ", f"https://github.com/SigmaHQ/sigma/search?q={technique_id}", "btn-gray") +
    _link_btn("🧭 ATT&CK Navigator", f"https://mitre-attack.github.io/attack-navigator/enterprise/#selection={technique_id}", "btn-purple") +
    _chat_btn("📖 Explain this technique", f"Tell me about MITRE technique {technique_id} and its detection guidance", "btn-primary") +
    _chat_btn("✍️ Draft a new rule", f"Create a detection rule for {technique_id} that I can add to our library", "btn-success") +
    _chat_btn("📊 Show coverage gaps", f"What MITRE techniques are we missing coverage for?", "btn-gray")
)}
"""
    return HTMLResponse(_shell(f"SigmaHQ · {technique_id}", body))


# ── Rule Library Overview Dashboard ──────────────────────────────────────────

@router.get("/overview", response_class=HTMLResponse)
def overview_dashboard(db: Session = Depends(get_db)):
    repo = RuleRepository(db)
    total = repo.get_rule_count()
    by_format = repo.get_format_distribution()
    by_severity = repo.get_severity_distribution()
    coverage = repo.get_mitre_coverage()

    sev_order = ["critical", "high", "medium", "low", "informational"]
    sev_colors = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308",
                  "low": "#22c55e", "informational": "#3b82f6"}

    sev_labels = json.dumps([s.title() for s in sev_order if s in by_severity])
    sev_values = json.dumps([by_severity.get(s, 0) for s in sev_order if s in by_severity])
    sev_colors_list = json.dumps([sev_colors.get(s, "#6b7280") for s in sev_order if s in by_severity])

    fmt_labels = json.dumps(list(by_format.keys()))
    fmt_values = json.dumps(list(by_format.values()))

    tactics = coverage.get("tactics", {})
    tac_labels = json.dumps(list(tactics.keys())[:8])
    tac_values = json.dumps(list(tactics.values())[:8])

    body = f"""
<div class="header">
  <div>
    <div class="title">Detection Library Overview</div>
    <div class="subtitle">Agentic.sec · Live snapshot</div>
  </div>
</div>

<div class="grid-3">
  <div class="card" style="text-align:center">
    <div class="card-title">Total Rules</div>
    <div class="kpi">{total}</div>
    <div class="kpi-label">detection rules</div>
  </div>
  <div class="card" style="text-align:center">
    <div class="card-title">MITRE Techniques</div>
    <div class="kpi" style="color:#3b82f6">{coverage.get('total_techniques',0)}</div>
    <div class="kpi-label">techniques covered</div>
  </div>
  <div class="card" style="text-align:center">
    <div class="card-title">Tactics Coverage</div>
    <div class="kpi" style="color:#22c55e">{len(tactics)}</div>
    <div class="kpi-label">of 14 ATT&amp;CK tactics</div>
  </div>
</div>

<div class="grid-2 section">
  <div class="card">
    <div class="card-title">Rules by Severity</div>
    <canvas id="sevChart"></canvas>
  </div>
  <div class="card">
    <div class="card-title">Rules by Format</div>
    <canvas id="fmtChart"></canvas>
  </div>
</div>

<div class="card section">
  <div class="card-title">Top Tactic Coverage (rule count)</div>
  <canvas id="tacChart"></canvas>
</div>

<script>
new Chart(document.getElementById('sevChart'), {{
  type: 'doughnut',
  data: {{ labels: {sev_labels}, datasets: [{{ data: {sev_values}, backgroundColor: {sev_colors_list}, borderWidth: 0 }}] }},
  options: {{ plugins: {{ legend: {{ labels: {{ color: '#94a3b8', font: {{ size: 11 }} }} }} }}, cutout: '60%' }}
}});
new Chart(document.getElementById('fmtChart'), {{
  type: 'pie',
  data: {{ labels: {fmt_labels}, datasets: [{{ data: {fmt_values}, backgroundColor: ['#3b82f6','#22c55e','#f97316','#a855f7'], borderWidth: 0 }}] }},
  options: {{ plugins: {{ legend: {{ labels: {{ color: '#94a3b8', font: {{ size: 11 }} }} }} }} }}
}});
new Chart(document.getElementById('tacChart'), {{
  type: 'bar',
  data: {{ labels: {tac_labels}, datasets: [{{ label: 'Rules', data: {tac_values}, backgroundColor: '#3b82f6', borderRadius: 4, borderWidth: 0 }}] }},
  options: {{
    indexAxis: 'y',
    plugins: {{ legend: {{ display: false }} }},
    scales: {{
      x: {{ ticks: {{ color: '#94a3b8' }}, grid: {{ color: '#1e2433' }}, beginAtZero: true }},
      y: {{ ticks: {{ color: '#94a3b8' }}, grid: {{ color: '#1e2433' }} }}
    }}
  }}
}});
</script>
{_rec_section(
    _link_btn("🧭 ATT&CK Navigator", "/api/v1/analytics/navigator-layer", "btn-purple") +
    _chat_btn("🗺️ Show Coverage Gaps", "What MITRE techniques are we missing coverage for?", "btn-primary") +
    _chat_btn("⊞ Find Duplicate Rules", "Are there any duplicate or overlapping rules in our library?", "btn-gray") +
    _chat_btn("⚠️ High-risk FP rules", "Which high-severity rules are most likely to generate false positives?", "btn-danger") +
    _chat_btn("🔍 Find weak rules", "Which rules have the lowest detection confidence or are most likely to be bypassed?", "btn-gray")
)}
"""
    return HTMLResponse(_shell("Library Overview", body))
