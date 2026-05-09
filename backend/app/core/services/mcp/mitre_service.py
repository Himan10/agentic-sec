"""MITRE ATT&CK MCP service — bundled technique data, no external API needed."""
from __future__ import annotations

# Curated subset of enterprise ATT&CK techniques (ID → metadata).
# Enough for rich dashboards on the most common detections.
TECHNIQUES: dict[str, dict] = {
    "T1078": {
        "name": "Valid Accounts",
        "tactics": ["Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"],
        "platforms": ["Windows", "Linux", "macOS", "Cloud"],
        "description": "Adversaries may obtain and abuse credentials of existing accounts to gain Initial Access, Persistence, Privilege Escalation, or Defense Evasion. Compromised credentials may be used to bypass access controls placed on various resources on systems within the network.",
        "detection": "Monitor for unusual account usage patterns. Alert on logins from new geolocations, impossible travel, or off-hours access. Audit account creation and privilege changes. Enable MFA and review accounts that bypass it.",
        "data_sources": ["Authentication logs", "User account monitoring", "Process creation logs"],
        "sub_techniques": ["T1078.001 - Default Accounts", "T1078.002 - Domain Accounts", "T1078.003 - Local Accounts", "T1078.004 - Cloud Accounts"],
        "threat_groups": ["APT28", "APT29", "Lazarus Group", "FIN7", "Carbanak", "menuPass"],
        "mitigations": ["Multi-factor Authentication", "Password Policies", "Privileged Account Management"],
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactics": ["Execution"],
        "platforms": ["Windows", "Linux", "macOS", "Network"],
        "description": "Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. These interfaces and languages provide ways of interacting with computer systems and are a common feature across many different platforms.",
        "detection": "Monitor for script execution events, especially from unusual parent processes. Look for encoded commands, obfuscated scripts, and execution from temp directories or user-writable paths.",
        "data_sources": ["Process creation", "Script execution", "Command execution"],
        "sub_techniques": ["T1059.001 - PowerShell", "T1059.002 - AppleScript", "T1059.003 - Windows Command Shell", "T1059.006 - Python", "T1059.007 - JavaScript"],
        "threat_groups": ["APT32", "Lazarus Group", "FIN6", "Carbanak"],
        "mitigations": ["Execution Prevention", "Code Signing", "Disable or Remove Feature or Program"],
        "url": "https://attack.mitre.org/techniques/T1059/",
    },
    "T1003": {
        "name": "OS Credential Dumping",
        "tactics": ["Credential Access"],
        "platforms": ["Windows", "Linux", "macOS"],
        "description": "Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. Credentials can be obtained from OS caches, memory, or structures.",
        "detection": "Monitor for access to LSASS memory, SAM registry hive, NTDS.dit file, and shadow copies. Alert on execution of known credential dumping tools like Mimikatz, ProcDump targeting lsass.exe.",
        "data_sources": ["Process access", "Windows Registry", "File access", "Process creation"],
        "sub_techniques": ["T1003.001 - LSASS Memory", "T1003.002 - Security Account Manager", "T1003.003 - NTDS", "T1003.008 - /etc/passwd and /etc/shadow"],
        "threat_groups": ["APT28", "APT29", "Lazarus Group", "menuPass", "Scattered Spider"],
        "mitigations": ["Credential Access Protection", "Privileged Account Management", "User Account Control"],
        "url": "https://attack.mitre.org/techniques/T1003/",
    },
    "T1021": {
        "name": "Remote Services",
        "tactics": ["Lateral Movement"],
        "platforms": ["Windows", "Linux", "macOS"],
        "description": "Adversaries may use Valid Accounts to log into a service that accepts remote connections. The adversary may then perform actions as the logged-on user. Common remote services include RDP, SMB, WinRM, SSH.",
        "detection": "Monitor for remote login events from unusual sources. Look for lateral movement patterns — rapid sequential logins across multiple hosts from the same account.",
        "data_sources": ["Network traffic", "Authentication logs", "Process creation"],
        "sub_techniques": ["T1021.001 - Remote Desktop Protocol", "T1021.002 - SMB/Windows Admin Shares", "T1021.003 - DCOM", "T1021.004 - SSH", "T1021.006 - Windows Remote Management"],
        "threat_groups": ["APT28", "FIN7", "Wizard Spider", "Sandworm"],
        "mitigations": ["Network Segmentation", "Multi-factor Authentication", "Limit Access to Resource Over Network"],
        "url": "https://attack.mitre.org/techniques/T1021/",
    },
    "T1053": {
        "name": "Scheduled Task/Job",
        "tactics": ["Execution", "Persistence", "Privilege Escalation"],
        "platforms": ["Windows", "Linux", "macOS", "Cloud"],
        "description": "Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution of malicious code. Scheduled tasks may be used for persistence, execution, or privilege escalation.",
        "detection": "Monitor for creation of scheduled tasks, especially from unusual processes or at unusual times. Review task contents for suspicious commands or encoded payloads.",
        "data_sources": ["Scheduled job creation", "Process creation", "File creation"],
        "sub_techniques": ["T1053.001 - At", "T1053.002 - At (Linux)", "T1053.003 - Cron", "T1053.005 - Scheduled Task"],
        "threat_groups": ["APT29", "Lazarus Group", "FIN6", "Ryuk"],
        "mitigations": ["Operating System Configuration", "Privileged Account Management"],
        "url": "https://attack.mitre.org/techniques/T1053/",
    },
    "T1055": {
        "name": "Process Injection",
        "tactics": ["Defense Evasion", "Privilege Escalation"],
        "platforms": ["Windows", "Linux", "macOS"],
        "description": "Adversaries may inject code into processes in order to evade process-based defenses and potentially elevate privileges. Running code in the context of another process may allow access to the process's memory or security context.",
        "detection": "Monitor for suspicious calls to VirtualAllocEx, WriteProcessMemory, CreateRemoteThread. Look for processes with unusual parent-child relationships and unsigned code injection.",
        "data_sources": ["Process access", "OS API execution", "Process creation"],
        "sub_techniques": ["T1055.001 - Dynamic-link Library Injection", "T1055.002 - Portable Executable Injection", "T1055.012 - Process Hollowing"],
        "threat_groups": ["APT28", "APT41", "Cobalt Group", "FIN7"],
        "mitigations": ["Behavior Prevention on Endpoint", "Privileged Account Management"],
        "url": "https://attack.mitre.org/techniques/T1055/",
    },
    "T1566": {
        "name": "Phishing",
        "tactics": ["Initial Access"],
        "platforms": ["Windows", "Linux", "macOS", "Cloud"],
        "description": "Adversaries may send phishing messages to gain access to victim systems. All forms of phishing are electronically delivered social engineering. Phishing can be targeted, known as spearphishing.",
        "detection": "Monitor email gateway logs for suspicious attachments and links. Look for execution of Office macros, script execution from email clients, and new process creation from mail client processes.",
        "data_sources": ["Email gateway logs", "File creation", "Process creation", "Network traffic"],
        "sub_techniques": ["T1566.001 - Spearphishing Attachment", "T1566.002 - Spearphishing Link", "T1566.003 - Spearphishing via Service"],
        "threat_groups": ["APT28", "APT29", "Lazarus Group", "TA505", "Wizard Spider"],
        "mitigations": ["Anti-Phishing Training", "Email Filtering", "Software Configuration"],
        "url": "https://attack.mitre.org/techniques/T1566/",
    },
    "T1190": {
        "name": "Exploit Public-Facing Application",
        "tactics": ["Initial Access"],
        "platforms": ["Windows", "Linux", "macOS", "Network", "Cloud"],
        "description": "Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. Weaknesses in web applications, databases, or other internet-accessible services may be exploited.",
        "detection": "Monitor web application logs for anomalous requests, error spikes, and unexpected command execution. Look for web shell creation and unusual child processes spawned by web servers.",
        "data_sources": ["Application log", "Network traffic", "Process creation"],
        "sub_techniques": [],
        "threat_groups": ["APT28", "APT40", "Sandworm", "Hafnium"],
        "mitigations": ["Application Isolation and Sandboxing", "Exploit Protection", "Vulnerability Scanning"],
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "T1110": {
        "name": "Brute Force",
        "tactics": ["Credential Access"],
        "platforms": ["Windows", "Linux", "macOS", "Cloud", "Network"],
        "description": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password, an adversary may opt to guess, try common passwords, or use systematic approaches.",
        "detection": "Monitor for multiple failed authentication attempts, especially across many accounts from a single source or across multiple sources for a single account. Set lockout policies and monitor them.",
        "data_sources": ["Authentication logs", "User account modification"],
        "sub_techniques": ["T1110.001 - Password Guessing", "T1110.002 - Password Cracking", "T1110.003 - Password Spraying", "T1110.004 - Credential Stuffing"],
        "threat_groups": ["APT28", "Scattered Spider", "Storm-0558"],
        "mitigations": ["Account Lockout Policy", "Multi-factor Authentication", "Password Policies"],
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1087": {
        "name": "Account Discovery",
        "tactics": ["Discovery"],
        "platforms": ["Windows", "Linux", "macOS", "Cloud"],
        "description": "Adversaries may attempt to get a listing of accounts on a system or within an environment. This information can help adversaries determine which accounts exist to aid in follow-on behavior.",
        "detection": "Monitor for execution of commands like net user, net localgroup, Get-LocalUser, and cloud API calls like ListUsers, ListRoles. Correlate with other discovery activity for context.",
        "data_sources": ["Command execution", "Process creation", "Cloud API calls"],
        "sub_techniques": ["T1087.001 - Local Account", "T1087.002 - Domain Account", "T1087.003 - Email Account", "T1087.004 - Cloud Account"],
        "threat_groups": ["APT32", "APT41", "FIN6"],
        "mitigations": ["Operating System Configuration", "User Account Management"],
        "url": "https://attack.mitre.org/techniques/T1087/",
    },
    "T1530": {
        "name": "Data from Cloud Storage",
        "tactics": ["Collection"],
        "platforms": ["SaaS", "IaaS"],
        "description": "Adversaries may access data from improperly secured cloud storage. Many cloud service providers offer solutions for online data storage. Adversaries may also obtain leaked credentials in source repositories that can be used to access cloud storage.",
        "detection": "Monitor cloud storage access logs for unusual access patterns, especially GetObject calls on sensitive buckets from unexpected IAM principals or IP addresses.",
        "data_sources": ["Cloud storage access", "Cloud API calls"],
        "sub_techniques": [],
        "threat_groups": ["APT41", "UNC2452", "Scattered Spider"],
        "mitigations": ["Encrypt Sensitive Information", "Audit", "User Account Management"],
        "url": "https://attack.mitre.org/techniques/T1530/",
    },
    "T1098": {
        "name": "Account Manipulation",
        "tactics": ["Persistence", "Privilege Escalation"],
        "platforms": ["Windows", "Linux", "macOS", "Cloud"],
        "description": "Adversaries may manipulate accounts to maintain and/or elevate access to victim systems. Account manipulation may consist of any action that preserves adversary access to a compromised account, such as modifying credentials or permission groups.",
        "detection": "Monitor for account changes including password resets, role/policy assignments, and MFA modifications, especially on admin accounts. Alert on CreateAccessKey, AttachUserPolicy, and similar events.",
        "data_sources": ["User account modification", "Cloud API calls"],
        "sub_techniques": ["T1098.001 - Additional Cloud Credentials", "T1098.003 - Additional Cloud Roles"],
        "threat_groups": ["APT29", "Scattered Spider", "UNC2452"],
        "mitigations": ["Multi-factor Authentication", "Privileged Account Management"],
        "url": "https://attack.mitre.org/techniques/T1098/",
    },
}


def get_technique(technique_id: str) -> dict | None:
    tid = technique_id.upper().strip()
    # Handle sub-technique lookup (T1078.001 → return parent + note sub)
    base = tid.split(".")[0]
    return TECHNIQUES.get(tid) or TECHNIQUES.get(base)


def search_techniques(query: str) -> list[dict]:
    q = query.lower()
    results = []
    for tid, t in TECHNIQUES.items():
        if (q in t["name"].lower() or
                q in t["description"].lower() or
                any(q in tac.lower() for tac in t["tactics"])):
            results.append({"id": tid, **t})
    return results[:8]


def get_all_technique_ids() -> list[str]:
    return list(TECHNIQUES.keys())
