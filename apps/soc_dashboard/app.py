from flask import Flask, render_template, jsonify, request, redirect, url_for, Response, send_file
import pyodbc
from collections import Counter, defaultdict
from email.message import EmailMessage
from email.utils import parseaddr
import hmac
import mimetypes
import os
import smtplib
import sys
import ipaddress
import time
import json
import re
import secrets
import shutil
import subprocess
import tempfile
import zipfile
from datetime import datetime, timedelta
from html import escape as html_escape
from pathlib import Path

from jinja2 import Environment, select_autoescape

sys.path.append("/home/cowrie/cowrie")
from services.threat_intel import lookup_abuseipdb
from services.detection_taxonomy import map_owasp_top10
from services.siem_report_logic import classify_cowrie_event, severity_from_score
from services.sql_config import SENTINELLOGS_CONN_STR
from ingestion.insert_logs import STATIC_IP_GEO, profile_to_geo

app = Flask(__name__)

def env_flag(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).lower() in {"1", "true", "yes", "on"}

app.secret_key = os.getenv("SOC_DASHBOARD_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = os.getenv("SOC_DASHBOARD_SESSION_SAMESITE", "Lax")
app.config["SESSION_COOKIE_SECURE"] = env_flag("SOC_DASHBOARD_SESSION_SECURE", "0")

SOC_DASHBOARD_AUTH_ENABLED = env_flag("SOC_DASHBOARD_AUTH_ENABLED", "0")
SOC_DASHBOARD_USERNAME = os.getenv("SOC_DASHBOARD_USERNAME", "socadmin")
SOC_DASHBOARD_PASSWORD = os.getenv("SOC_DASHBOARD_PASSWORD")
if SOC_DASHBOARD_AUTH_ENABLED and not SOC_DASHBOARD_PASSWORD:
    SOC_DASHBOARD_PASSWORD = secrets.token_urlsafe(18)
    print(
        "[soc_dashboard] Generated temporary analyst password for HTTP Basic Auth. "
        "Set SOC_DASHBOARD_PASSWORD to override it."
    )
    print(f"[soc_dashboard] Username: {SOC_DASHBOARD_USERNAME}")
    print(f"[soc_dashboard] Password: {SOC_DASHBOARD_PASSWORD}")

CACHE_TTL_SECONDS = 300
USE_MOCK_THREAT_INTEL = os.getenv("SOC_USE_MOCK_THREAT_INTEL", "1").lower() in {"1", "true", "yes"}
THREAT_INTEL_CACHE = {}
SCHEDULE_CHECK_LAST = 0
DEFENDER_LOCATION = {
    "name": os.getenv("SOC_DEFENDER_LABEL", "Sentinel SOC Lab"),
    "lat": float(os.getenv("SOC_DEFENDER_LAT", "3.1390")),
    "lon": float(os.getenv("SOC_DEFENDER_LON", "101.6869")),
}
COUNTRY_MAP_POINTS = {
    "US": {"country": "United States", "country_code": "US", "region": "United States", "city": "United States", "latitude": 39.8283, "longitude": -98.5795},
    "UNITED STATES": {"country": "United States", "country_code": "US", "region": "United States", "city": "United States", "latitude": 39.8283, "longitude": -98.5795},
    "DE": {"country": "Germany", "country_code": "DE", "region": "Germany", "city": "Germany", "latitude": 51.1657, "longitude": 10.4515},
    "GERMANY": {"country": "Germany", "country_code": "DE", "region": "Germany", "city": "Germany", "latitude": 51.1657, "longitude": 10.4515},
    "JP": {"country": "Japan", "country_code": "JP", "region": "Japan", "city": "Japan", "latitude": 36.2048, "longitude": 138.2529},
    "JAPAN": {"country": "Japan", "country_code": "JP", "region": "Japan", "city": "Japan", "latitude": 36.2048, "longitude": 138.2529},
    "BR": {"country": "Brazil", "country_code": "BR", "region": "Brazil", "city": "Brazil", "latitude": -14.2350, "longitude": -51.9253},
    "BRAZIL": {"country": "Brazil", "country_code": "BR", "region": "Brazil", "city": "Brazil", "latitude": -14.2350, "longitude": -51.9253},
    "IN": {"country": "India", "country_code": "IN", "region": "India", "city": "India", "latitude": 20.5937, "longitude": 78.9629},
    "INDIA": {"country": "India", "country_code": "IN", "region": "India", "city": "India", "latitude": 20.5937, "longitude": 78.9629},
    "GB": {"country": "United Kingdom", "country_code": "GB", "region": "United Kingdom", "city": "United Kingdom", "latitude": 55.3781, "longitude": -3.4360},
    "UNITED KINGDOM": {"country": "United Kingdom", "country_code": "GB", "region": "United Kingdom", "city": "United Kingdom", "latitude": 55.3781, "longitude": -3.4360},
    "AU": {"country": "Australia", "country_code": "AU", "region": "Australia", "city": "Australia", "latitude": -25.2744, "longitude": 133.7751},
    "AUSTRALIA": {"country": "Australia", "country_code": "AU", "region": "Australia", "city": "Australia", "latitude": -25.2744, "longitude": 133.7751},
    "ZA": {"country": "South Africa", "country_code": "ZA", "region": "South Africa", "city": "South Africa", "latitude": -30.5595, "longitude": 22.9375},
    "SOUTH AFRICA": {"country": "South Africa", "country_code": "ZA", "region": "South Africa", "city": "South Africa", "latitude": -30.5595, "longitude": 22.9375},
    "CA": {"country": "Canada", "country_code": "CA", "region": "Canada", "city": "Canada", "latitude": 56.1304, "longitude": -106.3468},
    "CANADA": {"country": "Canada", "country_code": "CA", "region": "Canada", "city": "Canada", "latitude": 56.1304, "longitude": -106.3468},
    "FR": {"country": "France", "country_code": "FR", "region": "France", "city": "France", "latitude": 46.2276, "longitude": 2.2137},
    "FRANCE": {"country": "France", "country_code": "FR", "region": "France", "city": "France", "latitude": 46.2276, "longitude": 2.2137},
    "SG": {"country": "Singapore", "country_code": "SG", "region": "Singapore", "city": "Singapore", "latitude": 1.3521, "longitude": 103.8198},
    "SINGAPORE": {"country": "Singapore", "country_code": "SG", "region": "Singapore", "city": "Singapore", "latitude": 1.3521, "longitude": 103.8198},
    "NL": {"country": "Netherlands", "country_code": "NL", "region": "Netherlands", "city": "Netherlands", "latitude": 52.1326, "longitude": 5.2913},
    "NETHERLANDS": {"country": "Netherlands", "country_code": "NL", "region": "Netherlands", "city": "Netherlands", "latitude": 52.1326, "longitude": 5.2913},
    "RU": {"country": "Russia", "country_code": "RU", "region": "Russia", "city": "Russia", "latitude": 61.5240, "longitude": 105.3188},
    "RUSSIA": {"country": "Russia", "country_code": "RU", "region": "Russia", "city": "Russia", "latitude": 61.5240, "longitude": 105.3188},
    "RUSSIAN FEDERATION": {"country": "Russia", "country_code": "RU", "region": "Russia", "city": "Russia", "latitude": 61.5240, "longitude": 105.3188},
    "MY": {"country": "Malaysia", "country_code": "MY", "region": "Malaysia", "city": "Malaysia", "latitude": 4.2105, "longitude": 101.9758},
    "MALAYSIA": {"country": "Malaysia", "country_code": "MY", "region": "Malaysia", "city": "Malaysia", "latitude": 4.2105, "longitude": 101.9758},
}
MOCK_THREAT_INTEL = {
    "8.8.8.8": {
        "source": "Mock Demo",
        "abuse_confidence": 12,
        "total_reports": 3,
        "last_reported_at": "2026-04-20T09:30:00Z",
        "isp": "Google LLC",
        "usage_type": "Public DNS Resolver",
        "country_name": "United States",
        "is_whitelisted": "False",
    },
    "1.1.1.1": {
        "source": "Mock Demo",
        "abuse_confidence": 5,
        "total_reports": 1,
        "last_reported_at": "2026-04-19T16:45:00Z",
        "isp": "Cloudflare, Inc.",
        "usage_type": "Public DNS Resolver",
        "country_name": "Australia",
        "is_whitelisted": "True",
    },
}

TIMELINE_COLORS = {
    "Informational": "#9ca3af",
    "LOW": "#9ca3af",
    "MEDIUM": "#f59e0b",
    "HIGH": "#ef4444",
    "CRITICAL": "#b91c1c",
}

ATTACK_BEHAVIOR_SIGNATURES = [
    {
        "match_attack_types": {"Network Traffic", "Normal Interaction"},
        "label": "Informational",
        "timeline_color": TIMELINE_COLORS["Informational"],
        "kill_chain_stage": "Delivery",
        "mitre_tactic": "None",
        "mitre_technique": "N/A",
        "weight": 0,
        "description": "Routine web interaction observed.",
    },
    {
        "match_eventids": {"/robots.txt", "/admin_backup/", "/api/debug/build-info"},
        "label": "Reconnaissance",
        "timeline_color": TIMELINE_COLORS["MEDIUM"],
        "kill_chain_stage": "Reconnaissance",
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "T1595 - Active Scanning",
        "weight": 18,
        "description": "Visited decoy discovery paths and hidden resources.",
    },
    {
        "match_attack_types": {"Scanner Probe", "Reconnaissance", "Port Scan / Reconnaissance", "Service Enumeration"},
        "label": "Reconnaissance",
        "timeline_color": TIMELINE_COLORS["MEDIUM"],
        "kill_chain_stage": "Reconnaissance",
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "T1595 - Active Scanning",
        "weight": 15,
        "description": "Enumerated exposed services and application paths.",
    },
    {
        "match_attack_types": {"SQL Injection", "Cross-Site Scripting", "Path Traversal", "Command Injection"},
        "label": "Threat",
        "timeline_color": TIMELINE_COLORS["HIGH"],
        "kill_chain_stage": "Exploitation",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190 - Exploit Public-Facing Application",
        "weight": 30,
        "description": "Triggered an application-layer exploit attempt.",
    },
    {
        "match_attack_types": {"Brute Force", "Credential Stuffing", "Unauthorized Login"},
        "label": "Threat",
        "timeline_color": TIMELINE_COLORS["HIGH"],
        "kill_chain_stage": "Initial Access",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110 - Brute Force / T1110.004 - Credential Stuffing / T1078 - Valid Accounts",
        "weight": 26,
        "description": "Attempted or achieved access with credentials.",
    },
    {
        "match_attack_types": {"Malicious File Upload", "Payload Execution", "Malicious Command Execution"},
        "label": "Threat",
        "timeline_color": TIMELINE_COLORS["CRITICAL"],
        "kill_chain_stage": "Installation",
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059 - Command and Scripting Interpreter",
        "weight": 34,
        "description": "Delivered or executed hostile payload content.",
    },
    {
        "match_attack_types": {"Credential Access", "Command Execution"},
        "label": "Threat",
        "timeline_color": TIMELINE_COLORS["CRITICAL"],
        "kill_chain_stage": "Actions on Objectives",
        "mitre_tactic": "Collection",
        "mitre_technique": "T1005 - Data from Local System",
        "weight": 28,
        "description": "Attempted sensitive discovery or follow-on objectives.",
    },
    {
        "match_attack_types": {"Abnormal Traffic", "DDoS / Traffic Flood"},
        "label": "Threat",
        "timeline_color": TIMELINE_COLORS["HIGH"],
        "kill_chain_stage": "Actions on Objectives",
        "mitre_tactic": "Impact",
        "mitre_technique": "T1498 - Network Denial of Service",
        "weight": 32,
        "description": "Generated abnormal request volume consistent with flooding.",
    },
]

RECON_KEYWORDS = [
    "robots.txt",
    "id=",
    ".env",
    "phpinfo()",
    "phpinfo",
    "dirbuster",
    "gobuster",
    "directory",
    "scan",
    "backup",
]

INTRUSION_KEYWORDS = [
    "' or 1=1",
    "\" or 1=1",
    "union select",
    "<script>",
    "alert(",
    "admin'--",
    "admin' --",
]

ACTIONS_KEYWORDS = [
    "; whoami",
    "cat /etc/passwd",
    "wget",
    "curl",
    "chmod +x",
]

CONN_STR = SENTINELLOGS_CONN_STR

def build_unauthorized_response():
    response = Response("Authentication required", 401)
    response.headers["WWW-Authenticate"] = 'Basic realm="Sentinel SOC Dashboard"'
    return response

def is_authorized_dashboard_request() -> bool:
    auth = request.authorization
    if not auth:
        return False
    return hmac.compare_digest(auth.username or "", SOC_DASHBOARD_USERNAME) and hmac.compare_digest(
        auth.password or "",
        SOC_DASHBOARD_PASSWORD or "",
    )

@app.before_request
def enforce_dashboard_auth():
    if not SOC_DASHBOARD_AUTH_ENABLED:
        return None

    path = request.path or "/"
    if path.startswith("/static/") or path == "/favicon.ico":
        return None

    if is_authorized_dashboard_request():
        return None

    return build_unauthorized_response()

def build_default_threat_intel(source="Not Queried"):
    return {
        "source": source,
        "abuse_confidence": 0,
        "total_reports": 0,
        "last_reported_at": "",
        "isp": "",
        "usage_type": "",
        "country_name": "",
        "is_whitelisted": "Unknown",
    }

def get_defender_location():
    return {
        "name": DEFENDER_LOCATION["name"],
        "lat": DEFENDER_LOCATION["lat"],
        "lon": DEFENDER_LOCATION["lon"],
    }

def get_country_map_point(country="", country_code=""):
    for value in [country_code, country]:
        key = (value or "").strip().upper()
        if key in COUNTRY_MAP_POINTS:
            return COUNTRY_MAP_POINTS[key]
    return None

def is_local_ip(ip: str) -> bool:
    if not ip:
        return False
    if ip.startswith("192.168"):
        return True
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private or ip_obj.is_loopback
    except Exception:
        return False

def normalize_ip(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except Exception:
        return ""

def get_cached_threat_intel(ip: str):
    cached_entry = THREAT_INTEL_CACHE.get(ip)
    if not cached_entry:
        return None
    if cached_entry["expires_at"] < time.time():
        THREAT_INTEL_CACHE.pop(ip, None)
        return None
    return cached_entry["result"]

def set_cached_threat_intel(ip: str, result: dict):
    THREAT_INTEL_CACHE[ip] = {
        "result": result,
        "expires_at": time.time() + CACHE_TTL_SECONDS,
    }

def build_manual_threat_intel_result(ip: str):
    ip = (ip or "").strip()
    if not ip:
        return {"status": "error", "message": "IP address is required."}, 400

    if ip.startswith("192.168"):
        return {"status": "Internal", "ip": ip}, 200

    if is_local_ip(ip):
        return {
            "status": "Internal",
            "ip": ip,
            "result": {
                **build_default_threat_intel("Internal"),
                "country_name": "Lab / Internal",
                "usage_type": "Private Network",
            },
            "cached": False,
        }, 200

    cached_result = get_cached_threat_intel(ip)
    if cached_result:
        return {
            "status": "ok",
            "ip": ip,
            "result": cached_result,
            "cached": True,
        }, 200

    if USE_MOCK_THREAT_INTEL:
        result = MOCK_THREAT_INTEL.get(
            ip,
            {
                **build_default_threat_intel("Mock Demo"),
                "isp": "Demo ISP",
                "usage_type": "Demo Traffic",
                "country_name": "Demo Region",
            },
        )
    else:
        result = lookup_abuseipdb(ip)

    set_cached_threat_intel(ip, result)
    return {
        "status": "ok",
        "ip": ip,
        "result": result,
        "cached": False,
    }, 200

def infer_attack_type(eventid, command_input, risk_level):
    cmd = (command_input or "").lower()
    eventid = eventid or ""
    risk_level = (risk_level or "").upper()

    if eventid == "cowrie.login.failed":
        return "Normal Interaction"
    if eventid == "cowrie.login.success":
        return "Unauthorized Login"

    if any(x in cmd for x in ["wget", "curl", "chmod +x", "python3", "bash"]):
        return "Payload Execution"

    if any(x in cmd for x in ["cat /etc/passwd", "shadow", ".env", "mysql", "conf.d"]):
        return "Credential Access"

    if any(x in cmd for x in ["whoami", "uname", "ifconfig", "netstat", "pwd", "ls", "find"]):
            return "Reconnaissance"

    if eventid == "cowrie.command.input":
        if risk_level == "CRITICAL":
            return "Malicious Command Execution"
        return "Command Execution"

    return "Other"

def infer_owasp_top10(source, attack_type, eventid="", payload="", method="", login_success=None):
    return map_owasp_top10(
        source=source,
        attack_type=attack_type,
        eventid=eventid,
        payload=payload,
        path=eventid,
        method=method,
        login_success=login_success,
    )["label"]

def map_report_owasp_top10(attack_type, eventid="", payload=""):
    normalized_attack_type = attack_type or infer_attack_type(eventid, payload, "")
    fallback_map = {
        "Brute Force Login Attempt": "A07:2021 - Identification and Authentication Failures",
        "Successful Unauthorized Login": "A07:2021 - Identification and Authentication Failures",
        "Credential or Privilege Probe": "A07:2021 - Identification and Authentication Failures",
        "Payload Execution": "A03:2021 - Injection",
        "Command and Control": "A03:2021 - Injection",
        "Destructive Command": "A03:2021 - Injection",
        "Persistence Attempt": "A05:2021 - Security Misconfiguration",
        "Lateral Movement Attempt": "A05:2021 - Security Misconfiguration",
        "Reconnaissance": "A05:2021 - Security Misconfiguration",
        "Suspicious Activity": "A05:2021 - Security Misconfiguration",
        "Low-Risk Interaction": "N/A - No Direct Mapping",
    }
    mapped = infer_owasp_top10(
        source="SSH",
        attack_type=normalized_attack_type,
        eventid=eventid,
        payload=payload,
    )
    if mapped != "N/A - No Direct Mapping":
        return mapped
    return fallback_map.get(normalized_attack_type, mapped)

def map_mitre_attack(attack_type="", attack_phase="", eventid="", command=""):
    attack_type_l = (attack_type or "").lower()
    attack_phase_l = (attack_phase or "").lower()
    eventid_l = (eventid or "").lower()
    command_l = (command or "").lower()

    rules = [
        (
            any(marker in command_l for marker in ["nc ", "netcat", "/dev/tcp", "bash -i", "reverse shell", "0>&1"])
            or "command and control" in attack_type_l
            or "command and control" in attack_phase_l,
            "Command and Control",
            "T1071 - Application Layer Protocol",
        ),
        (
            any(marker in command_l for marker in ["wget", "curl", "chmod", "bash", " sh", "python", "perl", "php "])
            or "payload execution" in attack_type_l
            or attack_phase_l == "execution",
            "Execution",
            "T1059 - Command and Scripting Interpreter",
        ),
        (
            any(marker in command_l for marker in ["sudo", " su", "passwd", "/etc/shadow", "/etc/passwd"])
            or "credential" in attack_type_l
            or attack_phase_l == "credential access",
            "Credential Access",
            "T1003 - OS Credential Dumping",
        ),
        (
            any(marker in command_l for marker in ["crontab", "systemctl", "service ", "rc.local", "init.d", ".bashrc", "authorized_keys"])
            or "persistence" in attack_type_l
            or attack_phase_l == "persistence",
            "Persistence",
            "T1053 - Scheduled Task/Job",
        ),
        (
            any(marker in command_l for marker in ["ssh ", "scp ", "rsync ", "sftp "])
            or "lateral" in attack_type_l
            or attack_phase_l == "lateral movement",
            "Lateral Movement",
            "T1021 - Remote Services",
        ),
        (
            any(marker in command_l for marker in ["rm -rf", "shutdown", "reboot", "mkfs", "dd "])
            or "destructive" in attack_type_l
            or attack_phase_l == "impact",
            "Impact",
            "T1485 - Data Destruction",
        ),
        (
            "login.success" in eventid_l
            or "successful unauthorized login" in attack_type_l
            or (
                attack_phase_l == "initial access"
                and "login.failed" not in eventid_l
                and "brute force" not in attack_type_l
            ),
            "Initial Access",
            "T1078 - Valid Accounts",
        ),
        (
            "login.failed" in eventid_l
            or "brute force" in attack_type_l,
            "Credential Access",
            "T1110 - Brute Force",
        ),
        (
            "recon" in attack_type_l
            or attack_phase_l == "reconnaissance",
            "Reconnaissance",
            "T1595 - Active Scanning",
        ),
    ]

    for matched, tactic, technique in rules:
        if matched:
            return {"tactic": tactic, "technique": technique, "label": f"{technique} ({tactic})"}

    return {"tactic": "Unknown", "technique": "N/A", "label": "N/A - No Direct Mapping"}

def parse_event_timestamp(value):
    if not value:
        return None
    if isinstance(value, datetime):
        return value

    text = str(value).strip()
    if not text:
        return None

    iso_text = text.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(iso_text)
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None

def format_attack_profile_time(value):
    parsed = parse_event_timestamp(value)
    include_date = parsed is not None
    if parsed is None:
        text = str(value or "").strip()
        for fmt in ("%H:%M:%S.%f", "%H:%M:%S"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return str(value or "N/A")
    if parsed.microsecond >= 500000:
        parsed += timedelta(seconds=1)
    return parsed.replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S" if include_date else "%H:%M:%S")

def extract_uploaded_filename(payload):
    payload = (payload or "").strip()
    if "filename=" not in payload:
        return ""
    return payload.split("filename=", 1)[1].strip().strip('"').strip("'")

def classify_attack_stage(attack):
    attack_type = attack.get("attack_type") or "Unknown"
    attack_type_lower = attack_type.lower()
    eventid = (attack.get("eventid") or "").lower()
    payload = (attack.get("payload") or "").lower()

    if attack_type in {"Network Traffic", "Normal Interaction"}:
        return {
            "stage": "",
            "step": "",
            "description": "Routine traffic with no assigned attack stage.",
        }

    if attack_type in ["Port Scan / Reconnaissance", "Scanner Probe", "Reconnaissance"] or eventid == "network.scan" or "scan" in attack_type_lower:
        return {
            "stage": "Recon",
            "step": "Step A",
            "description": "Scouted exposed services and entry points.",
        }

    if attack_type in ["Brute Force", "Credential Stuffing", "Unauthorized Login"] or eventid in ["cowrie.login.failed", "cowrie.login.success", "/login"] or "unauthorized login" in attack_type_lower:
        return {
            "stage": "Intrusion",
            "step": "Step B",
            "description": "Attempted to gain access with credentials.",
        }

    if (
        attack_type in ["Malicious File Upload", "Payload Execution", "Malicious Command Execution"]
        or "sql injection" in attack_type_lower
        or "xss" in attack_type_lower
        or "cross-site" in attack_type_lower
        or "directory traversal" in attack_type_lower
        or "path traversal" in attack_type_lower
        or "sql injection" in eventid
        or "xss" in eventid
        or "cross-site" in eventid
        or "directory traversal" in eventid
        or "path traversal" in eventid
        or "sql" in payload and "inject" in payload
    ):
        return {
            "stage": "Payload",
            "step": "Step C",
            "description": "Delivered or executed a malicious payload.",
        }

    if attack_type in ["Credential Access", "Command Execution"] or "command injection" in attack_type_lower or "command injection" in eventid or "cmd" in eventid:
        return {
            "stage": "Actions on Objective",
            "step": "Step D",
            "description": "Performed follow-on actions after access.",
        }

    return {
        "stage": "Unknown",
        "step": "Step ?",
        "description": "Observed additional attacker activity.",
    }

def summarize_attack_action(attack):
    attack_type = attack.get("attack_type") or "Unknown"
    source = attack.get("source") or "Unknown"
    eventid = attack.get("eventid") or ""
    payload = (attack.get("payload") or "").strip()

    if eventid == "network.scan":
        return payload or "Scanned a network port."
    if attack_type == "Scanner Probe":
        return f"Probed web endpoint {eventid or payload or '/'}."
    if attack_type == "Brute Force" and source == "SSH":
        return "Attempted SSH password brute force."
    if attack_type == "Brute Force" and source == "WEB":
        return "Attempted repeated web login abuse."
    if attack_type == "Credential Stuffing":
        return "Rotated through multiple usernames to test stolen credentials."
    if attack_type == "Unauthorized Login" and source == "SSH":
        return "Authenticated successfully against the SSH honeypot."
    if attack_type == "Unauthorized Login" and source == "WEB":
        return "Logged in with planted web credentials."
    if attack_type == "Malicious File Upload":
        filename = extract_uploaded_filename(payload)
        if filename:
            return f"Uploaded suspicious file {filename}."
        return "Uploaded a suspicious file to the web honeypot."
    if attack_type == "Payload Execution":
        return f"Executed payload command: {payload[:90]}" if payload else "Executed a payload command."
    if attack_type == "Malicious Command Execution":
        return f"Ran high-risk command: {payload[:90]}" if payload else "Ran a high-risk command."
    if attack_type == "Credential Access":
        return f"Attempted credential or secrets access: {payload[:90]}" if payload else "Attempted credential access."
    if attack_type == "Command Execution":
        return f"Executed command: {payload[:90]}" if payload else "Executed an interactive command."
    if attack_type == "Reconnaissance":
        return f"Enumerated host details: {payload[:90]}" if payload else "Enumerated the host."
    return f"{attack_type} observed via {source}."

def build_storyline_summary(ip, ordered_events, observed_stages, sources):
    if not ordered_events:
        return f"{ip} generated correlated activity, but no detailed event sequence was available."

    first_event = ordered_events[0]
    country = first_event.get("country") or first_event.get("ti_country_name") or first_event.get("geo") or "Unknown"
    source_phrase = " and ".join(sources) if len(sources) <= 2 else ", ".join(sources[:-1]) + f", and {sources[-1]}"

    if {"Recon", "Intrusion", "Payload"}.issubset(observed_stages):
        return (
            f"{ip} progressed from reconnaissance to intrusion and payload delivery across {source_phrase}, "
            f"showing a full attack chain from {country}."
        )
    if {"Recon", "Intrusion"}.issubset(observed_stages):
        return f"{ip} moved from scouting to active access attempts across {source_phrase}, indicating an escalating campaign."
    if {"Intrusion", "Payload"}.issubset(observed_stages):
        return f"{ip} reached exploitation behavior across {source_phrase}, including delivery or execution activity."
    if "Recon" in observed_stages:
        return f"{ip} is primarily in the reconnaissance phase, mapping services and exposed paths from {country}."
    if "Intrusion" in observed_stages:
        return f"{ip} focused on access attempts across {source_phrase}, with repeated intrusion activity."
    if "Payload" in observed_stages:
        return f"{ip} delivered or executed payload-related actions without a visible recon phase in the filtered window."
    return f"{ip} showed multi-event hostile behavior across {source_phrase}."

def build_globe_arc(attack):
    lat = attack.get("lat")
    lon = attack.get("lon")
    if lat is None or lon is None:
        return None

    try:
        origin_lat = float(lat)
        origin_lon = float(lon)
    except (TypeError, ValueError):
        return None

    if is_local_ip(attack.get("src_ip", "")):
        return None

    level = attack.get("level") or "LOW"
    color_map = {
        "CRITICAL": "#ff5d73",
        "HIGH": "#ffb84d",
        "MEDIUM": "#4cc9f0",
        "LOW": "#72e6a6",
    }
    altitude_map = {
        "CRITICAL": 0.34,
        "HIGH": 0.28,
        "MEDIUM": 0.22,
        "LOW": 0.16,
    }
    defender = get_defender_location()
    return {
        "id": attack.get("log_id") or f"{attack.get('src_ip', 'unknown')}:{attack.get('timestamp', '')}",
        "startLat": origin_lat,
        "startLng": origin_lon,
        "endLat": defender["lat"],
        "endLng": defender["lon"],
        "country_code": (attack.get("country_code") or "").strip().upper(),
        "color": color_map.get(level, "#4cc9f0"),
        "altitude": altitude_map.get(level, 0.18),
        "stroke": 0.9 if level in ["CRITICAL", "HIGH"] else 0.55,
        "label": attack.get("country") or attack.get("geo") or "Unknown",
        "ip": attack.get("src_ip") or "Unknown",
        "attack_type": attack.get("attack_type") or "Unknown",
        "source": attack.get("source") or "Unknown",
        "level": level,
        "timestamp": attack.get("timestamp") or "",
    }

def build_live_alert_payload(attack):
    payload = {
        "log_id": attack.get("log_id") or "",
        "timestamp": attack.get("timestamp") or "",
        "src_ip": attack.get("src_ip") or "",
        "geo": attack.get("geo") or attack.get("country") or "Unknown",
        "country": attack.get("country") or "Unknown",
        "country_code": (attack.get("country_code") or "").strip().upper(),
        "attack_type": attack.get("attack_type") or "Unknown",
        "source": attack.get("source") or "Unknown",
        "level": attack.get("level") or "LOW",
        "score": attack.get("score") or 0,
        "payload": attack.get("payload") or "",
        "eventid": attack.get("eventid") or "",
        "owasp_top10": attack.get("owasp_top10") or "",
        "session_id": attack.get("session_id") or "",
        "method": attack.get("method") or "",
        "notes": attack.get("notes") or "",
        "lat": attack.get("lat"),
        "lon": attack.get("lon"),
        "server": get_defender_location(),
    }
    payload["arc"] = build_globe_arc(attack)
    return payload

def build_attack_search_corpus(attack):
    return " ".join(
        [
            attack.get("payload") or "",
            attack.get("eventid") or "",
            attack.get("notes") or "",
            attack.get("attack_type") or "",
        ]
    ).lower()

def payload_matches_any(corpus, keywords):
    return any(keyword.lower() in corpus for keyword in keywords)

def classify_payload_stage(attack):
    corpus = build_attack_search_corpus(attack)
    attack_type = (attack.get("attack_type") or "").strip()
    db_stage = (attack.get("db_stage") or "").strip()

    if db_stage:
        normalized_db_stage = db_stage.lower()
        if normalized_db_stage == "recon":
            return {
                "stage": "RECON",
                "type": "Reconnaissance",
                "classification_label": "Threat",
                "risk_level": "MEDIUM",
                "color_code": TIMELINE_COLORS["MEDIUM"],
                "mitre_technique": "T1595 - Active Scanning",
            }
        if normalized_db_stage == "intrusion":
            return {
                "stage": "INTRUSION",
                "type": attack_type if attack_type not in {"Unknown", "Other"} else "SQLi/XSS",
                "classification_label": "Threat",
                "risk_level": "HIGH",
                "color_code": TIMELINE_COLORS["HIGH"],
                "mitre_technique": "T1190 - Exploit Public-Facing Application",
            }
        if normalized_db_stage == "access":
            return {
                "stage": "INTRUSION",
                "type": attack_type if attack_type not in {"Unknown", "Other"} else "Credential Access",
                "classification_label": "Threat",
                "risk_level": "HIGH" if attack_type == "Credential Stuffing" else "MEDIUM",
                "color_code": TIMELINE_COLORS["HIGH"] if attack_type == "Credential Stuffing" else TIMELINE_COLORS["MEDIUM"],
                "mitre_technique": "T1110 - Brute Force / T1110.004 - Credential Stuffing",
            }
        if normalized_db_stage == "payload":
            return {
                "stage": "ACTIONS",
                "type": attack_type if attack_type not in {"Unknown", "Other"} else "Payload",
                "classification_label": "Threat",
                "risk_level": "CRITICAL",
                "color_code": TIMELINE_COLORS["CRITICAL"],
                "mitre_technique": "T1059 - Command and Scripting Interpreter",
            }
        if normalized_db_stage == "actions":
            return {
                "stage": "ACTIONS",
                "type": attack_type if attack_type not in {"Unknown", "Other"} else "RCE",
                "classification_label": "Threat",
                "risk_level": "CRITICAL" if "whoami" in corpus or "passwd" in corpus or "chmod +x" in corpus else "HIGH",
                "color_code": TIMELINE_COLORS["CRITICAL"],
                "mitre_technique": "T1059 - Command and Scripting Interpreter",
            }
        if normalized_db_stage == "lateral movement":
            return {
                "stage": "LATERAL MOVEMENT",
                "type": "Lateral Movement",
                "classification_label": "Threat",
                "risk_level": "HIGH",
                "color_code": "#8b5cf6",
                "mitre_technique": "T1021 - Remote Services",
            }

    if attack_type in {"Network Traffic", "Normal Interaction"}:
        return {
            "stage": "",
            "type": "",
            "classification_label": "Informational",
            "risk_level": "LOW",
            "color_code": TIMELINE_COLORS["Informational"],
            "mitre_technique": "N/A",
        }

    if payload_matches_any(corpus, RECON_KEYWORDS):
        return {
            "stage": "RECON",
            "type": "Reconnaissance",
            "classification_label": "Threat",
            "risk_level": "MEDIUM",
            "color_code": TIMELINE_COLORS["MEDIUM"],
            "mitre_technique": "T1595 - Active Scanning",
        }

    if payload_matches_any(corpus, INTRUSION_KEYWORDS) or attack_type in {"SQL Injection", "Cross-Site Scripting", "Path Traversal", "Unauthorized Login", "Brute Force", "Credential Stuffing"}:
        mapped_type = attack_type if attack_type not in {"Unknown", "Other"} else "SQLi/XSS"
        return {
            "stage": "INTRUSION",
            "type": mapped_type,
            "classification_label": "Threat",
            "risk_level": "HIGH",
            "color_code": TIMELINE_COLORS["HIGH"],
            "mitre_technique": "T1190 - Exploit Public-Facing Application",
        }

    if payload_matches_any(corpus, ACTIONS_KEYWORDS) or attack_type in {"Command Injection", "Command Execution", "Malicious Command Execution", "Credential Access", "Payload Execution", "Malicious File Upload"}:
        mapped_type = attack_type if attack_type not in {"Unknown", "Other"} else "RCE"
        return {
            "stage": "ACTIONS",
            "type": mapped_type,
            "classification_label": "Threat",
            "risk_level": "CRITICAL" if "whoami" in corpus or "passwd" in corpus or "chmod +x" in corpus else "HIGH",
            "color_code": TIMELINE_COLORS["CRITICAL"],
            "mitre_technique": "T1059 - Command and Scripting Interpreter",
        }

    return {
        "stage": "UNKNOWN",
        "type": attack_type or "Unknown",
        "classification_label": "Threat" if (attack.get("level") or "").upper() in {"HIGH", "CRITICAL"} else "Informational",
        "risk_level": (attack.get("level") or "LOW").upper(),
        "color_code": TIMELINE_COLORS.get((attack.get("level") or "LOW").upper(), TIMELINE_COLORS["Informational"]),
        "mitre_technique": "N/A",
    }

def has_lateral_movement(attacker_events, current_event, window_minutes=30):
    current_time = parse_event_timestamp(current_event.get("timestamp"))
    if not current_time:
        return False

    current_source = (current_event.get("source") or "").upper()
    opposite_source = "SSH" if current_source == "WEB" else "WEB"

    for event in attacker_events:
        if event is current_event:
            continue
        if (event.get("source") or "").upper() != opposite_source:
            continue
        event_time = parse_event_timestamp(event.get("timestamp"))
        if not event_time:
            continue
        if abs((current_time - event_time).total_seconds()) <= window_minutes * 60:
            return True
    return False

def lookup_behavior_signature(attack):
    attack_type = (attack.get("attack_type") or "").strip()
    attack_type_lower = attack_type.lower()
    eventid = (attack.get("eventid") or "").strip()
    eventid_lower = eventid.lower()

    for signature in ATTACK_BEHAVIOR_SIGNATURES:
        match_types = signature.get("match_attack_types", set())
        if attack_type and any(
            attack_type == m or attack_type_lower.find(m.lower()) != -1
            for m in match_types
        ):
            return signature

        match_eventids = signature.get("match_eventids", set())
        if eventid and any(
            eventid == e or eventid_lower.find(e.lower()) != -1
            for e in match_eventids
        ):
            return signature

    return ATTACK_BEHAVIOR_SIGNATURES[0]

def normalize_risk_label(level: str, label: str):
    level = (level or "").upper()
    if label == "Informational":
        return "Informational"
    if level in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return level
    return "LOW"

def build_timeline_action_description(attack, signature):
    source = attack.get("source") or "Unknown"
    attack_type = attack.get("attack_type") or "Unknown"
    eventid = attack.get("eventid") or ""
    payload = (attack.get("payload") or "").strip()

    if source == "WEB" and attack_type in {"Network Traffic", "Normal Interaction"}:
        return f"Visited {eventid or '/'} as routine network traffic."
    if source == "WEB" and eventid in {"/robots.txt", "/admin_backup/", "/api/debug/build-info"}:
        return f"Probed discovery endpoint {eventid}."
    if source == "SSH" and attack_type == "Unauthorized Login":
        return "Authenticated to the SSH honeypot after earlier activity."
    if source == "SSH" and attack_type == "Brute Force":
        return "Performed SSH brute-force attempts."
    if attack_type == "Credential Stuffing":
        return "Rotated through multiple usernames during access attempts."
    if payload:
        return f"{attack_type} via {source}: {payload[:90]}"
    return signature["description"]

def correlate_attack_stage(attack, signature, previous_sources):
    current_source = attack.get("source") or "Unknown"
    source_set = set(previous_sources)

    if current_source == "SSH" and "WEB" in source_set:
        return {
            "stage": "Lateral Movement",
            "kill_chain_stage": "Lateral Movement",
            "mitre_technique": "T1021 - Remote Services",
            "description": "Pivoted from web activity into SSH service interaction.",
        }

    if signature["kill_chain_stage"] == "Reconnaissance":
        return {
            "stage": "Recon",
            "kill_chain_stage": "Reconnaissance",
            "mitre_technique": signature["mitre_technique"],
            "description": "Mapped exposed content and hidden entry points.",
        }

    if signature["kill_chain_stage"] in {"Initial Access", "Exploitation"}:
        return {
            "stage": "Intrusion",
            "kill_chain_stage": signature["kill_chain_stage"],
            "mitre_technique": signature["mitre_technique"],
            "description": "Attempted to exploit or gain initial foothold.",
        }

    if signature["kill_chain_stage"] in {"Installation", "Actions on Objectives"}:
        return {
            "stage": "Actions on Objective",
            "kill_chain_stage": signature["kill_chain_stage"],
            "mitre_technique": signature["mitre_technique"],
            "description": "Performed objective-driven post-access activity.",
        }

    return {
        "stage": "Unknown",
        "kill_chain_stage": "Delivery",
        "mitre_technique": "N/A",
        "description": "Routine traffic with no hostile signal.",
    }

def calculate_profile_score(current_score, attack, signature, current_stage, previous_attack):
    score = current_score + signature["weight"]

    if (attack.get("level") or "").upper() == "CRITICAL":
        score += 10
    elif (attack.get("level") or "").upper() == "HIGH":
        score += 6

    if previous_attack and (previous_attack.get("source") != attack.get("source")):
        score += 12

    if current_stage == "Lateral Movement":
        score += 14

    if attack.get("source") == "SSH" and previous_attack and previous_attack.get("source") == "WEB":
        score += 8

    return min(score, 100)

def build_attacker_summary(attacker_id, timeline_data, sources, final_score):
    if not timeline_data:
        return f"{attacker_id} had no correlated events in the selected range."

    first_ts = parse_event_timestamp(timeline_data[0].get("timestamp"))
    last_ts = parse_event_timestamp(timeline_data[-1].get("timestamp"))
    duration_text = ""
    if first_ts and last_ts and last_ts >= first_ts:
        duration_text = f" within {last_ts - first_ts}"

    stages = [entry.get("attack_stage") for entry in timeline_data if entry.get("attack_stage")]
    unique_stages = []
    for stage in stages:
        if not unique_stages or unique_stages[-1] != stage:
            unique_stages.append(stage)

    if "Lateral Movement" in unique_stages:
        return f"Attacker {attacker_id} progressed from web activity into SSH lateral movement{duration_text}, reaching a risk score of {final_score}."
    if "Initial Access / Exploitation" in unique_stages and "Reconnaissance" in unique_stages:
        return f"Attacker {attacker_id} evolved from scanning to active exploitation{duration_text}, ending at risk score {final_score}."
    if all(entry.get("classification_label") == "Informational" for entry in timeline_data):
        return f"Visitor {attacker_id} remained routine network traffic across {', '.join(sorted(sources)) or 'observed services'}."
    return f"Attacker {attacker_id} showed correlated activity across {', '.join(sorted(sources)) or 'multiple sources'} with a final risk score of {final_score}."

def build_attacker_storyline_engine(attacks, focus_ip="", include_benign=True):
    grouped = defaultdict(list)
    for attack in attacks:
        src_ip = (attack.get("src_ip") or "").strip()
        if not src_ip:
            continue
        grouped[src_ip].append(attack)

    attacker_profiles = []
    for attacker_id, items in grouped.items():
        ordered = sorted(items, key=lambda item: parse_event_timestamp(item.get("timestamp")) or datetime.min)
        if focus_ip and attacker_id != focus_ip:
            continue

        previous_sources = []
        previous_attack = None
        timeline_data = []
        session_ids = set()
        sources = set()
        profile_score = 0

        for attack in ordered:
            signature = lookup_behavior_signature(attack)
            payload_stage = classify_payload_stage(attack)
            classification_label = payload_stage["classification_label"]
            if not include_benign and classification_label == "Informational":
                continue

            attack_stage_meta = correlate_attack_stage(attack, signature, previous_sources)
            if payload_stage["stage"] == "":
                attack_stage_meta = {
                    "stage": "",
                    "kill_chain_stage": "",
                    "mitre_technique": payload_stage["mitre_technique"],
                    "description": "Routine traffic with no assigned attack stage.",
                }
            elif payload_stage["stage"] == "RECON":
                attack_stage_meta = {
                    "stage": "Recon",
                    "kill_chain_stage": "Reconnaissance",
                    "mitre_technique": payload_stage["mitre_technique"],
                    "description": "Mapped hidden resources and reconnaissance paths.",
                }
            elif payload_stage["stage"] == "INTRUSION":
                attack_stage_meta = {
                    "stage": "Intrusion",
                    "kill_chain_stage": "Exploitation",
                    "mitre_technique": payload_stage["mitre_technique"],
                    "description": "Attempted application exploitation or access abuse.",
                }
            elif payload_stage["stage"] == "ACTIONS":
                attack_stage_meta = {
                    "stage": "Actions on Objective",
                    "kill_chain_stage": "Actions on Objectives",
                    "mitre_technique": payload_stage["mitre_technique"],
                    "description": "Executed commands or impact-oriented objectives.",
                }

            if has_lateral_movement(ordered, attack, window_minutes=30):
                attack_stage_meta = {
                    "stage": "Lateral Movement",
                    "kill_chain_stage": "Lateral Movement",
                    "mitre_technique": "T1021 - Remote Services",
                    "description": "The same IP appeared in both WEB and SSH activity within 30 minutes.",
                }

            risk_level = payload_stage["risk_level"] if payload_stage["stage"] != "UNKNOWN" else normalize_risk_label(attack.get("level"), classification_label)
            profile_score = calculate_profile_score(profile_score, attack, signature, attack_stage_meta["stage"], previous_attack)

            timeline_entry = {
                "timestamp": attack.get("timestamp") or "",
                "action_description": build_timeline_action_description(attack, signature),
                "payload_used": attack.get("payload") or "",
                "risk_level": risk_level,
                "color_code": payload_stage["color_code"] if payload_stage["stage"] != "UNKNOWN" else signature["timeline_color"],
                "classification_label": classification_label,
                "attack_stage": attack_stage_meta["stage"],
                "kill_chain_stage": attack_stage_meta["kill_chain_stage"],
                "mitre_tactic": signature["mitre_tactic"],
                "mitre_technique": attack_stage_meta["mitre_technique"],
                "source": attack.get("source") or "Unknown",
                "country": attack.get("country") or attack.get("geo") or "Unknown",
                "event_id": attack.get("eventid") or "",
                "session_id": attack.get("session_id") or "",
                "owasp_top10": attack.get("owasp_top10") or "N/A - No Direct Mapping",
                "score_after_event": profile_score,
                "journey_stage_code": payload_stage["stage"],
                "journey_type": payload_stage["type"],
            }
            timeline_data.append(timeline_entry)

            if attack.get("session_id"):
                session_ids.add(attack["session_id"])
            if attack.get("source"):
                sources.add(attack["source"])
                previous_sources.append(attack["source"])
            previous_attack = attack

        if not timeline_data:
            continue

        final_label = "Threat Actor" if any(entry["classification_label"] == "Threat" for entry in timeline_data) else "Benign Visitor"
        attacker_profiles.append(
            {
                "attacker_id": attacker_id,
                "attacker_ip": attacker_id,
                "attacker_label": final_label,
                "session_ids": sorted(session_ids),
                "sources": sorted(sources),
                "journey_start": timeline_data[0]["timestamp"],
                "journey_end": timeline_data[-1]["timestamp"],
                "journey_risk_score": profile_score,
                "timeline_data": timeline_data,
                "journey": [
                    {
                        "stage": entry["attack_stage"],
                        "type": entry["journey_type"],
                        "payload": entry["payload_used"],
                        "timestamp": entry["timestamp"],
                        "risk_level": entry["risk_level"],
                        "mitre_technique": entry["mitre_technique"],
                        "source": entry["source"],
                    }
                    for entry in timeline_data
                ],
                "summary_insight": build_attacker_summary(attacker_id, timeline_data, sources, profile_score),
            }
        )

    attacker_profiles.sort(
        key=lambda item: (
            item["journey_risk_score"],
            len(item["timeline_data"]),
            item["journey_end"],
        ),
        reverse=True,
    )
    return attacker_profiles

def build_storyline_chart_dataset(attacker_profiles):
    datasets = []
    for profile in attacker_profiles[:10]:
        points = []
        for index, event in enumerate(profile["timeline_data"], start=1):
            points.append(
                {
                    "x": event["timestamp"],
                    "y": index,
                    "label": event["action_description"],
                    "risk_level": event["risk_level"],
                    "color_code": event["color_code"],
                    "attack_stage": event["attack_stage"],
                    "score_after_event": event["score_after_event"],
                }
            )
        datasets.append(
            {
                "label": profile["attacker_id"],
                "borderColor": profile["timeline_data"][-1]["color_code"],
                "backgroundColor": profile["timeline_data"][-1]["color_code"],
                "data": points,
            }
        )
    return datasets

def build_behavioral_profiling_data(focus_ip="", include_benign=True, **filters):
    attacks = fetch_all_logs(
        limit_each=300,
        time_range=filters.get("time_range", "7d"),
        source_filter=filters.get("source_filter", "ALL"),
        attack_type_filter=filters.get("attack_type_filter", "ALL"),
        risk_filter=filters.get("risk_filter", "ALL"),
    )
    attacker_profiles = build_attacker_storyline_engine(attacks, focus_ip=focus_ip, include_benign=include_benign)
    return {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "filters": filters,
        "attacker_count": len(attacker_profiles),
        "attackers": attacker_profiles,
        "chart_datasets": build_storyline_chart_dataset(attacker_profiles),
    }

def build_attack_storylines(attacks, focus_ip=""):
    grouped = defaultdict(list)
    for attack in attacks:
        src_ip = (attack.get("src_ip") or "").strip()
        if src_ip:
            grouped[src_ip].append(attack)

    level_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    stage_rank = {"Recon": 1, "Intrusion": 2, "Payload": 3, "Actions on Objective": 4, "Other": 5}
    chain_rank = {
        "Full Attack Chain": 4,
        "Escalating Campaign": 3,
        "Intrusion Follow-Through": 3,
        "Reconnaissance Chain": 2,
        "Single-Stage Activity": 1,
    }
    storylines = []

    for ip, items in grouped.items():
        ordered = sorted(
            items,
            key=lambda item: parse_event_timestamp(item.get("timestamp")) or datetime.min,
        )
        if not ordered:
            continue

        sources = sorted({item.get("source") or "Unknown" for item in ordered})
        sessions = sorted({item.get("session_id") for item in ordered if item.get("session_id")})
        attack_counter = Counter(item.get("attack_type") or "Unknown" for item in ordered)
        level = max((item.get("level") or "LOW" for item in ordered), key=lambda current: level_rank.get(current, 0))
        stage_counter = Counter()
        stage_sequence = []
        timeline_events = []

        for item in ordered:
            stage_info = classify_attack_stage(item)
            stage_name = stage_info["stage"]
            stage_counter[stage_name] += 1
            if not stage_sequence or stage_sequence[-1] != stage_name:
                stage_sequence.append(stage_name)

            timeline_events.append(
                {
                    "timestamp": item.get("timestamp") or "",
                    "source": item.get("source") or "Unknown",
                    "attack_type": item.get("attack_type") or "Unknown",
                    "level": item.get("level") or "LOW",
                    "payload": item.get("payload") or "",
                    "eventid": item.get("eventid") or "",
                    "session_id": item.get("session_id") or "",
                    "stage": stage_name,
                    "step": stage_info["step"],
                    "stage_description": stage_info["description"],
                    "summary": summarize_attack_action(item),
                }
            )

        observed_stages = set(stage_counter.keys())
        if {"Recon", "Intrusion", "Payload"}.issubset(observed_stages):
            chain_label = "Full Attack Chain"
        elif {"Recon", "Intrusion"}.issubset(observed_stages):
            chain_label = "Escalating Campaign"
        elif {"Intrusion", "Payload"}.issubset(observed_stages):
            chain_label = "Intrusion Follow-Through"
        elif "Recon" in observed_stages and len(observed_stages) > 1:
            chain_label = "Reconnaissance Chain"
        else:
            chain_label = "Single-Stage Activity"

        primary_stages = [stage for stage in stage_sequence if stage in ["Recon", "Intrusion", "Payload", "Actions on Objective"]]
        if not primary_stages:
            primary_stages = ["Other"]

        stage_path = " -> ".join(primary_stages)
        first_seen = ordered[0].get("timestamp") or ""
        last_seen = ordered[-1].get("timestamp") or ""
        duration = "N/A"
        start_dt = parse_event_timestamp(first_seen)
        end_dt = parse_event_timestamp(last_seen)
        if start_dt and end_dt:
            duration = str(end_dt - start_dt)

        storylines.append(
            {
                "src_ip": ip,
                "event_count": len(ordered),
                "sources": sources,
                "source_count": len(sources),
                "session_count": len(sessions),
                "sessions": sessions,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "duration": duration,
                "highest_level": level,
                "top_attack_type": attack_counter.most_common(1)[0][0] if attack_counter else "Unknown",
                "stage_path": stage_path,
                "stage_order_score": max(stage_rank.get(stage, 0) for stage in observed_stages) if observed_stages else 0,
                "stage_count": len([stage for stage in observed_stages if stage != "Other"]),
                "stage_counter": dict(stage_counter),
                "chain_label": chain_label,
                "chain_score": min(
                    100,
                    (len([stage for stage in observed_stages if stage in ["Recon", "Intrusion", "Payload", "Actions on Objective"]]) * 22)
                    + (15 if len(sources) > 1 else 0)
                    + (10 if sessions else 0)
                    + (level_rank.get(level, 1) * 8),
                ),
                "summary": build_storyline_summary(ip, ordered, observed_stages, sources),
                "timeline_events": timeline_events[:10],
            }
        )

    storylines.sort(
        key=lambda item: (
            chain_rank.get(item["chain_label"], 0),
            item["stage_count"],
            level_rank.get(item["highest_level"], 0),
            item["event_count"],
            item["last_seen"],
        ),
        reverse=True,
    )

    featured = None
    if focus_ip:
        featured = next((storyline for storyline in storylines if storyline["src_ip"] == focus_ip), None)
    if not featured and storylines:
        featured = storylines[0]

    return storylines, featured

def ensure_cowrie_attack_type_exists():
    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT LogID, EventID, CommandInput, RiskLevel, AttackType
        FROM dbo.CowrieLogs
        WHERE AttackType IS NULL OR LTRIM(RTRIM(AttackType)) = ''
    """)

    rows = cursor.fetchall()

    for row in rows:
        attack_type = infer_attack_type(row.EventID, row.CommandInput, row.RiskLevel)
        cursor.execute("""
            UPDATE dbo.CowrieLogs
            SET AttackType = ?
            WHERE LogID = ?
        """, (attack_type, row.LogID))

    conn.commit()
    cursor.close()
    conn.close()

def build_time_clause(time_range):
    mapping = {
        "1h": "DATEADD(HOUR, -1, GETDATE())",
        "24h": "DATEADD(HOUR, -24, GETDATE())",
        "7d": "DATEADD(DAY, -7, GETDATE())",
        "30d": "DATEADD(DAY, -30, GETDATE())",
        "90d": "DATEADD(DAY, -90, GETDATE())",
    }
    return mapping.get(time_range, "DATEADD(DAY, -7, GETDATE())")

def yara_scan_table_exists(cursor):
    cursor.execute(
        """
        SELECT 1
        FROM INFORMATION_SCHEMA.TABLES
        WHERE TABLE_SCHEMA = 'dbo'
          AND TABLE_NAME = 'YaraScanResults'
        """
    )
    return cursor.fetchone() is not None

def file_analysis_table_exists(cursor):
    cursor.execute(
        """
        SELECT 1
        FROM INFORMATION_SCHEMA.TABLES
        WHERE TABLE_SCHEMA = 'dbo'
          AND TABLE_NAME = 'FileAnalysisResults'
        """
    )
    return cursor.fetchone() is not None

def generate_executive_report(
    reports_dir=None,
    date_range="24h",
    start_date=None,
    end_date=None,
    output_format="html",
    report_type="daily",
    report_name="",
    generated_by="SOC Analyst",
    attacker_ip="",
    severity_filter="ALL",
    attack_phase_filter="ALL",
    include_raw_logs=True,
):
    try:
        import pandas as pd
    except ImportError as exc:
        raise RuntimeError("pandas is required to generate the executive SOC report.") from exc

    report_generated_at = datetime.now()
    range_map = {
        "24h": ("Last 24 Hours", timedelta(hours=24)),
        "7d": ("Last 7 Days", timedelta(days=7)),
        "30d": ("Last 30 Days", timedelta(days=30)),
    }
    window_label, window_delta = range_map.get(date_range, range_map["24h"])
    window_end = report_generated_at
    window_start = report_generated_at - window_delta

    if date_range == "custom" and start_date and end_date:
        try:
            window_start = datetime.fromisoformat(str(start_date))
            window_end = datetime.fromisoformat(str(end_date))
            if len(str(end_date)) == 10:
                window_end = window_end + timedelta(days=1) - timedelta(seconds=1)
            window_label = f"{window_start:%Y-%m-%d} to {window_end:%Y-%m-%d}"
        except ValueError:
            window_label, window_delta = range_map["24h"]
            window_end = report_generated_at
            window_start = report_generated_at - window_delta

    repo_root = Path(__file__).resolve().parents[2]
    output_dir = Path(reports_dir) if reports_dir else repo_root / "reports"
    output_dir.mkdir(parents=True, exist_ok=True)

    def human_duration(seconds):
        seconds = int(seconds or 0)
        hours, remainder = divmod(seconds, 3600)
        minutes, secs = divmod(remainder, 60)
        if hours:
            return f"{hours}h {minutes}m"
        if minutes:
            return f"{minutes}m {secs}s"
        return f"{secs}s"

    def risk_bucket(value):
        risk = str(value or "LOW").strip().upper()
        if risk in {"CRITICAL", "HIGH"}:
            return "High"
        if risk == "MEDIUM":
            return "Medium"
        return "Low"

    def extract_honey_files(command):
        command = str(command or "")
        known_targets = [
            "/etc/passwd",
            "/etc/shadow",
            "/etc/hosts",
            "/etc/issue",
            "/proc/cpuinfo",
            "/proc/meminfo",
            "/var/log/auth.log",
            "/root/.ssh/authorized_keys",
            "/home",
            "/var/www/html",
        ]
        matches = [target for target in known_targets if target in command]
        matches.extend(re.findall(r"(?<!\w)(/(?:[\w.-]+/?)+)", command))
        cleaned = []
        for match in matches:
            target = match.rstrip(".,;:'\")]")
            if target and target != "/" and target not in cleaned:
                cleaned.append(target)
        return cleaned

    def fetch_report_dataframe():
        conn = pyodbc.connect(CONN_STR)
        cursor = conn.cursor()
        try:
            def table_columns(table_name):
                cursor.execute("""
                    SELECT COLUMN_NAME
                    FROM INFORMATION_SCHEMA.COLUMNS
                    WHERE TABLE_SCHEMA = 'dbo'
                      AND TABLE_NAME = ?
                """, table_name)
                return {str(row.COLUMN_NAME).lower(): str(row.COLUMN_NAME) for row in cursor.fetchall()}

            def select_column(available_columns, column_name, fallback_sql, alias):
                real_column = available_columns.get(column_name.lower())
                if real_column:
                    return f"{real_column} AS {alias}"
                return f"{fallback_sql} AS {alias}"

            frames = []
            cowrie_columns = table_columns("CowrieLogs")
            if "eventtime" in cowrie_columns:
                cowrie_query = f"""
                    SELECT
                        'SSH' AS SourceType,
                        {select_column(cowrie_columns, "LogID", "NULL", "LogID")},
                        {select_column(cowrie_columns, "EventTime", "NULL", "EventTime")},
                        {select_column(cowrie_columns, "SrcIP", "''", "SrcIP")},
                        {select_column(cowrie_columns, "CommandInput", "''", "CommandInput")},
                        {select_column(cowrie_columns, "RiskScore", "0", "RiskScore")},
                        {select_column(cowrie_columns, "RiskLevel", "'LOW'", "RiskLevel")},
                        {select_column(cowrie_columns, "EventID", "''", "EventID")},
                        {select_column(cowrie_columns, "AttackType", "''", "AttackType")},
                        {select_column(cowrie_columns, "SessionID", "''", "SessionID")},
                        {select_column(cowrie_columns, "DestPort", "NULL", "DestPort")},
                        {select_column(cowrie_columns, "Country", "'Unknown'", "Country")},
                        {select_column(cowrie_columns, "GeoLabel", "''", "GeoLabel")}
                    FROM dbo.CowrieLogs
                    WHERE {cowrie_columns["eventtime"]} >= ?
                      AND {cowrie_columns["eventtime"]} <= ?
                """
                frames.append(pd.read_sql(cowrie_query, conn, params=[window_start, window_end]))

            web_columns = table_columns("WebHoneypotLogs")
            if "eventtime" in web_columns:
                payload_expr = web_columns.get("payload") or web_columns.get("path") or "''"
                eventid_expr = web_columns.get("path") or web_columns.get("stage") or "''"
                web_query = f"""
                    SELECT
                        'WEB' AS SourceType,
                        {select_column(web_columns, "LogID", "NULL", "LogID")},
                        {select_column(web_columns, "EventTime", "NULL", "EventTime")},
                        {select_column(web_columns, "SrcIP", "''", "SrcIP")},
                        COALESCE({payload_expr}, '') AS CommandInput,
                        {select_column(web_columns, "RiskScore", "0", "RiskScore")},
                        {select_column(web_columns, "RiskLevel", "'LOW'", "RiskLevel")},
                        COALESCE({eventid_expr}, '') AS EventID,
                        {select_column(web_columns, "AttackType", "''", "AttackType")},
                        {select_column(web_columns, "SessionID", "''", "SessionID")},
                        CAST(80 AS INT) AS DestPort,
                        {select_column(web_columns, "Country", "'Unknown'", "Country")},
                        {select_column(web_columns, "GeoLabel", "''", "GeoLabel")}
                    FROM dbo.WebHoneypotLogs
                    WHERE {web_columns["eventtime"]} >= ?
                      AND {web_columns["eventtime"]} <= ?
                """
                frames.append(pd.read_sql(web_query, conn, params=[window_start, window_end]))

            if not frames:
                return pd.DataFrame()
            return pd.concat(frames, ignore_index=True).sort_values("EventTime")
        finally:
            cursor.close()
            conn.close()

    def fetch_yara_dataframe():
        conn = pyodbc.connect(CONN_STR)
        cursor = conn.cursor()
        try:
            if not yara_scan_table_exists(cursor):
                return pd.DataFrame()
            query = """
                SELECT
                    ScanID, SourceType, RelatedTable, RelatedLogID, RelatedSessionID, RelatedSrcIP,
                    FileName, FilePath, FileHash, MatchedRule, RuleSeverity, RuleDescription,
                    RuleTags, ScanStatus, ScanTime
                FROM dbo.YaraScanResults
                WHERE ScanTime >= ?
                  AND ScanTime <= ?
                ORDER BY ScanTime DESC
            """
            return pd.read_sql(query, conn, params=[window_start, window_end])
        finally:
            cursor.close()
            conn.close()

    def fetch_file_analysis_dataframe():
        conn = pyodbc.connect(CONN_STR)
        cursor = conn.cursor()
        try:
            if not file_analysis_table_exists(cursor):
                return pd.DataFrame()
            query = """
                SELECT
                    AnalysisID, SourceType, RelatedTable, RelatedLogID, RelatedSessionID, RelatedSrcIP,
                    FileName, FilePath, FileSHA256, ExtensionSuspicious, FilenameSuspicious,
                    MimeType, ExpectedMimeTypes, MimeMismatch, VTStatus, VTMalicious,
                    VTDetectionCount, VTReputation, VTLastChecked, VTVerdict, VTEngineSummary,
                    YaraMatched, YaraRuleName, YaraSeverity, YaraDescription,
                    RiskScore, RiskLevel, AnalysisStatus, AnalysisTime, UpdatedAt
                FROM dbo.FileAnalysisResults
                WHERE AnalysisTime >= ?
                  AND AnalysisTime <= ?
                ORDER BY UpdatedAt DESC, AnalysisTime DESC
            """
            return pd.read_sql(query, conn, params=[window_start, window_end])
        finally:
            cursor.close()
            conn.close()

    df = fetch_report_dataframe()
    yara_df = fetch_yara_dataframe()
    file_df = fetch_file_analysis_dataframe()
    if df.empty:
        df = pd.DataFrame(columns=[
            "SourceType", "LogID", "EventTime", "SrcIP", "CommandInput", "RiskScore", "RiskLevel",
            "EventID", "AttackType", "SessionID", "DestPort", "Country", "GeoLabel",
        ])

    df["EventTime"] = pd.to_datetime(df["EventTime"], errors="coerce")
    df["SrcIP"] = df["SrcIP"].fillna("").astype(str)
    df["CommandInput"] = df["CommandInput"].fillna("").astype(str)
    df["SessionID"] = df["SessionID"].fillna("").astype(str)
    df["DestPort"] = df.get("DestPort", "").fillna("").astype(str)
    df["Country"] = df["Country"].fillna("Unknown").replace("", "Unknown")
    df["RiskLevel"] = df["RiskLevel"].fillna("LOW").replace("", "LOW")

    classified_events = [
        classify_cowrie_event(
            eventid=row.EventID,
            command=row.CommandInput,
            risk_level=row.RiskLevel,
        )
        for row in df.itertuples(index=False)
    ]
    if classified_events:
        df["ClassifiedAttackType"] = [event.attack_type for event in classified_events]
        df["AttackPhase"] = [event.attack_phase for event in classified_events]
        df["Explanation"] = [event.explanation for event in classified_events]
        calculated_scores = [event.risk_score for event in classified_events]
        existing_scores = pd.to_numeric(df["RiskScore"], errors="coerce").fillna(0).astype(int)
        df["RiskScore"] = [max(existing, calculated) for existing, calculated in zip(existing_scores, calculated_scores)]
        df["Severity"] = [severity_from_score(int(score)) for score in df["RiskScore"]]
        df["AttackType"] = df["AttackType"].where(df["AttackType"].astype(str).str.len() > 0, df["ClassifiedAttackType"])
    else:
        df["AttackPhase"] = []
        df["Explanation"] = []
        df["Severity"] = []

    if total_rows := len(df):
        owasp_values = []
        mitre_values = []
        for row in df.itertuples(index=False):
            attack_type = getattr(row, "AttackType", "") or getattr(row, "ClassifiedAttackType", "") or ""
            eventid = getattr(row, "EventID", "") or ""
            command = getattr(row, "CommandInput", "") or ""
            attack_phase = getattr(row, "AttackPhase", "") or ""
            owasp_values.append(map_report_owasp_top10(attack_type, eventid, command))
            mitre_values.append(map_mitre_attack(attack_type, attack_phase, eventid, command))
        df["OWASPTop10"] = owasp_values
        df["MitreTactic"] = [item["tactic"] for item in mitre_values]
        df["MitreTechnique"] = [item["technique"] for item in mitre_values]
        df["MitreLabel"] = [item["label"] for item in mitre_values]
    else:
        df["OWASPTop10"] = []
        df["MitreTactic"] = []
        df["MitreTechnique"] = []
        df["MitreLabel"] = []

    attacker_ip = (attacker_ip or "").strip()
    if attacker_ip:
        df = df[df["SrcIP"] == attacker_ip]
    if severity_filter and severity_filter.upper() != "ALL":
        df = df[df["Severity"].str.upper() == severity_filter.upper()]
    if attack_phase_filter and attack_phase_filter.upper() != "ALL":
        df = df[df["AttackPhase"].str.upper() == attack_phase_filter.upper()]

    total_attacks = int(len(df))
    unique_attackers = int(df.loc[df["SrcIP"].str.len() > 0, "SrcIP"].nunique()) if total_attacks else 0
    containment_rate = 100 if total_attacks else 0

    if total_attacks:
        session_keys = df["SessionID"].where(df["SessionID"].str.len() > 0, "ip:" + df["SrcIP"])
        session_times = df.assign(_session_key=session_keys).dropna(subset=["EventTime"])
        if session_times.empty:
            average_session_seconds = 0
        else:
            grouped_times = session_times.groupby("_session_key")["EventTime"].agg(["min", "max"])
            durations = (grouped_times["max"] - grouped_times["min"]).dt.total_seconds().clip(lower=0)
            average_session_seconds = durations.mean() if not durations.empty else 0
    else:
        average_session_seconds = 0

    risk_counts = (
        df["Severity"].value_counts()
        .reindex(["Critical", "High", "Medium", "Low"], fill_value=0)
    )
    risk_profile = []
    for label, count in risk_counts.items():
        percentage = round((int(count) / total_attacks) * 100, 1) if total_attacks else 0
        risk_profile.append({"label": label, "count": int(count), "percentage": percentage})

    top_countries = [
        {"country": country, "count": int(count)}
        for country, count in df["Country"].value_counts().head(5).items()
    ] if total_attacks else []

    top_attackers = [
        {"ip": ip or "Unknown", "count": int(count)}
        for ip, count in df["SrcIP"].replace("", "Unknown").value_counts().head(10).items()
    ] if total_attacks else []

    top_commands = [
        {"command": command, "count": int(count)}
        for command, count in df.loc[df["CommandInput"].str.strip().astype(bool), "CommandInput"].value_counts().head(10).items()
    ] if total_attacks else []

    top_ports = [
        {"port": port or "Unknown", "count": int(count)}
        for port, count in df["DestPort"].replace("", "Unknown").value_counts().head(8).items()
    ] if total_attacks else []

    attack_type_counts = [
        {"label": attack_type or "Unknown", "count": int(count)}
        for attack_type, count in df["AttackType"].replace("", "Unknown").value_counts().head(8).items()
    ] if total_attacks else []

    phase_counts = [
        {"label": phase or "Unknown", "count": int(count)}
        for phase, count in df["AttackPhase"].replace("", "Unknown").value_counts().items()
    ] if total_attacks else []

    owasp_counts = [
        {"label": label or "N/A - No Direct Mapping", "count": int(count)}
        for label, count in df["OWASPTop10"].replace("", "N/A - No Direct Mapping").value_counts().head(10).items()
    ] if total_attacks else []

    mitre_counts = [
        {"label": label or "N/A - No Direct Mapping", "count": int(count)}
        for label, count in df["MitreLabel"].replace("", "N/A - No Direct Mapping").value_counts().head(10).items()
    ] if total_attacks else []

    mitre_tactic_counts = [
        {"label": label or "Unknown", "count": int(count)}
        for label, count in df["MitreTactic"].replace("", "Unknown").value_counts().head(10).items()
    ] if total_attacks else []

    honey_counter = Counter()
    for command in df["CommandInput"]:
        honey_counter.update(extract_honey_files(command))
    top_honey_files = [
        {"path": path, "count": int(count)}
        for path, count in honey_counter.most_common(3)
    ]

    yara_match_rows = yara_df[yara_df.get("MatchedRule", "").fillna("").astype(str).str.len() > 0] if not yara_df.empty else pd.DataFrame()
    yara_total_scans = int(len(yara_df)) if not yara_df.empty else 0
    yara_total_matches = int(len(yara_match_rows)) if not yara_match_rows.empty else 0
    yara_top_rules = [
        {"rule": rule, "count": int(count)}
        for rule, count in yara_match_rows["MatchedRule"].value_counts().head(8).items()
    ] if not yara_match_rows.empty else []
    yara_severity_counts = [
        {"label": severity or "Unknown", "count": int(count)}
        for severity, count in yara_match_rows["RuleSeverity"].fillna("Unknown").value_counts().items()
    ] if not yara_match_rows.empty else []
    yara_evidence = [
        {
            "time": row.ScanTime.strftime("%Y-%m-%d %H:%M:%S") if pd.notna(row.ScanTime) else "",
            "source": row.SourceType or "Unknown",
            "file_name": row.FileName or "",
            "file_hash": row.FileHash or "",
            "rule": row.MatchedRule or "",
            "severity": row.RuleSeverity or "",
            "description": row.RuleDescription or "",
        }
        for row in yara_match_rows.head(20).itertuples(index=False)
    ] if not yara_match_rows.empty else []

    file_total_analyses = int(len(file_df)) if not file_df.empty else 0
    vt_confirmed_payloads = int(file_df["VTMalicious"].fillna(0).astype(int).sum()) if not file_df.empty and "VTMalicious" in file_df else 0
    mime_mismatch_count = int(file_df["MimeMismatch"].fillna(0).astype(int).sum()) if not file_df.empty and "MimeMismatch" in file_df else 0
    suspicious_file_count = 0
    file_evidence = []
    if not file_df.empty:
        suspicious_mask = (
            file_df["ExtensionSuspicious"].fillna(0).astype(int).eq(1)
            | file_df["FilenameSuspicious"].fillna(0).astype(int).eq(1)
            | file_df["MimeMismatch"].fillna(0).astype(int).eq(1)
            | file_df["VTMalicious"].fillna(0).astype(int).eq(1)
            | file_df["YaraMatched"].fillna(0).astype(int).eq(1)
        )
        suspicious_file_count = int(suspicious_mask.sum())
        for row in file_df[suspicious_mask].head(20).itertuples(index=False):
            file_evidence.append({
                "time": row.AnalysisTime.strftime("%Y-%m-%d %H:%M:%S") if pd.notna(row.AnalysisTime) else "",
                "source": row.SourceType or "Unknown",
                "file_name": row.FileName or "",
                "sha256": row.FileSHA256 or "",
                "mime": row.MimeType or "",
                "mime_mismatch": bool(row.MimeMismatch),
                "vt_verdict": row.VTVerdict or "",
                "vt_detections": int(row.VTDetectionCount or 0),
                "yara_rule": row.YaraRuleName or "",
                "risk": row.RiskLevel or "LOW",
            })

    valid_events = df.dropna(subset=["EventTime"]).copy()
    if not valid_events.empty:
        trend_end = pd.Timestamp(report_generated_at).floor("h")
        trend_index = pd.date_range(end=trend_end, periods=24, freq="h")
        trend_counts = (
            valid_events.set_index("EventTime")
            .resample("h")
            .size()
            .reindex(trend_index, fill_value=0)
        )
    else:
        trend_index = pd.date_range(end=pd.Timestamp(report_generated_at).floor("h"), periods=24, freq="h")
        trend_counts = pd.Series([0] * len(trend_index), index=trend_index)

    case_study = None
    command_events = df[df["CommandInput"].str.strip().astype(bool)].copy()
    if not command_events.empty:
        command_events["_session_key"] = command_events["SessionID"].where(
            command_events["SessionID"].str.len() > 0,
            "ip:" + command_events["SrcIP"],
        )
        complex_session_key = command_events.groupby("_session_key").size().sort_values(ascending=False).index[0]
        case_rows = command_events[command_events["_session_key"] == complex_session_key].sort_values("EventTime")
        case_study = {
            "session_id": complex_session_key,
            "src_ip": case_rows["SrcIP"].replace("", "Unknown").iloc[0],
            "command_count": int(len(case_rows)),
            "risk_level": risk_bucket(case_rows["RiskLevel"].iloc[-1]),
            "events": [
                {
                    "time": row.EventTime.strftime("%H:%M:%S") if pd.notna(row.EventTime) else "Unknown",
                    "command": row.CommandInput or row.EventID or "Unknown event",
                    "attack_type": row.AttackType or infer_attack_type(row.EventID, row.CommandInput, row.RiskLevel),
                    "risk": risk_bucket(row.RiskLevel),
                    "owasp_top10": row.OWASPTop10 or "N/A - No Direct Mapping",
                    "mitre": row.MitreLabel or "N/A - No Direct Mapping",
                }
                for row in case_rows.head(12).itertuples(index=False)
            ],
        }

    most_active_attacker = top_attackers[0]["ip"] if top_attackers else "None"
    most_common_attack_type = attack_type_counts[0]["label"] if attack_type_counts else "None"
    max_score = int(df["RiskScore"].max()) if total_attacks else 0
    overall_risk_level = severity_from_score(max_score)
    report_title_map = {
        "daily": "Daily Security Report",
        "weekly": "Weekly Security Report",
        "monthly": "Monthly Security Report",
        "custom": "Custom Date Range Report",
        "attacker": "Individual Attacker Profile Report",
        "critical": "Critical Incident Report",
    }
    report_title = report_title_map.get(report_type, "Daily Security Report")
    executive_summary = (
        f"Sentinel Watcher observed {total_attacks} security events from {unique_attackers} unique attacker IPs "
        f"during {window_label}. The most active attacker was {most_active_attacker}, and the most common "
        f"attack pattern was {most_common_attack_type}. The overall assessed risk level is {overall_risk_level}."
    )
    if yara_total_scans:
        executive_summary += (
            f" Static artifact scanning processed {yara_total_scans} files and produced "
            f"{yara_total_matches} YARA rule matches."
        )
    if file_total_analyses:
        executive_summary += (
            f" The hybrid file pipeline analyzed {file_total_analyses} artifacts, including "
            f"{vt_confirmed_payloads} VirusTotal-confirmed payloads and {mime_mismatch_count} MIME mismatches."
        )
    critical_events = [
        {
            "timestamp": row.EventTime.strftime("%Y-%m-%d %H:%M:%S") if pd.notna(row.EventTime) else "",
            "src_ip": row.SrcIP or "Unknown",
            "eventid": row.EventID or "",
            "command": row.CommandInput or row.EventID or "",
            "attack_type": row.AttackType or "Unknown",
            "attack_phase": row.AttackPhase or "Unknown",
            "severity": row.Severity or "Low",
            "risk_score": int(row.RiskScore or 0),
            "owasp_top10": row.OWASPTop10 or "N/A - No Direct Mapping",
            "mitre": row.MitreLabel or "N/A - No Direct Mapping",
            "explanation": row.Explanation or "",
        }
        for row in df[df["Severity"].isin(["Critical", "High"])].sort_values("RiskScore", ascending=False).head(25).itertuples(index=False)
    ]
    raw_logs = [
        {
            "timestamp": row.EventTime.strftime("%Y-%m-%d %H:%M:%S") if pd.notna(row.EventTime) else "",
            "src_ip": row.SrcIP or "Unknown",
            "eventid": row.EventID or "",
            "command": row.CommandInput or "",
            "owasp_top10": row.OWASPTop10 or "N/A - No Direct Mapping",
            "mitre": row.MitreLabel or "N/A - No Direct Mapping",
        }
        for row in df.sort_values("EventTime").head(200).itertuples(index=False)
    ]
    recommendations = [
        "Block or rate-limit the most active high-risk attacker IP addresses at the firewall.",
        "Strengthen SSH authentication with key-based access and disable weak credentials.",
        "Monitor repeated login attempts and alert on credential stuffing patterns.",
        "Investigate downloaded files and commands using wget, curl, chmod, bash, Python, or Perl.",
        "Add detections for credential access against /etc/passwd, /etc/shadow, and SSH key material.",
        "Review exposed services against the OWASP Top 10 categories highlighted in this report.",
        "Map monitoring coverage to the MITRE ATT&CK tactics and techniques seen in the event timeline.",
        "Tune alerting rules around persistence, privilege escalation, and command-and-control indicators.",
    ]
    if any(item["label"].startswith("A07:2021") for item in owasp_counts):
        recommendations.append("Prioritize authentication hardening for OWASP A07 activity, including lockouts, MFA where possible, and credential hygiene.")
    if any("T1110" in item["label"] for item in mitre_counts):
        recommendations.append("Add MITRE ATT&CK T1110 brute-force thresholds for repeated failures by source IP, username, and session.")
    if any("T1059" in item["label"] for item in mitre_counts):
        recommendations.append("Create command-execution alerts for interpreter abuse, download-and-execute chains, and suspicious chmod activity.")
    if yara_total_matches:
        recommendations.append("Review YARA-matched payloads for webshell, reverse shell, downloader, and command-execution behavior before containment closes the evidence window.")
    if vt_confirmed_payloads:
        recommendations.append("Escalate VirusTotal-confirmed payloads for containment and preserve SHA256 hashes for blocklists and case evidence.")
    if mime_mismatch_count:
        recommendations.append("Treat MIME mismatches as attempted content smuggling and validate uploads by content type before storage.")
    report_context = {
        "report_title": report_title,
        "report_type": report_title,
        "generated_at": report_generated_at.strftime("%Y-%m-%d %H:%M:%S"),
        "generated_by": generated_by,
        "window_label": window_label,
        "total_attacks": total_attacks,
        "unique_attackers": unique_attackers,
        "average_session_duration": human_duration(average_session_seconds),
        "containment_rate": containment_rate,
        "overall_risk_level": overall_risk_level,
        "most_active_attacker": most_active_attacker,
        "most_common_attack_type": most_common_attack_type,
        "executive_summary": executive_summary,
        "risk_profile": risk_profile,
        "trend_labels": [ts.strftime("%H:%M") for ts in trend_counts.index],
        "trend_values": [int(value) for value in trend_counts.tolist()],
        "risk_labels": [item["label"] for item in risk_profile],
        "risk_values": [item["count"] for item in risk_profile],
        "top_attackers": top_attackers,
        "top_commands": top_commands,
        "top_ports": top_ports,
        "top_countries": top_countries,
        "top_honey_files": top_honey_files,
        "yara_total_scans": yara_total_scans,
        "yara_total_matches": yara_total_matches,
        "yara_top_rules": yara_top_rules,
        "yara_severity_counts": yara_severity_counts,
        "yara_evidence": yara_evidence,
        "file_total_analyses": file_total_analyses,
        "suspicious_file_count": suspicious_file_count,
        "vt_confirmed_payloads": vt_confirmed_payloads,
        "mime_mismatch_count": mime_mismatch_count,
        "file_evidence": file_evidence,
        "attack_type_counts": attack_type_counts,
        "phase_counts": phase_counts,
        "owasp_counts": owasp_counts,
        "mitre_counts": mitre_counts,
        "mitre_tactic_counts": mitre_tactic_counts,
        "case_study": case_study,
        "critical_events": critical_events,
        "recommendations": recommendations,
        "raw_logs": raw_logs,
        "include_raw_logs": include_raw_logs,
    }

    template_source = """
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{{ report_title }}</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@2.9.4/dist/Chart.min.js"></script>
    <style>
        :root {
            --ink: #152033;
            --muted: #607084;
            --soft: #eef3f8;
            --panel: #ffffff;
            --line: #d9e2ec;
            --navy: #12345a;
            --cyan: #168aad;
            --green: #2f9e72;
            --amber: #c98a12;
            --red: #d64550;
            --white: #ffffff;
        }
        * { box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        body {
            margin: 0;
            background: var(--soft);
            color: var(--ink);
            font-family: Inter, Segoe UI, Arial, sans-serif;
            font-size: 14px;
        }
        .report {
            max-width: 1180px;
            margin: 0 auto;
            padding: 30px 24px 46px;
        }
        .hero {
            border-radius: 8px;
            color: var(--white);
            padding: 34px;
            background: linear-gradient(135deg, #071c33 0%, #12345a 56%, #176b87 100%);
            box-shadow: 0 18px 44px rgba(18, 52, 90, 0.18);
        }
        .eyebrow { color: #d9f7ff; letter-spacing: 0.13em; text-transform: uppercase; font-size: 12px; font-weight: 800; }
        h1 { color: #ffffff; margin: 10px 0 8px; font-size: 34px; line-height: 1.12; letter-spacing: 0; text-shadow: 0 2px 10px rgba(0, 0, 0, 0.35); }
        .hero .subtitle { color: #eafcff; max-width: 760px; }
        .hero-meta {
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            margin-top: 22px;
        }
        .meta-chip {
            background: rgba(255, 255, 255, 0.16);
            border: 1px solid rgba(255, 255, 255, 0.28);
            border-radius: 999px;
            color: var(--white);
            font-size: 12px;
            font-weight: 800;
            padding: 8px 12px;
        }
        .subtitle { margin: 0; color: var(--muted); line-height: 1.6; }
        .grid { display: grid; gap: 18px; }
        .metrics { grid-template-columns: repeat(4, minmax(0, 1fr)); margin: 22px 0; }
        .three-col { grid-template-columns: repeat(3, minmax(0, 1fr)); }
        .card {
            border: 1px solid var(--line);
            border-radius: 8px;
            background: var(--panel);
            padding: 22px;
            box-shadow: 0 12px 30px rgba(18, 52, 90, 0.08);
        }
        .metrics .card { border-top: 4px solid var(--cyan); }
        .metrics .card:nth-child(2) { border-top-color: var(--green); }
        .metrics .card:nth-child(3) { border-top-color: var(--amber); }
        .metrics .card:nth-child(4) { border-top-color: var(--red); }
        .metric-label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; font-weight: 800; }
        .metric-value { margin-top: 10px; font-size: 34px; font-weight: 850; color: var(--navy); line-height: 1; }
        .metric-note { margin-top: 9px; color: var(--muted); font-size: 13px; }
        .two-col { grid-template-columns: 1.25fr 0.75fr; }
        h2 {
            border-left: 4px solid var(--cyan);
            color: var(--navy);
            font-size: 17px;
            letter-spacing: 0.02em;
            line-height: 1.2;
            margin: 0 0 16px;
            padding-left: 10px;
            text-transform: uppercase;
        }
        canvas { width: 100% !important; max-height: 300px; }
        table { width: 100%; border-collapse: collapse; color: var(--ink); }
        th, td { padding: 11px 10px; border-bottom: 1px solid var(--line); text-align: left; }
        th { background: #f4f7fb; color: var(--navy); font-size: 12px; letter-spacing: 0.06em; text-transform: uppercase; }
        td { vertical-align: top; word-break: break-word; }
        tbody tr:nth-child(even) { background: #f8fafc; }
        ul { margin: 0; padding-left: 20px; color: var(--ink); line-height: 1.65; }
        li + li { margin-top: 8px; }
        .case-event {
            display: grid;
            grid-template-columns: 86px 1fr 240px;
            gap: 12px;
            padding: 12px 0;
            border-bottom: 1px solid var(--line);
            align-items: start;
        }
        .time { color: var(--cyan); font-family: Consolas, monospace; font-weight: 800; }
        .command { background: #f4f7fb; border: 1px solid var(--line); border-radius: 6px; color: #26384f; font-family: Consolas, monospace; padding: 8px; word-break: break-word; }
        .pill { display: inline-block; padding: 5px 9px; border-radius: 999px; background: #e9f6fb; border: 1px solid #bfe5ef; color: var(--navy); font-size: 12px; font-weight: 800; }
        .empty { color: var(--muted); padding: 18px 0; }
        .footer { margin-top: 24px; color: var(--muted); font-size: 12px; text-align: center; }
        @media (max-width: 900px) {
            .metrics, .two-col, .three-col { grid-template-columns: 1fr; }
            .hero { padding: 26px; }
            .case-event { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
    <main class="report">
        <section class="hero">
            <div>
                <div class="eyebrow">Executive Threat Briefing</div>
                <h1>{{ report_title }}</h1>
                <p class="subtitle">Cowrie honeypot activity summary for {{ report_date }}. Window: {{ window_label }}.</p>
                <div class="hero-meta">
                    <span class="meta-chip">Generated {{ generated_at }}</span>
                    <span class="meta-chip">{{ window_label }}</span>
                    <span class="meta-chip">Sentinel Watcher SOC</span>
                </div>
            </div>
        </section>

        <section class="grid metrics">
            <div class="card"><div class="metric-label">Total Attacks</div><div class="metric-value">{{ total_attacks }}</div><div class="metric-note">Captured in report window</div></div>
            <div class="card"><div class="metric-label">Unique Attackers</div><div class="metric-value">{{ unique_attackers }}</div><div class="metric-note">Distinct source IPs</div></div>
            <div class="card"><div class="metric-label">Avg Session Duration</div><div class="metric-value">{{ average_session_duration }}</div><div class="metric-note">Across tracked sessions</div></div>
            <div class="card"><div class="metric-label">Attacks Blocked</div><div class="metric-value">{{ containment_rate }}%</div><div class="metric-note">Contained by honeypot controls</div></div>
        </section>

        <section class="card" style="margin-bottom:18px;">
            <h2>Executive Summary</h2>
            <p class="subtitle">{{ executive_summary }}</p>
        </section>

        <section class="grid two-col">
            <div class="card">
                <h2>Threat Trend</h2>
                <canvas id="trendChart"></canvas>
            </div>
            <div class="card">
                <h2>Risk Distribution</h2>
                <canvas id="riskChart"></canvas>
                <table style="margin-top:14px;"><tbody>
                    {% for item in risk_profile %}
                    <tr><td>{{ item.label }}</td><td>{{ item.percentage }}%</td><td>{{ item.count }} events</td></tr>
                    {% endfor %}
                </tbody></table>
            </div>
        </section>

        <section class="grid three-col" style="margin-top:18px;">
            <div class="card">
                <h2>Top Attackers</h2>
                {% if top_attackers %}
                <table><thead><tr><th>IP</th><th>Events</th></tr></thead><tbody>
                    {% for item in top_attackers[:6] %}<tr><td>{{ item.ip }}</td><td>{{ item.count }}</td></tr>{% endfor %}
                </tbody></table>
                {% else %}<div class="empty">No attacker IPs observed in this period.</div>{% endif %}
            </div>
            <div class="card">
                <h2>Attack Types</h2>
                <canvas id="attackTypeChart"></canvas>
            </div>
            <div class="card">
                <h2>Top Ports</h2>
                {% if top_ports %}
                <table><thead><tr><th>Port</th><th>Events</th></tr></thead><tbody>
                    {% for item in top_ports %}<tr><td>{{ item.port }}</td><td>{{ item.count }}</td></tr>{% endfor %}
                </tbody></table>
                {% else %}<div class="empty">No destination port data available.</div>{% endif %}
            </div>
        </section>

        <section class="grid two-col" style="margin-top:18px;">
            <div class="card">
                <h2>Top Attacking Countries</h2>
                {% if top_countries %}
                <table><thead><tr><th>Country</th><th>Events</th></tr></thead><tbody>
                    {% for item in top_countries %}<tr><td>{{ item.country }}</td><td>{{ item.count }}</td></tr>{% endfor %}
                </tbody></table>
                {% else %}<div class="empty">No country intelligence available for this period.</div>{% endif %}
            </div>
            <div class="card">
                <h2>Top Honey Files</h2>
                {% if top_honey_files %}
                <table><thead><tr><th>File</th><th>Touches</th></tr></thead><tbody>
                    {% for item in top_honey_files %}<tr><td>{{ item.path }}</td><td>{{ item.count }}</td></tr>{% endfor %}
                </tbody></table>
                {% else %}<div class="empty">No honey file access observed in command telemetry.</div>{% endif %}
            </div>
        </section>

        <section class="grid two-col" style="margin-top:18px;">
            <div class="card">
                <h2>YARA Detection Summary</h2>
                <table><tbody>
                    <tr><td>Files Scanned</td><td>{{ yara_total_scans }}</td></tr>
                    <tr><td>Rule Matches</td><td>{{ yara_total_matches }}</td></tr>
                </tbody></table>
                {% if yara_top_rules %}
                <table style="margin-top:14px;"><thead><tr><th>Rule</th><th>Matches</th></tr></thead><tbody>
                    {% for item in yara_top_rules %}<tr><td>{{ item.rule }}</td><td>{{ item.count }}</td></tr>{% endfor %}
                </tbody></table>
                {% else %}<div class="empty">No YARA rule matches detected.</div>{% endif %}
            </div>
            <div class="card">
                <h2>YARA Evidence</h2>
                {% if yara_evidence %}
                <table><thead><tr><th>File</th><th>Rule</th><th>Severity</th></tr></thead><tbody>
                    {% for item in yara_evidence[:8] %}
                    <tr><td>{{ item.file_name }}</td><td>{{ item.rule }}</td><td>{{ item.severity }}</td></tr>
                    {% endfor %}
                </tbody></table>
                {% else %}<div class="empty">No YARA evidence matched this report window.</div>{% endif %}
            </div>
        </section>

        <section class="grid two-col" style="margin-top:18px;">
            <div class="card">
                <h2>Hybrid File Analysis</h2>
                <table><tbody>
                    <tr><td>Artifacts Analyzed</td><td>{{ file_total_analyses }}</td></tr>
                    <tr><td>Suspicious Files</td><td>{{ suspicious_file_count }}</td></tr>
                    <tr><td>VT Confirmed</td><td>{{ vt_confirmed_payloads }}</td></tr>
                    <tr><td>MIME Mismatches</td><td>{{ mime_mismatch_count }}</td></tr>
                </tbody></table>
            </div>
            <div class="card">
                <h2>File Evidence</h2>
                {% if file_evidence %}
                <table><thead><tr><th>File</th><th>SHA256</th><th>VT</th><th>MIME</th><th>Risk</th></tr></thead><tbody>
                    {% for item in file_evidence[:8] %}
                    <tr>
                        <td>{{ item.file_name }}</td>
                        <td>{{ item.sha256[:16] }}...</td>
                        <td>{{ item.vt_verdict }} / {{ item.vt_detections }}</td>
                        <td>{{ item.mime }}{% if item.mime_mismatch %} mismatch{% endif %}</td>
                        <td>{{ item.risk }}</td>
                    </tr>
                    {% endfor %}
                </tbody></table>
                {% else %}<div class="empty">No suspicious file-analysis evidence matched this report window.</div>{% endif %}
            </div>
        </section>

        <section class="grid two-col" style="margin-top:18px;">
            <div class="card">
                <h2>OWASP Top 10</h2>
                <canvas id="owaspChart"></canvas>
                {% if owasp_counts %}
                <table style="margin-top:14px;"><thead><tr><th>Category</th><th>Events</th></tr></thead><tbody>
                    {% for item in owasp_counts %}<tr><td>{{ item.label }}</td><td>{{ item.count }}</td></tr>{% endfor %}
                </tbody></table>
                {% else %}<div class="empty">No OWASP Top 10 mappings were detected.</div>{% endif %}
            </div>
            <div class="card">
                <h2>MITRE ATT&CK</h2>
                <canvas id="mitreTacticChart"></canvas>
                {% if mitre_counts %}
                <table style="margin-top:14px;"><thead><tr><th>Technique</th><th>Events</th></tr></thead><tbody>
                    {% for item in mitre_counts %}<tr><td>{{ item.label }}</td><td>{{ item.count }}</td></tr>{% endfor %}
                </tbody></table>
                {% else %}<div class="empty">No MITRE ATT&CK mappings were detected.</div>{% endif %}
            </div>
        </section>

        <section class="card" style="margin-top:18px;">
            <h2>Case Study: Most Complex Session</h2>
            {% if case_study %}
            <p class="subtitle">Session {{ case_study.session_id }} from {{ case_study.src_ip }} generated {{ case_study.command_count }} command events. Peak risk: {{ case_study.risk_level }}.</p>
            {% for event in case_study.events %}
            <div class="case-event">
                <div class="time">{{ event.time }}</div>
                <div class="command">{{ event.command }}</div>
                <div><span class="pill">{{ event.attack_type }} / {{ event.risk }}</span><div class="subtitle" style="margin-top:8px;">{{ event.owasp_top10 }}<br>{{ event.mitre }}</div></div>
            </div>
            {% endfor %}
            {% else %}
            <div class="empty">No command-rich session was found in the last 24 hours.</div>
            {% endif %}
        </section>

        <section class="card" style="margin-top:18px;">
            <h2>Critical and High Events</h2>
            {% if critical_events %}
            <table><thead><tr><th>Time</th><th>Attacker</th><th>Phase</th><th>Severity</th><th>OWASP</th><th>MITRE</th><th>Finding</th></tr></thead><tbody>
                {% for event in critical_events[:12] %}
                <tr>
                    <td>{{ event.timestamp }}</td>
                    <td>{{ event.src_ip }}</td>
                    <td>{{ event.attack_phase }}</td>
                    <td>{{ event.severity }}</td>
                    <td>{{ event.owasp_top10 }}</td>
                    <td>{{ event.mitre }}</td>
                    <td>{{ event.explanation }}</td>
                </tr>
                {% endfor %}
            </tbody></table>
            {% else %}<div class="empty">No critical or high-severity events were observed.</div>{% endif %}
        </section>

        <section class="card" style="margin-top:18px;">
            <h2>Recommendations</h2>
            <ul>
                {% for item in recommendations %}<li>{{ item }}</li>{% endfor %}
            </ul>
        </section>

        {% if include_raw_logs %}
        <section class="card" style="margin-top:18px;">
            <h2>Raw Log Appendix</h2>
            {% if raw_logs %}
            <table><thead><tr><th>Time</th><th>Attacker</th><th>Event</th><th>Command</th><th>OWASP</th><th>MITRE</th></tr></thead><tbody>
                {% for event in raw_logs[:40] %}
                <tr><td>{{ event.timestamp }}</td><td>{{ event.src_ip }}</td><td>{{ event.eventid }}</td><td>{{ event.command }}</td><td>{{ event.owasp_top10 }}</td><td>{{ event.mitre }}</td></tr>
                {% endfor %}
            </tbody></table>
            {% else %}<div class="empty">No raw logs matched this report window.</div>{% endif %}
        </section>
        {% endif %}

        <div class="footer">Generated {{ generated_at }} by Sentinel Watcher SOC Dashboard.</div>
    </main>

    <script>
        const trendLabels = {{ trend_labels_json | safe }};
        const trendValues = {{ trend_values_json | safe }};
        const riskLabels = {{ risk_labels_json | safe }};
        const riskValues = {{ risk_values_json | safe }};
        const attackTypeLabels = {{ attack_type_labels_json | safe }};
        const attackTypeValues = {{ attack_type_values_json | safe }};
        const owaspLabels = {{ owasp_labels_json | safe }};
        const owaspValues = {{ owasp_values_json | safe }};
        const mitreTacticLabels = {{ mitre_tactic_labels_json | safe }};
        const mitreTacticValues = {{ mitre_tactic_values_json | safe }};

        if (Chart.defaults.global) {
            Chart.defaults.global.defaultFontColor = '#152033';
            Chart.defaults.global.animation = false;
        } else {
            Chart.defaults.color = '#152033';
            Chart.defaults.borderColor = '#d9e2ec';
            Chart.defaults.animation = false;
        }
        const palette = ['#168aad', '#2f9e72', '#c98a12', '#d64550', '#6f42c1', '#0f766e', '#f97316', '#475569'];

        new Chart(document.getElementById('trendChart'), {
            type: 'line',
            data: {
                labels: trendLabels,
                datasets: [{
                    label: 'Attacks',
                    data: trendValues,
                    borderColor: '#168aad',
                    backgroundColor: 'rgba(22,138,173,0.14)',
                    fill: true,
                    tension: 0.35,
                    pointRadius: 2
                }]
            },
            options: {
                responsive: true,
                animation: false,
                legend: { display: false },
                scales: { yAxes: [{ ticks: { beginAtZero: true, precision: 0 } }] }
            }
        });

        new Chart(document.getElementById('riskChart'), {
            type: 'pie',
            data: {
                labels: riskLabels,
                datasets: [{
                    data: riskValues,
                    backgroundColor: ['#b91c1c', '#d64550', '#c98a12', '#2f9e72'],
                    borderColor: '#ffffff',
                    borderWidth: 2
                }]
            },
            options: { responsive: true, animation: false, legend: { position: 'bottom' } }
        });

        const renderBar = (elementId, labels, values, horizontal = true) => {
            const canvas = document.getElementById(elementId);
            if (!canvas) return;
            new Chart(canvas, {
                type: horizontal ? 'horizontalBar' : 'bar',
                data: {
                    labels,
                    datasets: [{
                        data: values,
                        backgroundColor: labels.map((_, index) => palette[index % palette.length]),
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    animation: false,
                    legend: { display: false },
                    scales: { xAxes: [{ ticks: { beginAtZero: true, precision: 0 } }] }
                }
            });
        };

        renderBar('attackTypeChart', attackTypeLabels, attackTypeValues);
        renderBar('owaspChart', owaspLabels, owaspValues);
        renderBar('mitreTacticChart', mitreTacticLabels, mitreTacticValues);
    </script>
</body>
</html>
    """

    template_env = Environment(autoescape=select_autoescape(enabled_extensions=("html", "xml"), default_for_string=True))
    template = template_env.from_string(template_source)
    html = template.render(
        **report_context,
        report_date=report_generated_at.strftime("%B %d, %Y"),
        trend_labels_json=json.dumps(report_context["trend_labels"]),
        trend_values_json=json.dumps(report_context["trend_values"]),
        risk_labels_json=json.dumps(report_context["risk_labels"]),
        risk_values_json=json.dumps(report_context["risk_values"]),
        attack_type_labels_json=json.dumps([item["label"] for item in attack_type_counts]),
        attack_type_values_json=json.dumps([item["count"] for item in attack_type_counts]),
        owasp_labels_json=json.dumps([item["label"] for item in owasp_counts]),
        owasp_values_json=json.dumps([item["count"] for item in owasp_counts]),
        mitre_tactic_labels_json=json.dumps([item["label"] for item in mitre_tactic_counts]),
        mitre_tactic_values_json=json.dumps([item["count"] for item in mitre_tactic_counts]),
    )

    output_format = (output_format or "html").lower()
    if output_format not in {"html", "docx", "pdf"}:
        output_format = "html"
    safe_report_name = re.sub(r"[^A-Za-z0-9._-]+", "_", (report_name or "").strip()).strip("._-")
    if not safe_report_name:
        safe_report_name = f"report_{report_generated_at.strftime('%Y%m%d_%H%M%S')}"
    report_path = output_dir / f"{safe_report_name}.{output_format}"
    if report_path.exists():
        report_path = output_dir / f"{safe_report_name}_{report_generated_at.strftime('%Y%m%d_%H%M%S')}.{output_format}"
    if output_format == "docx":
        write_docx_report(report_path, report_context)
    elif output_format == "pdf":
        write_pdf_report(report_path, report_context, html=html)
    else:
        report_path.write_text(html, encoding="utf-8")
    save_report_metadata(report_path, {
        "display_name": (report_name or "").strip() or report_path.name,
        "report_type": report_title,
        "format": output_format.upper(),
        "generated_at": report_generated_at.strftime("%Y-%m-%d %H:%M:%S"),
        "generated_by": generated_by,
        "date_range_start": window_start.strftime("%Y-%m-%d %H:%M:%S"),
        "date_range_end": window_end.strftime("%Y-%m-%d %H:%M:%S"),
        "status": "Generated",
        "summary": executive_summary,
    })
    return str(report_path)

def get_reports_dir():
    return Path(__file__).resolve().parents[2] / "reports"

def list_generated_reports():
    reports_dir = get_reports_dir()
    reports_dir.mkdir(parents=True, exist_ok=True)
    reports = []
    report_files = [
        path for path in reports_dir.iterdir()
        if path.is_file() and path.suffix.lower() in {".html", ".docx", ".pdf"}
    ]
    for report_path in sorted(
        report_files,
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    ):
        stat = report_path.stat()
        meta_path = report_path.with_suffix(report_path.suffix + ".json")
        metadata = {}
        if meta_path.exists():
            try:
                metadata = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                metadata = {}
        size_kb = stat.st_size / 1024
        reports.append({
            "id": report_path.stem,
            "name": metadata.get("display_name", report_path.name),
            "filename": report_path.name,
            "report_type": metadata.get("report_type", "Executive Report"),
            "format": report_path.suffix.lstrip(".").upper(),
            "status": metadata.get("status", "Generated"),
            "generated_date": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "size": f"{size_kb:.1f} KB",
            "size_bytes": stat.st_size,
            "view_url": url_for("view_report_file", filename=report_path.name),
            "download_url": url_for("download_report_file", filename=report_path.name),
            "email_url": url_for("email_report_file", filename=report_path.name),
        })
    return reports

def save_report_metadata(report_path, metadata):
    meta_path = Path(report_path).with_suffix(Path(report_path).suffix + ".json")
    meta_path.write_text(json.dumps(metadata, indent=2, default=str), encoding="utf-8")

def parse_report_email_recipients(raw_recipients):
    recipients_text = (raw_recipients or os.getenv("SOC_REPORT_EMAIL_TO") or "").strip()
    if not recipients_text:
        raise ValueError("Set SOC_REPORT_EMAIL_TO or enter a recipient email address.")

    recipients = []
    for part in re.split(r"[;,]", recipients_text):
        name, address = parseaddr(part.strip())
        if not address:
            continue
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address):
            raise ValueError(f"Invalid recipient email address: {part.strip()}")
        recipients.append(address)

    if not recipients:
        raise ValueError("Enter at least one valid recipient email address.")
    return recipients

·def send_report_email(report_path, recipients=None, subject=None, body=None):
    report_path = Path(report_path)
    if not report_path.exists() or not report_path.is_file():
        raise FileNotFoundError("Report file not found.")

    smtp_host = (os.getenv("SOC_SMTP_HOST") or "").strip()
    if not smtp_host:
        raise RuntimeError("Set SOC_SMTP_HOST before sending report emails.")

    use_ssl = env_flag("SOC_SMTP_USE_SSL", "0")
    use_tls = env_flag("SOC_SMTP_USE_TLS", "1")
    default_port = 465 if use_ssl else (587 if use_tls else 25)
    smtp_port = int(os.getenv("SOC_SMTP_PORT", str(default_port)))
    smtp_username = (os.getenv("SOC_SMTP_USERNAME") or "").strip()
    smtp_password = os.getenv("SOC_SMTP_PASSWORD") or ""
    sender = (os.getenv("SOC_SMTP_FROM") or smtp_username).strip()
    if not sender:
        raise RuntimeError("Set SOC_SMTP_FROM or SOC_SMTP_USERNAME before sending report emails.")

    recipient_list = parse_report_email_recipients(recipients)
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(recipient_list)
    msg["Subject"] = subject or f"Sentinel Watcher SOC Report: {report_path.name}"
    msg.set_content(body or (
        "A Sentinel Watcher SOC report is attached.\n\n"
        f"Report: {report_path.name}\n"
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
    ))

    content_type, _ = mimetypes.guess_type(report_path.name)
    maintype, subtype = (content_type or "application/octet-stream").split("/", 1)
    msg.add_attachment(
        report_path.read_bytes(),
        maintype=maintype,
        subtype=subtype,
        filename=report_path.name,
    )

    smtp_cls = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
    with smtp_cls(smtp_host, smtp_port, timeout=30) as smtp:
        if not use_ssl and use_tls:
            smtp.starttls()
        if smtp_username:
            smtp.login(smtp_username, smtp_password)
        smtp.send_message(msg)

    return recipient_list

def write_docx_report(report_path, context):
    def paragraph(text, style=None):
        style_tag = f'<w:pStyle w:val="{style}"/>' if style else ""
        return (
            "<w:p><w:pPr>" + style_tag + "</w:pPr><w:r><w:t xml:space=\"preserve\">"
            + html_escape(str(text or ""))
            + "</w:t></w:r></w:p>"
        )

    def table(rows):
        body = []
        for row in rows:
            cells = "".join(
                "<w:tc><w:p><w:r><w:t xml:space=\"preserve\">"
                + html_escape(str(cell or ""))
                + "</w:t></w:r></w:p></w:tc>"
                for cell in row
            )
            body.append("<w:tr>" + cells + "</w:tr>")
        return "<w:tbl><w:tblPr><w:tblBorders><w:top w:val=\"single\" w:sz=\"4\"/><w:left w:val=\"single\" w:sz=\"4\"/><w:bottom w:val=\"single\" w:sz=\"4\"/><w:right w:val=\"single\" w:sz=\"4\"/><w:insideH w:val=\"single\" w:sz=\"4\"/><w:insideV w:val=\"single\" w:sz=\"4\"/></w:tblBorders></w:tblPr>" + "".join(body) + "</w:tbl>"

    def empty_text(label):
        return paragraph(f"No {label} available for this report window.")

    def table_or_empty(label, rows):
        return table(rows) if len(rows) > 1 else empty_text(label)

    document_parts = [
        paragraph("Sentinel Watcher", "Title"),
        paragraph(context["report_title"], "Title"),
        paragraph(f"Generated: {context['generated_at']}"),
        paragraph(f"Date Range: {context['window_label']}"),
        paragraph(f"Generated By: {context['generated_by']}"),
        paragraph("Executive Summary", "Heading1"),
        paragraph(context["executive_summary"]),
        table([
            ["Metric", "Value"],
            ["Total Attacks", context["total_attacks"]],
            ["Unique Attacker IPs", context["unique_attackers"]],
            ["Average Session Duration", context["average_session_duration"]],
            ["Attacks Blocked", f"{context['containment_rate']}%"],
            ["Overall Risk Level", context["overall_risk_level"]],
            ["Most Active Attacker", context["most_active_attacker"]],
            ["Most Common Attack Type", context["most_common_attack_type"]],
        ]),
        paragraph("Threat Trend", "Heading1"),
        table([["Time", "Events"]] + list(zip(context["trend_labels"], context["trend_values"]))),
        paragraph("Risk Distribution", "Heading1"),
        table([["Severity", "Events"]] + [[row["label"], row["count"]] for row in context["risk_profile"]]),
        paragraph("Top Attacker IP Addresses", "Heading1"),
        table_or_empty("attacker IP data", [["IP Address", "Events"]] + [[row["ip"], row["count"]] for row in context["top_attackers"]]),
        paragraph("Top Attacking Countries", "Heading1"),
        table_or_empty("country intelligence", [["Country", "Events"]] + [[row["country"], row["count"]] for row in context["top_countries"]]),
        paragraph("Top Destination Ports", "Heading1"),
        table_or_empty("destination port data", [["Port", "Events"]] + [[row["port"], row["count"]] for row in context["top_ports"]]),
        paragraph("Top Commands Executed", "Heading1"),
        table_or_empty("command telemetry", [["Command", "Count"]] + [[row["command"], row["count"]] for row in context["top_commands"]]),
        paragraph("Top Honey Files", "Heading1"),
        table_or_empty("honey file access data", [["File", "Touches"]] + [[row["path"], row["count"]] for row in context["top_honey_files"]]),
        paragraph("YARA Detection Summary", "Heading1"),
        table([
            ["Metric", "Value"],
            ["Files Scanned", context["yara_total_scans"]],
            ["Rule Matches", context["yara_total_matches"]],
        ]),
        paragraph("Top YARA Rules", "Heading1"),
        table_or_empty("YARA rule matches", [["Rule", "Count"]] + [[row["rule"], row["count"]] for row in context["yara_top_rules"]]),
        paragraph("YARA Evidence", "Heading1"),
        table_or_empty("YARA evidence", [["Time", "Source", "File", "Rule", "Severity", "Description"]] + [
            [row["time"], row["source"], row["file_name"], row["rule"], row["severity"], row["description"]]
            for row in context["yara_evidence"][:12]
        ]),
        paragraph("Hybrid File Analysis", "Heading1"),
        table([
            ["Metric", "Value"],
            ["Artifacts Analyzed", context["file_total_analyses"]],
            ["Suspicious Files", context["suspicious_file_count"]],
            ["VT Confirmed Payloads", context["vt_confirmed_payloads"]],
            ["MIME Mismatches", context["mime_mismatch_count"]],
        ]),
        paragraph("File Evidence", "Heading1"),
        table_or_empty("file-analysis evidence", [["Time", "Source", "File", "SHA256", "MIME", "VT", "YARA", "Risk"]] + [
            [
                row["time"],
                row["source"],
                row["file_name"],
                row["sha256"],
                row["mime"],
                f"{row['vt_verdict']} / {row['vt_detections']}",
                row["yara_rule"],
                row["risk"],
            ]
            for row in context["file_evidence"][:12]
        ]),
        paragraph("Attack Types", "Heading1"),
        table_or_empty("attack type data", [["Attack Type", "Events"]] + [[row["label"], row["count"]] for row in context["attack_type_counts"]]),
        paragraph("Attack Phases", "Heading1"),
        table_or_empty("attack phase data", [["Phase", "Events"]] + [[row["label"], row["count"]] for row in context["phase_counts"]]),
        paragraph("OWASP Top 10", "Heading1"),
        table_or_empty("OWASP Top 10 mappings", [["Category", "Events"]] + [[row["label"], row["count"]] for row in context["owasp_counts"]]),
        paragraph("MITRE ATT&CK", "Heading1"),
        table_or_empty("MITRE ATT&CK mappings", [["Technique", "Events"]] + [[row["label"], row["count"]] for row in context["mitre_counts"]]),
        paragraph("Case Study: Most Complex Session", "Heading1"),
    ]

    if context.get("case_study"):
        case = context["case_study"]
        document_parts.extend([
            paragraph(f"Session {case['session_id']} from {case['src_ip']} generated {case['command_count']} command events. Peak risk: {case['risk_level']}."),
            table([["Time", "Command", "Attack Type", "Risk", "OWASP", "MITRE"]] + [
                [row["time"], row["command"], row["attack_type"], row["risk"], row["owasp_top10"], row["mitre"]]
                for row in case["events"]
            ]),
        ])
    else:
        document_parts.append(empty_text("command-rich session data"))

    document_parts.extend([
        paragraph("Critical Events", "Heading1"),
        table_or_empty("critical event data", [["Timestamp", "Attacker IP", "Phase", "Severity", "OWASP", "MITRE", "Explanation"]] + [
            [row["timestamp"], row["src_ip"], row["attack_phase"], row["severity"], row["owasp_top10"], row["mitre"], row["explanation"]]
            for row in context["critical_events"]
        ]),
        paragraph("Recommendations", "Heading1"),
        *[paragraph(f"- {item}") for item in context["recommendations"]],
    ])

    if context.get("include_raw_logs"):
        document_parts.append(paragraph("Raw Log Appendix", "Heading1"))
        document_parts.append(table_or_empty("raw log data", [["Timestamp", "Attacker IP", "Event", "Command", "OWASP", "MITRE"]] + [
            [row["timestamp"], row["src_ip"], row["eventid"], row["command"], row["owasp_top10"], row["mitre"]]
            for row in context["raw_logs"][:50]
        ]))

    document_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:body>""" + "".join(document_parts) + "<w:sectPr/></w:body></w:document>"
    content_types = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"""
    rels = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""
    with zipfile.ZipFile(report_path, "w", zipfile.ZIP_DEFLATED) as docx:
        docx.writestr("[Content_Types].xml", content_types)
        docx.writestr("_rels/.rels", rels)
        docx.writestr("word/document.xml", document_xml)

def render_html_report_to_pdf(html, report_path):
    wkhtmltopdf = shutil.which("wkhtmltopdf")
    if not wkhtmltopdf:
        raise RuntimeError(
            "PDF export now renders the real HTML report so charts match exactly. "
            "Install wkhtmltopdf first: sudo apt-get install -y wkhtmltopdf"
        )

    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".html",
        prefix="sentinel-report-",
        encoding="utf-8",
        delete=False,
    ) as temp_file:
        temp_file.write(html)
        temp_html_path = Path(temp_file.name)

    command = [
        wkhtmltopdf,
        "--enable-local-file-access",
        "--javascript-delay",
        "2500",
        "--no-stop-slow-scripts",
        "--print-media-type",
        "--background",
        "--page-size",
        "A4",
        "--margin-top",
        "8mm",
        "--margin-right",
        "8mm",
        "--margin-bottom",
        "8mm",
        "--margin-left",
        "8mm",
        str(temp_html_path),
        str(report_path),
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
    finally:
        try:
            temp_html_path.unlink()
        except OSError:
            pass

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(f"wkhtmltopdf failed to render the HTML report PDF. {detail}")

def write_pdf_report(report_path, context, html=None):
    if html:
        render_html_report_to_pdf(html, report_path)
        return

    def append_section(lines, title):
        if lines and lines[-1] != "":
            lines.append("")
        lines.append(title)

    def append_rows(lines, rows, formatter, empty_message):
        if rows:
            lines.extend(formatter(row) for row in rows)
        else:
            lines.append(empty_message)

    lines = [
        "Sentinel Watcher",
        context["report_title"],
        f"Generated: {context['generated_at']}",
        f"Date Range: {context['window_label']}",
        f"Generated By: {context['generated_by']}",
        "",
        "Executive Summary",
        context["executive_summary"],
        "",
        f"Total Attacks: {context['total_attacks']}",
        f"Unique Attackers: {context['unique_attackers']}",
        f"Average Session Duration: {context['average_session_duration']}",
        f"Attacks Blocked: {context['containment_rate']}%",
        f"Overall Risk Level: {context['overall_risk_level']}",
        f"Most Active Attacker: {context['most_active_attacker']}",
        f"Most Common Attack Type: {context['most_common_attack_type']}",
    ]

    append_section(lines, "Threat Trend")
    lines.extend(
        f"- {label}: {value} events"
        for label, value in zip(context["trend_labels"], context["trend_values"])
    )

    append_section(lines, "Risk Distribution")
    lines.extend(f"- {row['label']}: {row['count']} events ({row['percentage']}%)" for row in context["risk_profile"])

    append_section(lines, "Top Attackers")
    append_rows(lines, context["top_attackers"], lambda row: f"- {row['ip']}: {row['count']} events", "No attacker IP data available.")

    append_section(lines, "Top Attacking Countries")
    append_rows(lines, context["top_countries"], lambda row: f"- {row['country']}: {row['count']} events", "No country intelligence available.")

    append_section(lines, "Top Destination Ports")
    append_rows(lines, context["top_ports"], lambda row: f"- {row['port']}: {row['count']} events", "No destination port data available.")

    append_section(lines, "Top Commands Executed")
    append_rows(lines, context["top_commands"], lambda row: f"- {row['command']}: {row['count']}", "No command telemetry available.")

    append_section(lines, "Top Honey Files")
    append_rows(lines, context["top_honey_files"], lambda row: f"- {row['path']}: {row['count']} touches", "No honey file access observed.")

    append_section(lines, "YARA Detection Summary")
    lines.append(f"- Files Scanned: {context['yara_total_scans']}")
    lines.append(f"- Rule Matches: {context['yara_total_matches']}")

    append_section(lines, "Top YARA Rules")
    append_rows(lines, context["yara_top_rules"], lambda row: f"- {row['rule']}: {row['count']} matches", "No YARA rule matches detected.")

    append_section(lines, "YARA Evidence")
    append_rows(
        lines,
        context["yara_evidence"][:12],
        lambda row: f"- {row['time']} {row['source']} {row['file_name']} | {row['rule']} | {row['severity']} | {row['description']}",
        "No YARA evidence matched this report window.",
    )

    append_section(lines, "Hybrid File Analysis")
    lines.append(f"- Artifacts Analyzed: {context['file_total_analyses']}")
    lines.append(f"- Suspicious Files: {context['suspicious_file_count']}")
    lines.append(f"- VT Confirmed Payloads: {context['vt_confirmed_payloads']}")
    lines.append(f"- MIME Mismatches: {context['mime_mismatch_count']}")

    append_section(lines, "File Evidence")
    append_rows(
        lines,
        context["file_evidence"][:12],
        lambda row: f"- {row['time']} {row['source']} {row['file_name']} | {row['sha256']} | MIME={row['mime']} mismatch={row['mime_mismatch']} | VT={row['vt_verdict']}/{row['vt_detections']} | YARA={row['yara_rule']} | {row['risk']}",
        "No suspicious file-analysis evidence matched this report window.",
    )

    append_section(lines, "Attack Types")
    append_rows(lines, context["attack_type_counts"], lambda row: f"- {row['label']}: {row['count']} events", "No attack type data available.")

    append_section(lines, "Attack Phases")
    append_rows(lines, context["phase_counts"], lambda row: f"- {row['label']}: {row['count']} events", "No attack phase data available.")

    append_section(lines, "OWASP Top 10")
    append_rows(lines, context["owasp_counts"], lambda row: f"- {row['label']}: {row['count']} events", "No OWASP Top 10 mappings detected.")

    append_section(lines, "MITRE ATT&CK")
    append_rows(lines, context["mitre_counts"], lambda row: f"- {row['label']}: {row['count']} events", "No MITRE ATT&CK mappings detected.")

    append_section(lines, "Case Study: Most Complex Session")
    if context.get("case_study"):
        case = context["case_study"]
        lines.append(f"Session {case['session_id']} from {case['src_ip']} generated {case['command_count']} command events. Peak risk: {case['risk_level']}.")
        lines.extend(
            f"- {row['time']} {row['attack_type']} {row['risk']} | {row['owasp_top10']} | {row['mitre']} | {row['command']}"
            for row in case["events"]
        )
    else:
        lines.append("No command-rich session was found in this report window.")

    append_section(lines, "Critical Events")
    append_rows(
        lines,
        context["critical_events"][:12],
        lambda row: f"- {row['timestamp']} {row['src_ip']} {row['attack_phase']} {row['severity']} | {row['owasp_top10']} | {row['mitre']} | {row['explanation']}",
        "No critical or high-severity events were observed.",
    )
    append_section(lines, "Recommendations")
    lines.extend(f"- {item}" for item in context["recommendations"])

    if context.get("include_raw_logs"):
        append_section(lines, "Raw Log Appendix")
        append_rows(
            lines,
            context["raw_logs"][:50],
            lambda row: f"- {row['timestamp']} {row['src_ip']} {row['eventid']} | {row['owasp_top10']} | {row['mitre']} | {row['command']}",
            "No raw logs matched this report window.",
        )

    pages = [lines[index:index + 42] for index in range(0, len(lines), 42)] or [[]]
    objects = []
    kids = []
    for page_index, page_lines in enumerate(pages, start=1):
        content_lines = ["BT", "/F1 10 Tf", "50 780 Td", "14 TL"]
        for line in page_lines:
            safe = str(line).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")[:118]
            content_lines.append(f"({safe}) Tj")
            content_lines.append("T*")
        content_lines.append("ET")
        content = "\n".join(content_lines).encode("latin-1", errors="replace")
        content_obj = len(objects) + 1
        page_obj = len(objects) + 2
        objects.append(f"{content_obj} 0 obj\n<< /Length {len(content)} >>\nstream\n".encode() + content + b"\nendstream\nendobj\n")
        objects.append(f"{page_obj} 0 obj\n<< /Type /Page /Parent 999 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 1000 0 R >> >> /Contents {content_obj} 0 R >>\nendobj\n".encode())
        kids.append(f"{page_obj} 0 R")

    pages_obj_num = len(objects) + 1
    font_obj_num = pages_obj_num + 1
    catalog_obj_num = pages_obj_num + 2
    objects = [
        obj.replace(b"999 0 R", f"{pages_obj_num} 0 R".encode()).replace(b"1000 0 R", f"{font_obj_num} 0 R".encode())
        for obj in objects
    ]
    objects.append(f"{pages_obj_num} 0 obj\n<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(pages)} >>\nendobj\n".encode())
    objects.append(f"{font_obj_num} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".encode())
    objects.append(f"{catalog_obj_num} 0 obj\n<< /Type /Catalog /Pages {pages_obj_num} 0 R >>\nendobj\n".encode())

    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(output))
        output.extend(obj)
    xref_start = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_obj_num} 0 R >>\nstartxref\n{xref_start}\n%%EOF\n".encode())
    Path(report_path).write_bytes(bytes(output))

def fetch_cowrie_logs(
    limit=200,
    time_range="7d",
    source_filter="ALL",
    attack_type_filter="ALL",
    risk_filter="ALL",
    yara_filter="ALL",
    vt_filter="ALL",
    mime_filter="ALL",
    upload_filter="ALL",
):
    if source_filter not in ["ALL", "SSH"]:
        return []

    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()

    time_clause = build_time_clause(time_range)
    has_yara_table = yara_scan_table_exists(cursor)
    has_file_table = file_analysis_table_exists(cursor)

    yara_select = """
            '' AS YaraMatchedRule,
            '' AS YaraSeverity,
            '' AS YaraDescription,
            '' AS YaraStatus
    """
    yara_join = ""
    if has_yara_table:
        yara_select = """
            COALESCE(yara_summary.MatchedRule, '') AS YaraMatchedRule,
            COALESCE(yara_summary.RuleSeverity, '') AS YaraSeverity,
            COALESCE(yara_summary.RuleDescription, '') AS YaraDescription,
            COALESCE(yara_summary.ScanStatus, '') AS YaraStatus
        """
        yara_join = """
        OUTER APPLY (
            SELECT TOP 1
                MatchedRule,
                RuleSeverity,
                RuleDescription,
                ScanStatus
            FROM dbo.YaraScanResults
            WHERE RelatedTable = 'dbo.CowrieLogs'
              AND RelatedLogID = dbo.CowrieLogs.LogID
            ORDER BY
                CASE RuleSeverity
                    WHEN 'VERY_CRITICAL' THEN 5
                    WHEN 'CRITICAL' THEN 4
                    WHEN 'HIGH' THEN 3
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 1
                    ELSE 0
                END DESC,
                ScanTime DESC
        ) AS yara_summary
        """

    file_select = """
            '' AS FileSHA256,
            '' AS FileMimeType,
            CAST(0 AS INT) AS FileMimeMismatch,
            CAST(0 AS INT) AS FileVTMalicious,
            CAST(0 AS INT) AS FileVTDetectionCount,
            CAST(0 AS INT) AS FileVTReputation,
            '' AS FileVTVerdict,
            '' AS FileVTStatus,
            CAST(0 AS INT) AS FileExtensionSuspicious,
            CAST(0 AS INT) AS FileFilenameSuspicious,
            '' AS FileAnalysisStatus
    """
    file_join = ""
    if has_file_table:
        file_select = """
            COALESCE(file_summary.FileSHA256, '') AS FileSHA256,
            COALESCE(file_summary.MimeType, '') AS FileMimeType,
            COALESCE(file_summary.MimeMismatch, 0) AS FileMimeMismatch,
            COALESCE(file_summary.VTMalicious, 0) AS FileVTMalicious,
            COALESCE(file_summary.VTDetectionCount, 0) AS FileVTDetectionCount,
            COALESCE(file_summary.VTReputation, 0) AS FileVTReputation,
            COALESCE(file_summary.VTVerdict, '') AS FileVTVerdict,
            COALESCE(file_summary.VTStatus, '') AS FileVTStatus,
            COALESCE(file_summary.ExtensionSuspicious, 0) AS FileExtensionSuspicious,
            COALESCE(file_summary.FilenameSuspicious, 0) AS FileFilenameSuspicious,
            COALESCE(file_summary.AnalysisStatus, '') AS FileAnalysisStatus
        """
        file_join = """
        OUTER APPLY (
            SELECT TOP 1
                FileSHA256, MimeType, MimeMismatch, VTMalicious, VTDetectionCount,
                VTReputation, VTVerdict, VTStatus, ExtensionSuspicious,
                FilenameSuspicious, AnalysisStatus
            FROM dbo.FileAnalysisResults
            WHERE RelatedTable = 'dbo.CowrieLogs'
              AND RelatedLogID = dbo.CowrieLogs.LogID
            ORDER BY UpdatedAt DESC, AnalysisTime DESC
        ) AS file_summary
        """

    query = f"""
        SELECT TOP {limit}
            LogID, EventTime, SrcIP, CommandInput, RiskScore, RiskLevel, EventID, AttackType, SessionID,
            Country, CountryCode, Region, City, Latitude, Longitude, GeoLabel,
            TI_AbuseConfidence, TI_TotalReports, TI_ISP, TI_CountryName,
            {yara_select},
            {file_select}
        FROM dbo.CowrieLogs
        {yara_join}
        {file_join}
        WHERE EventTime >= {time_clause}
    """

    params = []

    if attack_type_filter != "ALL":
        query += " AND AttackType = ?"
        params.append(attack_type_filter)

    if risk_filter != "ALL":
        query += " AND RiskLevel = ?"
        params.append(risk_filter)

    if has_yara_table:
        if yara_filter == "MATCHED":
            query += " AND COALESCE(yara_summary.MatchedRule, '') <> ''"
        elif yara_filter == "CLEAN":
            query += " AND COALESCE(yara_summary.MatchedRule, '') = ''"

    if has_file_table:
        if vt_filter == "MALICIOUS":
            query += " AND COALESCE(file_summary.VTMalicious, 0) = 1"
        elif vt_filter == "PENDING":
            query += " AND COALESCE(file_summary.AnalysisStatus, '') = 'VT_PENDING'"
        if mime_filter == "MISMATCH":
            query += " AND COALESCE(file_summary.MimeMismatch, 0) = 1"
        if upload_filter == "SUSPICIOUS":
            yara_suspicion_clause = "COALESCE(yara_summary.MatchedRule, '') <> ''" if has_yara_table else "1 = 0"
            query += f"""
 AND (
    COALESCE(file_summary.ExtensionSuspicious, 0) = 1
    OR COALESCE(file_summary.FilenameSuspicious, 0) = 1
    OR COALESCE(file_summary.MimeMismatch, 0) = 1
    OR COALESCE(file_summary.VTMalicious, 0) = 1
    OR {yara_suspicion_clause}
 )
"""
    elif vt_filter != "ALL" or mime_filter != "ALL" or upload_filter != "ALL":
        cursor.close()
        conn.close()
        return []

    query += " ORDER BY LogID DESC"

    cursor.execute(query, params)
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    attacks = []
    for row in rows:
        attacks.append({
            "log_id": f"cowrie-{row.LogID}",
            "timestamp": str(row.EventTime) if row.EventTime else "",
            "src_ip": normalize_ip(row.SrcIP),
            "payload": row.CommandInput or "",
            "score": row.RiskScore or 0,
            "level": row.RiskLevel or "LOW",
            "eventid": row.EventID or "",
            "attack_type": row.AttackType or infer_attack_type(row.EventID, row.CommandInput, row.RiskLevel),
            "source": "SSH",
            "session_id": row.SessionID or "",
            "method": "",
            "notes": "",
            "geo": row.GeoLabel or row.Country or "Unknown",
            "country": row.Country or "Unknown",
            "country_code": row.CountryCode or "",
            "region": row.Region or "",
            "city": row.City or "",
            "lat": row.Latitude,
            "lon": row.Longitude,
            "owasp_top10": infer_owasp_top10(
                source="SSH",
                attack_type=row.AttackType or infer_attack_type(row.EventID, row.CommandInput, row.RiskLevel),
                eventid=row.EventID or "",
                payload=row.CommandInput or "",
            ),
            "ti_abuse_confidence": row.TI_AbuseConfidence or 0,
            "ti_total_reports": row.TI_TotalReports or 0,
            "ti_isp": row.TI_ISP or "",
            "ti_country_name": row.TI_CountryName or "",
            "yara_matched": bool((row.YaraMatchedRule or "").strip()),
            "yara_rule_name": row.YaraMatchedRule or "",
            "yara_severity": row.YaraSeverity or "",
            "yara_description": row.YaraDescription or "",
            "yara_status": row.YaraStatus or "",
            "file_sha256": row.FileSHA256 or "",
            "mime_type": row.FileMimeType or "",
            "mime_mismatch": bool(row.FileMimeMismatch),
            "vt_malicious": bool(row.FileVTMalicious),
            "vt_detection_count": row.FileVTDetectionCount or 0,
            "vt_reputation": row.FileVTReputation or 0,
            "vt_verdict": row.FileVTVerdict or "",
            "vt_status": row.FileVTStatus or "",
            "extension_suspicious": bool(row.FileExtensionSuspicious),
            "filename_suspicious": bool(row.FileFilenameSuspicious),
            "file_analysis_status": row.FileAnalysisStatus or "",
        })
    return attacks

def fetch_web_logs(
    limit=200,
    time_range="7d",
    source_filter="ALL",
    attack_type_filter="ALL",
    risk_filter="ALL",
    yara_filter="ALL",
    vt_filter="ALL",
    mime_filter="ALL",
    upload_filter="ALL",
):
    if source_filter not in ["ALL", "WEB"]:
        return []

    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()

    time_clause = build_time_clause(time_range)
    has_yara_table = yara_scan_table_exists(cursor)
    has_file_table = file_analysis_table_exists(cursor)

    yara_select = """
            '' AS YaraMatchedRule,
            '' AS YaraSeverity,
            '' AS YaraDescription,
            '' AS YaraStatus
    """
    yara_join = ""
    if has_yara_table:
        yara_select = """
            COALESCE(yara_summary.MatchedRule, '') AS YaraMatchedRule,
            COALESCE(yara_summary.RuleSeverity, '') AS YaraSeverity,
            COALESCE(yara_summary.RuleDescription, '') AS YaraDescription,
            COALESCE(yara_summary.ScanStatus, '') AS YaraStatus
        """
        yara_join = """
        OUTER APPLY (
            SELECT TOP 1
                MatchedRule,
                RuleSeverity,
                RuleDescription,
                ScanStatus
            FROM dbo.YaraScanResults
            WHERE RelatedTable = 'dbo.WebHoneypotLogs'
              AND RelatedLogID = dbo.WebHoneypotLogs.LogID
            ORDER BY
                CASE RuleSeverity
                    WHEN 'VERY_CRITICAL' THEN 5
                    WHEN 'CRITICAL' THEN 4
                    WHEN 'HIGH' THEN 3
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 1
                    ELSE 0
                END DESC,
                ScanTime DESC
        ) AS yara_summary
        """

    file_select = """
            '' AS FileSHA256,
            '' AS FileMimeType,
            CAST(0 AS INT) AS FileMimeMismatch,
            CAST(0 AS INT) AS FileVTMalicious,
            CAST(0 AS INT) AS FileVTDetectionCount,
            CAST(0 AS INT) AS FileVTReputation,
            '' AS FileVTVerdict,
            '' AS FileVTStatus,
            CAST(0 AS INT) AS FileExtensionSuspicious,
            CAST(0 AS INT) AS FileFilenameSuspicious,
            '' AS FileAnalysisStatus
    """
    file_join = ""
    if has_file_table:
        file_select = """
            COALESCE(file_summary.FileSHA256, '') AS FileSHA256,
            COALESCE(file_summary.MimeType, '') AS FileMimeType,
            COALESCE(file_summary.MimeMismatch, 0) AS FileMimeMismatch,
            COALESCE(file_summary.VTMalicious, 0) AS FileVTMalicious,
            COALESCE(file_summary.VTDetectionCount, 0) AS FileVTDetectionCount,
            COALESCE(file_summary.VTReputation, 0) AS FileVTReputation,
            COALESCE(file_summary.VTVerdict, '') AS FileVTVerdict,
            COALESCE(file_summary.VTStatus, '') AS FileVTStatus,
            COALESCE(file_summary.ExtensionSuspicious, 0) AS FileExtensionSuspicious,
            COALESCE(file_summary.FilenameSuspicious, 0) AS FileFilenameSuspicious,
            COALESCE(file_summary.AnalysisStatus, '') AS FileAnalysisStatus
        """
        file_join = """
        OUTER APPLY (
            SELECT TOP 1
                FileSHA256, MimeType, MimeMismatch, VTMalicious, VTDetectionCount,
                VTReputation, VTVerdict, VTStatus, ExtensionSuspicious,
                FilenameSuspicious, AnalysisStatus
            FROM dbo.FileAnalysisResults
            WHERE RelatedTable = 'dbo.WebHoneypotLogs'
              AND RelatedLogID = dbo.WebHoneypotLogs.LogID
            ORDER BY UpdatedAt DESC, AnalysisTime DESC
        ) AS file_summary
        """

    query = f"""
        SELECT TOP {limit}
            LogID, EventTime, SrcIP, Payload, RiskScore, RiskLevel, AttackType, Stage, Path, Notes, SessionID, Method,
            Country, CountryCode, Region, City, Latitude, Longitude, GeoLabel,
            TI_AbuseConfidence, TI_TotalReports, TI_ISP, TI_CountryName,
            {yara_select},
            {file_select}
        FROM dbo.WebHoneypotLogs
        {yara_join}
        {file_join}
        WHERE EventTime >= {time_clause}
    """

    params = []

    if attack_type_filter != "ALL":
        query += " AND AttackType = ?"
        params.append(attack_type_filter)

    if risk_filter != "ALL":
        query += " AND RiskLevel = ?"
        params.append(risk_filter)

    if has_yara_table:
        if yara_filter == "MATCHED":
            query += " AND COALESCE(yara_summary.MatchedRule, '') <> ''"
        elif yara_filter == "CLEAN":
            query += " AND COALESCE(yara_summary.MatchedRule, '') = ''"

    if has_file_table:
        if vt_filter == "MALICIOUS":
            query += " AND COALESCE(file_summary.VTMalicious, 0) = 1"
        elif vt_filter == "PENDING":
            query += " AND COALESCE(file_summary.AnalysisStatus, '') = 'VT_PENDING'"
        if mime_filter == "MISMATCH":
            query += " AND COALESCE(file_summary.MimeMismatch, 0) = 1"
        if upload_filter == "SUSPICIOUS":
            yara_suspicion_clause = "COALESCE(yara_summary.MatchedRule, '') <> ''" if has_yara_table else "1 = 0"
            query += f"""
 AND (
    COALESCE(file_summary.ExtensionSuspicious, 0) = 1
    OR COALESCE(file_summary.FilenameSuspicious, 0) = 1
    OR COALESCE(file_summary.MimeMismatch, 0) = 1
    OR COALESCE(file_summary.VTMalicious, 0) = 1
    OR {yara_suspicion_clause}
 )
"""
    elif vt_filter != "ALL" or mime_filter != "ALL" or upload_filter != "ALL":
        cursor.close()
        conn.close()
        return []

    query += " ORDER BY LogID DESC"

    cursor.execute(query, params)
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    attacks = []
    for row in rows:
        payload = row.Payload or row.Path or ""
        attacks.append({
            "log_id": f"web-{row.LogID}",
            "timestamp": str(row.EventTime) if row.EventTime else "",
            "src_ip": normalize_ip(row.SrcIP),
            "payload": payload,
            "score": row.RiskScore or 0,
            "level": row.RiskLevel or "LOW",
            "eventid": row.Path or "",
            "attack_type": row.AttackType or "Unknown",
            "db_stage": row.Stage or "",
            "source": "WEB",
            "session_id": row.SessionID or "",
            "method": row.Method or "",
            "notes": row.Notes or "",
            "geo": row.GeoLabel or row.Country or "Unknown",
            "country": row.Country or "Unknown",
            "country_code": row.CountryCode or "",
            "region": row.Region or "",
            "city": row.City or "",
            "lat": row.Latitude,
            "lon": row.Longitude,
            "owasp_top10": infer_owasp_top10(
                source="WEB",
                attack_type=row.AttackType or "Unknown",
                eventid=row.Path or "",
                payload=f"{payload} {row.Notes or ''}",
                method=row.Method or "",
            ),
            "ti_abuse_confidence": row.TI_AbuseConfidence or 0,
            "ti_total_reports": row.TI_TotalReports or 0,
            "ti_isp": row.TI_ISP or "",
            "ti_country_name": row.TI_CountryName or "",
            "yara_matched": bool((row.YaraMatchedRule or "").strip()),
            "yara_rule_name": row.YaraMatchedRule or "",
            "yara_severity": row.YaraSeverity or "",
            "yara_description": row.YaraDescription or "",
            "yara_status": row.YaraStatus or "",
            "file_sha256": row.FileSHA256 or "",
            "mime_type": row.FileMimeType or "",
            "mime_mismatch": bool(row.FileMimeMismatch),
            "vt_malicious": bool(row.FileVTMalicious),
            "vt_detection_count": row.FileVTDetectionCount or 0,
            "vt_reputation": row.FileVTReputation or 0,
            "vt_verdict": row.FileVTVerdict or "",
            "vt_status": row.FileVTStatus or "",
            "extension_suspicious": bool(row.FileExtensionSuspicious),
            "filename_suspicious": bool(row.FileFilenameSuspicious),
            "file_analysis_status": row.FileAnalysisStatus or "",
        })
    return attacks

def fetch_all_logs(
    limit_each=200,
    time_range="7d",
    source_filter="ALL",
    attack_type_filter="ALL",
    risk_filter="ALL",
    yara_filter="ALL",
    vt_filter="ALL",
    mime_filter="ALL",
    upload_filter="ALL",
):
    combined = (
        fetch_cowrie_logs(limit_each, time_range, source_filter, attack_type_filter, risk_filter, yara_filter, vt_filter, mime_filter, upload_filter)
        + fetch_web_logs(limit_each, time_range, source_filter, attack_type_filter, risk_filter, yara_filter, vt_filter, mime_filter, upload_filter)
    )
    combined.sort(key=lambda x: x["timestamp"], reverse=True)
    return combined[:300]

def build_dashboard_data(
    time_range="7d",
    source_filter="ALL",
    attack_type_filter="ALL",
    risk_filter="ALL",
    yara_filter="ALL",
    vt_filter="ALL",
    mime_filter="ALL",
    upload_filter="ALL",
):
    attacks = fetch_all_logs(200, time_range, source_filter, attack_type_filter, risk_filter, yara_filter, vt_filter, mime_filter, upload_filter)

    total = len(attacks)
    very_critical = len([a for a in attacks if a["level"] == "VERY_CRITICAL"])
    critical = len([a for a in attacks if a["level"] == "CRITICAL"])
    high = len([a for a in attacks if a["level"] == "HIGH"])
    medium = len([a for a in attacks if a["level"] == "MEDIUM"])
    low = len([a for a in attacks if a["level"] == "LOW"])
    unique_attackers = len(set(a["src_ip"] for a in attacks if a["src_ip"]))

    ip_counter = Counter(a["src_ip"] for a in attacks if a["src_ip"])
    top_ips = ip_counter.most_common(5)

    risk_counter = Counter(a["level"] for a in attacks if a["level"])
    attack_type_counter = Counter(a["attack_type"] for a in attacks if a["attack_type"])
    owasp_counter = Counter(a["owasp_top10"] for a in attacks if a.get("owasp_top10"))
    attack_type_chart_items = [
        (label, count)
        for label, count in attack_type_counter.items()
        if label not in {"Normal Interaction", "Network Traffic"}
    ]
    owasp_chart_items = [
        (label, count)
        for label, count in owasp_counter.items()
        if label != "N/A - No Direct Mapping"
    ]
    source_counter = Counter(a["source"] for a in attacks if a["source"])

    timeline_counter = defaultdict(int)
    for a in attacks:
        ts = a["timestamp"]
        if len(ts) >= 19:
            if time_range in ["1h", "24h"]:
                label = ts[11:16]
            else:
                label = ts[:10]
        else:
            label = ts
        timeline_counter[label] += 1

    timeline_labels = sorted(timeline_counter.keys())
    timeline_values = [timeline_counter[k] for k in timeline_labels]

    world_counter = Counter()
    malaysia_counter = Counter()

    for a in attacks:
        country = (a.get("country") or "").strip()
        country_code = (a.get("country_code") or "").strip().upper()
        region = (a.get("region") or "").strip()

        if country_code and country not in ["Unknown", "Lab / Internal", "External"]:
            world_counter[country_code] += 1

        if country in ["MY", "Malaysia"] and region:
            malaysia_counter[region] += 1

    brute_force_count = attack_type_counter.get("Brute Force", 0)
    unauthorized_login_count = attack_type_counter.get("Unauthorized Login", 0)
    known_malicious = len([a for a in attacks if (a.get("ti_abuse_confidence", 0) or 0) >= 50])

    return {
        "attacks": attacks,
        "stats": {
            "known_malicious": known_malicious,
            "total": total,
            "very_critical": very_critical,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "unique_attackers": unique_attackers,
            "brute_force": brute_force_count,
            "unauthorized_login": unauthorized_login_count,
            "status": "Active"
        },
        "charts": {
            "risk_labels": ["VERY_CRITICAL", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
            "risk_values": [
                risk_counter.get("VERY_CRITICAL", 0),
                risk_counter.get("CRITICAL", 0),
                risk_counter.get("HIGH", 0),
                risk_counter.get("MEDIUM", 0),
                risk_counter.get("LOW", 0)
            ],
            "top_ip_labels": [ip for ip, _ in top_ips],
            "top_ip_values": [count for _, count in top_ips],
            "timeline_labels": timeline_labels,
            "timeline_values": timeline_values,
            "attack_type_labels": [label for label, _ in attack_type_chart_items],
            "attack_type_values": [count for _, count in attack_type_chart_items],
            "owasp_labels": [label for label, _ in owasp_chart_items],
            "owasp_values": [count for _, count in owasp_chart_items],
            "source_labels": list(source_counter.keys()),
            "source_values": list(source_counter.values()),
            "malaysia_region_labels": list(malaysia_counter.keys()),
            "malaysia_region_values": list(malaysia_counter.values())
        },
        "maps": {
            "world_region_counts": dict(world_counter),
            "malaysia_region_counts": dict(malaysia_counter)
        },
        "filters": {
            "time_range": time_range,
            "source_filter": source_filter,
            "attack_type_filter": attack_type_filter,
            "risk_filter": risk_filter,
            "yara_filter": yara_filter,
            "vt_filter": vt_filter,
            "mime_filter": mime_filter,
            "upload_filter": upload_filter,
        }
    }

def get_filters():
    return {
        "time_range": request.args.get("time_range", "7d"),
        "source_filter": request.args.get("source", "ALL"),
        "attack_type_filter": request.args.get("attack_type", "ALL"),
        "risk_filter": request.args.get("risk", "ALL"),
        "yara_filter": request.args.get("yara", "ALL"),
        "vt_filter": "ALL",
        "mime_filter": "ALL",
        "upload_filter": request.args.get("upload", "ALL"),
    }

def build_attack_path_mockup_data():
    """Presentation dataset for the attacker profiling and attack-path concept view."""
    nodes = [
        {
            "id": "internet",
            "label": "Internet",
            "subtitle": "192.168.56.101",
            "timestamp": "08:21:15",
            "phase": "Reconnaissance",
            "attack_type": "Port Scan",
            "system": "External Origin",
            "payload": "nmap -sV 192.168.56.10",
            "risk": "MEDIUM",
            "risk_score": 42,
            "source": "Network Sensor",
            "log_id": "net-1046",
            "session_id": "origin-7a91",
            "icon": "fa-globe",
            "x": 7,
            "y": 27,
            "color": "#38bdf8",
        },
        {
            "id": "web",
            "label": "Web Honeypot",
            "subtitle": "Flask app 192.168.56.10",
            "timestamp": "08:28:04",
            "phase": "Reconnaissance",
            "attack_type": "Scanner Probe",
            "system": "Flask Web Honeypot",
            "payload": "GET /robots.txt /admin /phpmyadmin",
            "risk": "MEDIUM",
            "risk_score": 58,
            "source": "WEB",
            "log_id": "web-2374",
            "session_id": "web-sess-0f4c",
            "icon": "fa-window-restore",
            "x": 23,
            "y": 24,
            "color": "#22c55e",
        },
        {
            "id": "search",
            "label": "Search Endpoint",
            "subtitle": "/search?q=",
            "timestamp": "08:31:42",
            "phase": "Initial Access",
            "attack_type": "SQL Injection",
            "system": "Flask Search Endpoint",
            "payload": "' OR '1'='1",
            "risk": "HIGH",
            "risk_score": 78,
            "source": "WEB",
            "log_id": "web-2381",
            "session_id": "web-sess-0f4c",
            "icon": "fa-magnifying-glass-chart",
            "x": 24,
            "y": 60,
            "color": "#22c55e",
        },
        {
            "id": "login",
            "label": "Login Page",
            "subtitle": "bait credential used",
            "timestamp": "08:37:06",
            "phase": "Initial Access",
            "attack_type": "Unauthorized Login",
            "system": "Fake Admin Portal",
            "payload": "admin / Winter2026!",
            "risk": "HIGH",
            "risk_score": 81,
            "source": "WEB",
            "log_id": "web-2394",
            "session_id": "web-sess-0f4c",
            "icon": "fa-key",
            "x": 39,
            "y": 45,
            "color": "#22c55e",
        },
        {
            "id": "upload",
            "label": "Upload Endpoint",
            "subtitle": "shell.php",
            "timestamp": "08:49:20",
            "phase": "Execution",
            "attack_type": "File Upload",
            "system": "Flask Upload Handler",
            "payload": "filename=shell.php",
            "risk": "CRITICAL",
            "risk_score": 90,
            "source": "WEB",
            "log_id": "web-2412",
            "session_id": "web-sess-0f4c",
            "icon": "fa-file-arrow-up",
            "x": 54,
            "y": 24,
            "color": "#f59e0b",
        },
        {
            "id": "ssh",
            "label": "Cowrie SSH",
            "subtitle": "192.168.56.20",
            "timestamp": "08:45:11",
            "phase": "Execution",
            "attack_type": "Command Execution",
            "system": "Cowrie SSH Honeypot",
            "payload": "whoami; id; uname -a",
            "risk": "HIGH",
            "risk_score": 86,
            "source": "SSH",
            "log_id": "cowrie-815",
            "session_id": "ssh-93ad",
            "icon": "fa-terminal",
            "x": 54,
            "y": 55,
            "color": "#f59e0b",
        },
        {
            "id": "privilege",
            "label": "Privilege Escalation",
            "subtitle": "sudo -l, su root",
            "timestamp": "09:02:18",
            "phase": "Privilege Escalation",
            "attack_type": "Privilege Escalation",
            "system": "Cowrie SSH Honeypot",
            "payload": "sudo -l; su root",
            "risk": "HIGH",
            "risk_score": 88,
            "source": "SSH",
            "log_id": "cowrie-846",
            "session_id": "ssh-93ad",
            "icon": "fa-user-shield",
            "x": 70,
            "y": 40,
            "color": "#fb923c",
        },
        {
            "id": "lateral",
            "label": "Internal Host",
            "subtitle": "simulated pivot",
            "timestamp": "09:11:03",
            "phase": "Lateral Movement",
            "attack_type": "SSH to Internal Host",
            "system": "Internal Host 192.168.56.30",
            "payload": "ssh 192.168.56.30 (success)",
            "risk": "CRITICAL",
            "risk_score": 94,
            "source": "SSH",
            "log_id": "pivot-1021",
            "session_id": "ssh-93ad",
            "icon": "fa-network-wired",
            "x": 84,
            "y": 28,
            "color": "#ec4899",
        },
        {
            "id": "data",
            "label": "System Credential Files",
            "subtitle": "honey files",
            "timestamp": "10:27:44",
            "phase": "Credential Access / Data Access",
            "attack_type": "Credential Access",
            "system": "Sensitive Decoy Files",
            "payload": "cat /etc/passwd; cat .env; mysql config",
            "risk": "CRITICAL",
            "risk_score": 96,
            "source": "SSH",
            "log_id": "cowrie-889",
            "session_id": "ssh-93ad",
            "icon": "fa-database",
            "x": 70,
            "y": 66,
            "color": "#a855f7",
        },
        {
            "id": "exfil",
            "label": "Exfiltration",
            "subtitle": "backup download simulation",
            "timestamp": "14:32:07",
            "phase": "Impact / Exfiltration",
            "attack_type": "Data Exfiltration",
            "system": "Sensitive Data Decoy",
            "payload": "wget http://192.168.56.101/loot.zip",
            "risk": "CRITICAL",
            "risk_score": 98,
            "source": "WEB / SSH",
            "log_id": "exfil-1041",
            "session_id": "origin-7a91",
            "icon": "fa-cloud-arrow-down",
            "x": 89,
            "y": 67,
            "color": "#ef4444",
        },
    ]

    phases = [
        {"name": "Reconnaissance", "count": 7, "icon": "fa-binoculars", "color": "#38bdf8"},
        {"name": "Initial Access", "count": 5, "icon": "fa-key", "color": "#22c55e"},
        {"name": "Execution", "count": 12, "icon": "fa-terminal", "color": "#f59e0b"},
        {"name": "Privilege Escalation", "count": 4, "icon": "fa-shield-halved", "color": "#fb923c"},
        {"name": "Lateral Movement", "count": 3, "icon": "fa-route", "color": "#ec4899"},
        {"name": "Credential Access / Data Access", "count": 3, "icon": "fa-database", "color": "#a855f7"},
        {"name": "Impact / Exfiltration", "count": 3, "icon": "fa-burst", "color": "#ef4444"},
    ]

    return {
        "attacker": {
            "ip": "192.168.56.101",
            "risk_level": "High Risk",
            "first_seen": "2026-05-10 08:21:15",
            "last_seen": "2026-05-10 14:32:07",
            "total_events": 37,
            "systems_touched": 5,
            "risk_score": 85,
            "source_type": "SSH / Web / Both",
            "geolocation": "Private Network Lab",
            "asn": "Local / N/A",
            "threat_intel_score": "Mock TI: 72/100",
        },
        "phases": phases,
        "nodes": nodes,
        "edge_points": "8,33 23,28 24,64 39,49 54,28 54,59 70,44 84,32 70,70 89,71",
        "top_commands": [
            {"label": "whoami", "count": 6},
            {"label": "id", "count": 5},
            {"label": "ls -la", "count": 4},
            {"label": "cat /etc/passwd", "count": 3},
            {"label": "nmap -sV", "count": 3},
        ],
        "top_endpoints": [
            {"label": "/search?q=", "count": 9},
            {"label": "/login", "count": 8},
            {"label": "/upload", "count": 6},
            {"label": "/admin", "count": 5},
            {"label": "/backup.zip", "count": 3},
        ],
        "insights": [
            "The attacker started with reconnaissance using Nmap and service enumeration.",
            "The attacker attempted SQL injection and command injection on the search endpoint.",
            "The attacker used bait credentials and reached the fake admin panel.",
            "The attacker executed commands in the Cowrie SSH environment.",
            "The attacker accessed sensitive honey files such as /etc/passwd and .env.",
            "Potential data exfiltration was simulated through backup download behavior.",
        ],
        "recommendations": [
            "Restrict unnecessary ports and reduce exposed service banners.",
            "Sanitize input and parameterize all database queries.",
            "Enforce rate limiting on login and search endpoints.",
            "Disable root SSH login and monitor brute-force attempts.",
            "Rotate exposed credentials and invalidate leaked bait accounts.",
            "Segment internal networks to limit lateral movement.",
            "Review uploaded files with static and dynamic malware checks.",
        ],
        "mitre": [
            {"tactic": "Reconnaissance", "technique": "T1046 Network Service Discovery"},
            {"tactic": "Initial Access", "technique": "T1190 Exploit Public-Facing Application"},
            {"tactic": "Execution", "technique": "T1059 Command and Scripting Interpreter"},
            {"tactic": "Privilege Escalation", "technique": "T1068 Exploitation for Privilege Escalation"},
            {"tactic": "Lateral Movement", "technique": "T1021 Remote Services"},
            {"tactic": "Credential Access", "technique": "T1003 OS Credential Dumping"},
            {"tactic": "Discovery", "technique": "T1083 File and Directory Discovery"},
            {"tactic": "Exfiltration", "technique": "T1041 Exfiltration Over C2 Channel"},
            {"tactic": "Impact", "technique": "T1499 Endpoint Denial of Service"},
        ],
        "severity": {"critical": 23, "high": 61, "medium": 98, "low": 61, "total": 243},
        "attack_types": [
            {"label": "Command Injection", "percent": 38},
            {"label": "Reconnaissance", "percent": 27},
            {"label": "Brute Force", "percent": 18},
            {"label": "Lateral Movement", "percent": 9},
            {"label": "Other", "percent": 8},
        ],
    }

def classify_attack_path_phase(attack):
    attack_type = (attack.get("attack_type") or "").lower()
    payload = (attack.get("payload") or "").lower()
    eventid = (attack.get("eventid") or "").lower()
    corpus = " ".join([attack_type, payload, eventid, (attack.get("notes") or "").lower()])

    if any(term in corpus for term in ["exfil", "loot", "backup download", "download backup"]):
        return "Impact / Exfiltration"
    if any(term in corpus for term in ["credential", "passwd", "shadow", ".env", "mysql", "config.php", "database"]):
        return "Credential Access / Data Access"
    if any(term in corpus for term in ["lateral", "pivot", "internal host", "ssh 192.168", "remote services"]):
        return "Lateral Movement"
    if any(term in corpus for term in ["privilege", "sudo", "su root", "pkexec", "dirtycow"]):
        return "Privilege Escalation"
    if any(term in corpus for term in ["command execution", "command injection", "payload", "upload", "wget", "curl", "chmod +x", "bash", "python"]):
        return "Execution"
    if any(term in corpus for term in ["brute force", "unauthorized login", "sql injection", "xss", "cross-site", "path traversal", "login"]):
        return "Initial Access"
    if any(term in corpus for term in ["recon", "scan", "scanner", "nmap", "enumeration", "robots.txt", "admin", "phpmyadmin"]):
        return "Reconnaissance"
    return "Reconnaissance"

def describe_credential_access_target(attack):
    payload = (attack.get("payload") or "").lower()
    eventid = (attack.get("eventid") or "").lower()
    notes = (attack.get("notes") or "").lower()
    attack_type = (attack.get("attack_type") or "").lower()
    corpus = " ".join([payload, eventid, notes, attack_type])

    if any(term in corpus for term in ["/etc/passwd", "/etc/shadow", "shadow", "passwd"]):
        return "System Credential Files", "Sensitive OS credential-file access"
    if any(term in corpus for term in [".env", "config.php", "wp-config", "settings.py", "credentials.json"]):
        return "Application Secret Config", "Environment or application secret discovery"
    if any(term in corpus for term in ["mysql", "database", "db_", "sql dump", ".sql"]):
        return "Database Artifact Access", "Database or data-store artifact access"
    if any(term in corpus for term in ["credential", "password", "username", "token", "api_key", "apikey"]):
        return "Credential Material Access", "Credential-like material observed"
    return "Sensitive Data Access", "Sensitive decoy or credential-like access"

def describe_attack_path_node(attack, phase):
    source = (attack.get("source") or "Unknown").upper()
    eventid = (attack.get("eventid") or "").lower()
    payload = (attack.get("payload") or "").lower()
    attack_type = (attack.get("attack_type") or "").lower()

    if phase == "Impact / Exfiltration":
        return "Data Access / Exfiltration", "Decoy download or possible exfiltration"
    if phase == "Credential Access / Data Access":
        return describe_credential_access_target(attack)
    if phase == "Lateral Movement":
        return "Internal Host / Simulated Lateral Movement", "Pivot or remote-service activity"
    if source == "SSH":
        return "Cowrie SSH Honeypot", "Command and login telemetry"
    if "upload" in eventid or "upload" in attack_type or "filename=" in payload:
        return "Upload Endpoint", attack.get("eventid") or "File upload route"
    if "search" in eventid or "q=" in payload or "select" in payload:
        return "Search Endpoint", attack.get("eventid") or "Search parameter"
    if "login" in eventid or "login" in attack_type:
        return "Login Page", attack.get("eventid") or "Authentication route"
    if source == "WEB":
        return "Web Honeypot", attack.get("eventid") or "Flask web honeypot"
    return "Internet / Attacker IP", attack.get("src_ip") or "Unknown origin"

def build_attack_path_insights(events, phases_present):
    insights = []
    if "Reconnaissance" in phases_present:
        insights.append("The attacker started with reconnaissance or service/path enumeration.")
    if "Initial Access" in phases_present:
        insights.append("The attacker attempted initial access through login abuse or web exploitation.")
    if "Execution" in phases_present:
        insights.append("Execution behavior was observed through commands, uploads, or payload delivery.")
    if "Privilege Escalation" in phases_present:
        insights.append("Privilege escalation behavior was detected through sudo/root-oriented activity.")
    if "Lateral Movement" in phases_present:
        insights.append("The same attacker profile shows possible movement toward another service or host.")
    if "Credential Access / Data Access" in phases_present:
        insights.append("The attacker accessed sensitive honey files or credential-like decoys.")
    if "Impact / Exfiltration" in phases_present:
        insights.append("Possible impact or exfiltration behavior was observed in the correlated path.")

    if not insights and events:
        insights.append("The selected attacker has events, but no high-confidence attack phase was detected.")
    if not events:
        insights.append("No matching log events are available for the selected filters.")
    return insights

def build_attack_path_recommendations(phases_present):
    recommendations = ["Correlate web and SSH activity by source IP, session ID, and time window."]
    if "Reconnaissance" in phases_present:
        recommendations.append("Restrict unnecessary ports and reduce exposed service fingerprints.")
    if "Initial Access" in phases_present:
        recommendations.append("Sanitize inputs, parameterize queries, and enforce login rate limiting.")
    if "Execution" in phases_present:
        recommendations.append("Review uploaded files and alert on shell, wget, curl, chmod, and interpreter usage.")
    if "Privilege Escalation" in phases_present:
        recommendations.append("Disable root SSH login and alert on sudo or privilege-escalation probes.")
    if "Lateral Movement" in phases_present:
        recommendations.append("Segment internal networks and restrict remote-service access between hosts.")
    if "Credential Access / Data Access" in phases_present:
        recommendations.append("Rotate exposed credentials and monitor access to secrets, configs, and honey files.")
    if "Impact / Exfiltration" in phases_present:
        recommendations.append("Monitor abnormal downloads and block unapproved outbound transfer channels.")
    return recommendations

def map_attack_path_cwe(attack):
    attack_type = (attack.get("attack_type") or "").lower()
    payload = (attack.get("payload") or "").lower()
    eventid = (attack.get("eventid") or "").lower()
    corpus = " ".join([attack_type, payload, eventid])

    if "sql" in corpus or "union select" in corpus or "' or" in corpus:
        return "CWE-89 SQL Injection"
    if "xss" in corpus or "<script" in corpus or "alert(" in corpus:
        return "CWE-79 Cross-Site Scripting"
    if "path traversal" in corpus or "../" in corpus or "..\\" in corpus:
        return "CWE-22 Path Traversal"
    if "upload" in corpus or "filename=" in corpus or ".php" in corpus:
        return "CWE-434 Unrestricted File Upload"
    if "command" in corpus or "whoami" in corpus or "chmod" in corpus or "wget" in corpus or "curl" in corpus:
        return "CWE-78 OS Command Injection"
    if "brute force" in corpus or "login" in corpus:
        return "CWE-307 Improper Restriction of Excessive Authentication Attempts"
    return "N/A"

def build_attack_path_remediation(attack, phase):
    cwe = map_attack_path_cwe(attack)
    if "CWE-89" in cwe:
        return "Use parameterized queries, validate input, and alert on repeated SQL metacharacters."
    if "CWE-79" in cwe:
        return "Encode output, sanitize user-controlled HTML, and enforce a restrictive content security policy."
    if "CWE-22" in cwe:
        return "Normalize paths, deny traversal sequences, and restrict file access to an allowlisted root."
    if "CWE-434" in cwe:
        return "Validate file type server-side, quarantine uploads, and scan artifacts before storage or execution."
    if "CWE-78" in cwe:
        return "Avoid shell invocation, use strict command allowlists, and alert on interpreters or download utilities."
    if "CWE-307" in cwe:
        return "Apply rate limits, lockout policy, credential rotation, and MFA for real services."
    if phase == "Lateral Movement":
        return "Segment services and restrict remote access paths between exposed and internal systems."
    return "Review source logs, tune detection rules, and correlate this event with nearby attacker activity."

def infer_attacker_persona(events, sources):
    attack_types = Counter((event.get("attack_type") or "Unknown") for event in events)
    payload_blob = " ".join((event.get("payload") or event.get("eventid") or "") for event in events).lower()

    if len(sources) > 1 and any(term in payload_blob for term in ["whoami", "wget", "curl", "chmod", "passwd"]):
        return "Persistent Intruder"
    if attack_types.get("Brute Force", 0) >= 5 or attack_types.get("Unauthorized Login", 0) >= 2:
        return "Credential Attacker"
    if any(kind in attack_types for kind in ["Malicious File Upload", "Payload Execution", "Malicious Command Execution", "Command Execution"]):
        return "Payload Operator"
    if any(kind in attack_types for kind in ["Scanner Probe", "Reconnaissance", "Port Scan / Reconnaissance", "Service Enumeration"]):
        return "Recon Scanner"
    if len(events) >= 10 and len({event.get("eventid") for event in events if event.get("eventid")}) <= 3:
        return "Bot/Script"
    return "Opportunistic Visitor"

def build_attack_path_timeline_events(selected_events):
    previous_sources = []
    previous_attack = None
    running_score = 0
    timeline = []

    for index, event in enumerate(selected_events, start=1):
        signature = lookup_behavior_signature(event)
        payload_stage = classify_payload_stage(event)
        stage_meta = correlate_attack_stage(event, signature, previous_sources)

        if payload_stage["stage"] == "":
            stage_meta = {
                "stage": "",
                "kill_chain_stage": "",
                "mitre_technique": payload_stage["mitre_technique"],
                "description": "Routine traffic with no assigned attack stage.",
            }
        elif payload_stage["stage"] == "RECON":
            stage_meta = {
                "stage": "RECON",
                "kill_chain_stage": "Reconnaissance",
                "mitre_technique": payload_stage["mitre_technique"],
                "description": "Mapped hidden resources and reconnaissance paths.",
            }
        elif payload_stage["stage"] == "INTRUSION":
            stage_meta = {
                "stage": "INTRUSION",
                "kill_chain_stage": "Exploitation",
                "mitre_technique": payload_stage["mitre_technique"],
                "description": "Attempted application exploitation or access abuse.",
            }
        elif payload_stage["stage"] == "ACTIONS":
            stage_meta = {
                "stage": "ACTIONS",
                "kill_chain_stage": "Actions on Objectives",
                "mitre_technique": payload_stage["mitre_technique"],
                "description": "Executed commands or objective-driven activity.",
            }
        elif payload_stage["stage"] == "UNKNOWN":
            stage_meta["stage"] = payload_stage["stage"]

        if has_lateral_movement(selected_events, event, window_minutes=30):
            stage_meta = {
                "stage": "LATERAL",
                "kill_chain_stage": "Lateral Movement",
                "mitre_technique": "T1021 - Remote Services",
                "description": "The same IP appeared in both WEB and SSH activity within 30 minutes.",
            }

        stage_aliases = {
            "Recon": "RECON",
            "Intrusion": "INTRUSION",
            "Actions on Objective": "ACTIONS",
            "Lateral Movement": "LATERAL",
            "UNKNOWN": "UNKNOWN",
            "Unknown": "UNKNOWN",
        }
        normalized_stage = stage_aliases.get(stage_meta["stage"], stage_meta["stage"])
        score_stage = "Lateral Movement" if normalized_stage == "LATERAL" else stage_meta["stage"]
        running_score = calculate_profile_score(running_score, event, signature, score_stage, previous_attack)
        phase = classify_attack_path_phase(event)
        risk_level = (event.get("level") or payload_stage.get("risk_level") or "LOW").upper()
        classification = payload_stage.get("classification_label") or ("Threat" if risk_level in {"HIGH", "CRITICAL"} else "Informational")

        timeline.append({
            "id": event.get("log_id") or f"event-{index}",
            "timestamp": format_attack_profile_time(event.get("timestamp")),
            "stage": normalized_stage,
            "phase": phase,
            "source": event.get("source") or "Unknown",
            "attack_type": event.get("attack_type") or "Unknown",
            "payload": event.get("payload") or event.get("eventid") or "No payload captured",
            "eventid": event.get("eventid") or "",
            "session_id": event.get("session_id") or "",
            "risk_level": risk_level,
            "risk_score": event.get("score") or 0,
            "running_risk_score": running_score,
            "classification_label": classification,
            "mitre_technique": stage_meta["mitre_technique"],
            "mitre_tactic": signature["mitre_tactic"],
            "cwe_id": map_attack_path_cwe(event),
            "remediation": build_attack_path_remediation(event, phase),
            "description": stage_meta["description"],
        })

        if event.get("source"):
            previous_sources.append(event["source"])
        previous_attack = event

    return timeline

def build_attack_path_view_data(attacks, focus_ip="", focus_log_id=""):
    focus_log_id = (focus_log_id or "").strip()
    phase_catalog = [
        {"name": "Reconnaissance", "icon": "fa-binoculars", "color": "#38bdf8"},
        {"name": "Initial Access", "icon": "fa-key", "color": "#22c55e"},
        {"name": "Execution", "icon": "fa-terminal", "color": "#f59e0b"},
        {"name": "Privilege Escalation", "icon": "fa-shield-halved", "color": "#fb923c"},
        {"name": "Lateral Movement", "icon": "fa-route", "color": "#ec4899"},
        {"name": "Credential Access / Data Access", "icon": "fa-database", "color": "#a855f7"},
        {"name": "Impact / Exfiltration", "icon": "fa-burst", "color": "#ef4444"},
    ]
    phase_by_name = {phase["name"]: phase for phase in phase_catalog}
    level_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    risk_labels = {"LOW": "Low", "MEDIUM": "Medium", "HIGH": "High", "CRITICAL": "Critical"}

    grouped = defaultdict(list)
    for attack in attacks:
        src_ip = (attack.get("src_ip") or "").strip()
        if src_ip:
            grouped[src_ip].append(attack)

    selected_ip = focus_ip if focus_ip in grouped else ""
    if not selected_ip and focus_log_id:
        for ip, items in grouped.items():
            if any((item.get("log_id") or "") == focus_log_id for item in items):
                selected_ip = ip
                break
    if not selected_ip and grouped:
        selected_ip = max(
            grouped,
            key=lambda ip: (
                max(level_rank.get((item.get("level") or "LOW").upper(), 0) for item in grouped[ip]),
                len(grouped[ip]),
                max((item.get("timestamp") or "") for item in grouped[ip]),
            ),
        )

    selected_events = sorted(
        grouped.get(selected_ip, []),
        key=lambda item: parse_event_timestamp(item.get("timestamp")) or datetime.min,
    )

    phase_counts = Counter(classify_attack_path_phase(event) for event in selected_events)
    phases = [
        {
            **phase,
            "count": phase_counts.get(phase["name"], 0),
        }
        for phase in phase_catalog
    ]

    y_positions = [30, 58, 42, 68, 26, 54, 38, 64, 32, 60, 46, 70]
    selected_log_ids = {event.get("log_id") or "" for event in selected_events}
    if focus_log_id not in selected_log_ids:
        focus_log_id = ""
    visible_events = selected_events[:12]
    if focus_log_id and not any((event.get("log_id") or "") == focus_log_id for event in visible_events):
        focus_index = next(
            (index for index, event in enumerate(selected_events) if (event.get("log_id") or "") == focus_log_id),
            0,
        )
        window_start = max(0, min(focus_index - 6, max(len(selected_events) - 12, 0)))
        visible_events = selected_events[window_start:window_start + 12]
    nodes = []
    for index, event in enumerate(visible_events):
        phase_name = classify_attack_path_phase(event)
        phase = phase_by_name[phase_name]
        label, subtitle = describe_attack_path_node(event, phase_name)
        x_position = 7 if len(visible_events) == 1 else 7 + round((index / (len(visible_events) - 1)) * 84, 2)
        y_position = y_positions[index % len(y_positions)]
        level = (event.get("level") or "LOW").upper()
        nodes.append(
            {
                "id": event.get("log_id") or f"log-{index}",
                "label": label,
                "subtitle": subtitle,
                "timestamp": format_attack_profile_time(event.get("timestamp")),
                "phase": phase_name,
                "attack_type": event.get("attack_type") or "Unknown",
                "system": event.get("source") or "Unknown",
                "payload": event.get("payload") or event.get("eventid") or "No payload captured",
                "risk": level,
                "risk_score": event.get("score") or 0,
                "source": event.get("source") or "Unknown",
                "log_id": event.get("log_id") or "N/A",
                "session_id": event.get("session_id") or "N/A",
                "mitre_technique": {
                    "Reconnaissance": "T1046 Network Service Discovery",
                    "Initial Access": "T1190 Exploit Public-Facing Application",
                    "Execution": "T1059 Command and Scripting Interpreter",
                    "Privilege Escalation": "T1068 Exploitation for Privilege Escalation",
                    "Lateral Movement": "T1021 Remote Services",
                    "Credential Access / Data Access": "T1003 OS Credential Dumping / T1005 Data from Local System",
                    "Impact / Exfiltration": "T1041 Exfiltration Over C2 Channel",
                }.get(phase_name, "N/A"),
                "cwe_id": map_attack_path_cwe(event),
                "remediation": build_attack_path_remediation(event, phase_name),
                "is_benign": is_benign_web_traffic(event),
                "icon": phase["icon"],
                "x": x_position,
                "y": y_position,
                "color": phase["color"],
            }
        )

    source_types = sorted({event.get("source") or "Unknown" for event in selected_events})
    highest_level = "LOW"
    if selected_events:
        highest_level = max(
            ((event.get("level") or "LOW").upper() for event in selected_events),
            key=lambda level: level_rank.get(level, 0),
        )
    max_score = max((event.get("score") or 0 for event in selected_events), default=0)
    representative = selected_events[-1] if selected_events else {}
    systems_touched = len({node["label"] for node in nodes})

    ssh_payloads = [
        (event.get("payload") or "").strip()
        for event in selected_events
        if (event.get("source") or "").upper() == "SSH" and (event.get("payload") or "").strip()
    ]
    web_paths = [
        (event.get("eventid") or event.get("payload") or "").strip()
        for event in selected_events
        if (event.get("source") or "").upper() == "WEB" and (event.get("eventid") or event.get("payload") or "").strip()
    ]
    command_counter = Counter(payload[:60] for payload in ssh_payloads)
    endpoint_counter = Counter(path[:60] for path in web_paths)
    attack_type_counter = Counter(event.get("attack_type") or "Unknown" for event in selected_events)
    severity_counter = Counter((event.get("level") or "LOW").upper() for event in selected_events)
    phases_present = {phase for phase, count in phase_counts.items() if count > 0}
    timeline_events = build_attack_path_timeline_events(selected_events)
    threat_timeline = [event for event in timeline_events if event["classification_label"] == "Threat"]
    persona = infer_attacker_persona(selected_events, source_types)
    cross_channel = len(source_types) > 1
    campaign_metrics = {
        "total_campaigns": len(grouped),
        "full_attack_chains": 0,
        "cross_channel_actors": 0,
        "payloads_detected": 0,
        "kill_chain_progress": round((len(phases_present) / len(phase_catalog)) * 100) if phase_catalog else 0,
    }

    attacker_queue = []
    for ip, items in grouped.items():
        item_sources = sorted({item.get("source") or "Unknown" for item in items})
        item_phases = {classify_attack_path_phase(item) for item in items}
        item_max_score = max((item.get("score") or 0 for item in items), default=0)
        item_rep = max(
            items,
            key=lambda item: (
                item.get("score") or 0,
                item.get("timestamp") or "",
            ),
        )
        item_attack_types = Counter(item.get("attack_type") or "Unknown" for item in items)
        if {"Reconnaissance", "Initial Access", "Execution"}.issubset(item_phases):
            campaign_metrics["full_attack_chains"] += 1
        if len(item_sources) > 1:
            campaign_metrics["cross_channel_actors"] += 1
        if any(phase in item_phases for phase in {"Execution", "Credential Access / Data Access", "Impact / Exfiltration"}):
            campaign_metrics["payloads_detected"] += 1
        attacker_queue.append({
            "ip": ip,
            "count": len(items),
            "risk_score": item_max_score,
            "country": item_rep.get("country") or item_rep.get("geo") or "Unknown",
            "country_code": item_rep.get("country_code") or "",
            "cross_channel": len(item_sources) > 1,
            "sources": " + ".join(item_sources),
            "persona": infer_attacker_persona(items, item_sources),
            "top_attack": item_attack_types.most_common(1)[0][0] if item_attack_types else "Unknown",
        })

    attacker_queue.sort(key=lambda item: (item["risk_score"], item["count"], item["ip"]), reverse=True)

    mitre_by_phase = {
        "Reconnaissance": "T1046 Network Service Discovery",
        "Initial Access": "T1190 Exploit Public-Facing Application",
        "Execution": "T1059 Command and Scripting Interpreter",
        "Privilege Escalation": "T1068 Exploitation for Privilege Escalation",
        "Lateral Movement": "T1021 Remote Services",
        "Credential Access / Data Access": "T1003 OS Credential Dumping / T1005 Data from Local System",
        "Impact / Exfiltration": "T1041 Exfiltration Over C2 Channel",
    }

    return {
        "attacker": {
            "ip": selected_ip or "No attacker selected",
            "risk_level": f"{risk_labels.get(highest_level, 'Low')} Risk" if selected_events else "No Risk",
            "first_seen": format_attack_profile_time(selected_events[0].get("timestamp")) if selected_events else "N/A",
            "last_seen": format_attack_profile_time(selected_events[-1].get("timestamp")) if selected_events else "N/A",
            "total_events": len(selected_events),
            "systems_touched": systems_touched,
            "risk_score": max_score,
            "source_type": " / ".join(source_types) if source_types else "N/A",
            "geolocation": representative.get("geo") or representative.get("country") or "Unknown",
            "asn": representative.get("ti_isp") or "N/A",
            "threat_intel_score": f"{representative.get('ti_abuse_confidence') or 0}/100",
            "persona": persona,
            "cross_channel": cross_channel,
            "country_code": representative.get("country_code") or "",
        },
        "phases": phases,
        "nodes": nodes,
        "edge_points": " ".join(f"{node['x']},{node['y']}" for node in nodes),
        "top_commands": [{"label": label, "count": count} for label, count in command_counter.most_common(5)],
        "top_endpoints": [{"label": label, "count": count} for label, count in endpoint_counter.most_common(5)],
        "insights": build_attack_path_insights(selected_events, phases_present),
        "recommendations": build_attack_path_recommendations(phases_present),
        "mitre": [
            {"tactic": phase["name"], "technique": mitre_by_phase[phase["name"]]}
            for phase in phase_catalog
            if phase_counts.get(phase["name"], 0) > 0
        ],
        "severity": {
            "critical": severity_counter.get("CRITICAL", 0),
            "high": severity_counter.get("HIGH", 0),
            "medium": severity_counter.get("MEDIUM", 0),
            "low": severity_counter.get("LOW", 0),
            "total": len(selected_events),
        },
        "attack_types": [
            {
                "label": label,
                "percent": round((count / len(selected_events)) * 100) if selected_events else 0,
            }
            for label, count in attack_type_counter.most_common(5)
        ],
        "available_attackers": [
            {"ip": item["ip"], "count": item["count"]}
            for item in attacker_queue[:30]
        ],
        "attacker_queue": attacker_queue[:30],
        "campaign_metrics": campaign_metrics,
        "timeline_events": timeline_events,
        "threat_timeline_events": threat_timeline,
        "selected_log_id": focus_log_id,
        "has_data": bool(selected_events),
    }

def fetch_recent_alerts(attacks, limit=10):
    filtered = [a for a in attacks if a.get("level") in ["CRITICAL", "HIGH"]]
    return filtered[:limit]

def is_benign_web_traffic(attack):
    if (attack.get("source") or "").upper() != "WEB":
        return False

    attack_type = (attack.get("attack_type") or "").strip()
    return attack_type in {"Network Traffic", "Normal Interaction"}

def is_threat_event(attack):
    return not is_benign_web_traffic(attack)

def classify_live_monitor_stage(attack):
    payload_stage = classify_payload_stage(attack)
    raw_stage = (payload_stage.get("stage") or "").upper()
    corpus = build_attack_search_corpus(attack)
    attack_type = (attack.get("attack_type") or "").strip()

    if raw_stage in {"LATERAL", "LATERAL MOVEMENT"} or payload_matches_any(
        corpus,
        ["lateral", "pivot", "internal host", "ssh 192.168", "remote services"],
    ):
        return "LATERAL"

    if raw_stage in {"ACTIONS", "PAYLOAD"}:
        return "ACTIONS"

    if raw_stage == "INTRUSION":
        return "INTRUSION"

    if raw_stage == "RECON":
        return "RECON"

    if payload_matches_any(corpus, ACTIONS_KEYWORDS) or attack_type in {
        "Command Injection",
        "Command Execution",
        "Malicious Command Execution",
        "Credential Access",
        "Payload Execution",
        "Malicious File Upload",
    }:
        return "ACTIONS"

    if payload_matches_any(corpus, INTRUSION_KEYWORDS) or attack_type in {
        "SQL Injection",
        "Cross-Site Scripting",
        "Path Traversal",
        "Unauthorized Login",
        "Brute Force",
    }:
        return "INTRUSION"

    return "RECON"

def live_monitor_attack_path_time_range(date_mode):
    return date_mode if date_mode in LIVE_MONITOR_RELATIVE_DAYS else "7d"

def build_live_monitor_event(attack, storyline_groups, date_mode="7d"):
    score = attack.get("score") or 0
    is_threat = bool(is_threat_event(attack))
    session_id = attack.get("session_id") or ""
    src_ip = attack.get("src_ip") or ""
    log_id = attack.get("log_id") or f"{attack.get('source', 'event')}-{attack.get('timestamp', '')}-{src_ip}"
    group_key = session_id or src_ip
    storyline_meta = storyline_groups.get(group_key, {})
    has_storyline = bool(src_ip and storyline_meta.get("stage_count", 0) > 1)

    return {
        "id": log_id,
        "timestamp": attack.get("timestamp") or "",
        "sort_timestamp": attack.get("sort_timestamp") or attack.get("timestamp") or "",
        "src_ip": src_ip,
        "geo": attack.get("geo") or "Unknown",
        "country": attack.get("country") or "Unknown",
        "country_code": attack.get("country_code") or "",
        "source": attack.get("source") or "Unknown",
        "payload": attack.get("payload") or attack.get("eventid") or "",
        "raw_evidence": attack.get("payload") or attack.get("eventid") or attack.get("notes") or "",
        "attack_type": attack.get("attack_type") or "Unknown",
        "owasp_top10": attack.get("owasp_top10") or "N/A - No Direct Mapping",
        "risk_level": attack.get("level") or "LOW",
        "risk_score": score,
        "is_threat": is_threat,
        "stage": classify_live_monitor_stage(attack),
        "eventid": attack.get("eventid") or "",
        "session_id": session_id,
        "method": attack.get("method") or "",
        "notes": attack.get("notes") or "",
        "abuse_score": attack.get("ti_abuse_confidence") or 0,
        "abuse_reports": attack.get("ti_total_reports") or 0,
        "isp": attack.get("ti_isp") or "",
        "ti_country_name": attack.get("ti_country_name") or "",
        "has_storyline": has_storyline,
        "storyline_url": url_for(
            "attack_path",
            focus_ip=src_ip,
            focus_log_id=log_id,
            time_range=live_monitor_attack_path_time_range(date_mode),
        ) if has_storyline else "",
    }

def parse_positive_int(value, default, minimum=1, maximum=500):
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(parsed, maximum))

def parse_time_part(value, default, minimum, maximum):
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    if parsed < minimum or parsed > maximum:
        return default
    return parsed

def parse_live_monitor_date(value, hour=0, minute=0, end_of_day=False):
    if not value:
        return None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        return None
    if end_of_day:
        return parsed.replace(hour=23, minute=59) + timedelta(minutes=1)
    return parsed.replace(hour=hour, minute=minute)

LIVE_MONITOR_RELATIVE_DAYS = {
    "7d": 7,
    "30d": 30,
}

def live_monitor_relative_days(date_mode):
    return LIVE_MONITOR_RELATIVE_DAYS.get(date_mode, LIVE_MONITOR_RELATIVE_DAYS["7d"])

def build_cowrie_live_where(
    search="",
    date_mode="7d",
    start_date="",
    end_date="",
    start_hour="0",
    start_minute="0",
    end_hour="23",
    end_minute="59",
):
    clauses = []
    params = []

    if date_mode == "custom":
        start_dt = parse_live_monitor_date(
            start_date,
            hour=parse_time_part(start_hour, 0, 0, 23),
            minute=parse_time_part(start_minute, 0, 0, 59),
        )
        end_dt = parse_live_monitor_date(
            end_date,
            hour=parse_time_part(end_hour, 23, 0, 23),
            minute=parse_time_part(end_minute, 59, 0, 59),
        )
        if start_dt:
            clauses.append("EventTime >= ?")
            params.append(start_dt)
        if end_dt:
            clauses.append("EventTime < ?")
            params.append(end_dt + timedelta(minutes=1))
        if not start_dt and not end_dt:
            clauses.append("EventTime >= DATEADD(DAY, -7, GETDATE())")
    else:
        days = live_monitor_relative_days(date_mode)
        clauses.append(f"EventTime >= DATEADD(DAY, -{days}, GETDATE())")

    clean_search = (search or "").strip()
    if clean_search:
        like_value = f"%{clean_search}%"
        clauses.append("""
            (
                CAST(SrcIP AS NVARCHAR(100)) LIKE ?
                OR ISNULL(Username, '') LIKE ?
                OR ISNULL(PasswordAttempt, '') LIKE ?
                OR ISNULL(CommandInput, '') LIKE ?
                OR ISNULL(EventID, '') LIKE ?
                OR ISNULL(AttackType, '') LIKE ?
                OR ISNULL(SessionID, '') LIKE ?
                OR ISNULL(RawJSON, '') LIKE ?
            )
        """)
        params.extend([like_value] * 8)

    return " AND ".join(clauses), params

def build_web_live_where(
    search="",
    date_mode="7d",
    start_date="",
    end_date="",
    start_hour="0",
    start_minute="0",
    end_hour="23",
    end_minute="59",
):
    clauses = []
    params = []

    if date_mode == "custom":
        start_dt = parse_live_monitor_date(
            start_date,
            hour=parse_time_part(start_hour, 0, 0, 23),
            minute=parse_time_part(start_minute, 0, 0, 59),
        )
        end_dt = parse_live_monitor_date(
            end_date,
            hour=parse_time_part(end_hour, 23, 0, 23),
            minute=parse_time_part(end_minute, 59, 0, 59),
        )
        if start_dt:
            clauses.append("EventTime >= ?")
            params.append(start_dt)
        if end_dt:
            clauses.append("EventTime < ?")
            params.append(end_dt + timedelta(minutes=1))
        if not start_dt and not end_dt:
            clauses.append("EventTime >= DATEADD(DAY, -7, GETDATE())")
    else:
        days = live_monitor_relative_days(date_mode)
        clauses.append(f"EventTime >= DATEADD(DAY, -{days}, GETDATE())")

    clean_search = (search or "").strip()
    if clean_search:
        like_value = f"%{clean_search}%"
        clauses.append("""
            (
                CAST(SrcIP AS NVARCHAR(100)) LIKE ?
                OR ISNULL(Method, '') LIKE ?
                OR ISNULL(Path, '') LIKE ?
                OR ISNULL(QueryString, '') LIKE ?
                OR ISNULL(UsernameAttempt, '') LIKE ?
                OR ISNULL(PasswordAttempt, '') LIKE ?
                OR ISNULL(Payload, '') LIKE ?
                OR ISNULL(AttackType, '') LIKE ?
                OR ISNULL(Stage, '') LIKE ?
                OR ISNULL(SessionID, '') LIKE ?
                OR ISNULL(Notes, '') LIKE ?
                OR ISNULL(RawJSON, '') LIKE ?
            )
        """)
        params.extend([like_value] * 12)

    return " AND ".join(clauses), params

def format_live_event_time(event_time):
    if hasattr(event_time, "strftime"):
        return event_time.strftime("%Y-%m-%d %H:%M:%S")
    return str(event_time or "")

def sort_live_event_time(event_time):
    if hasattr(event_time, "isoformat"):
        return event_time.isoformat()
    return str(event_time or "")

def cowrie_row_to_attack(row):
    attack_type = row.AttackType or infer_attack_type(row.EventID, row.CommandInput, row.RiskLevel)
    event_time = row.EventTime
    return {
        "log_id": f"cowrie-{row.LogID}",
        "timestamp": format_live_event_time(event_time),
        "sort_timestamp": sort_live_event_time(event_time),
        "src_ip": normalize_ip(row.SrcIP),
        "payload": row.CommandInput or row.EventID or "",
        "score": row.RiskScore or 0,
        "level": row.RiskLevel or "LOW",
        "eventid": row.EventID or "",
        "attack_type": attack_type,
        "source": "SSH",
        "session_id": row.SessionID or "",
        "method": "",
        "notes": "",
        "geo": row.GeoLabel or row.Country or "Unknown",
        "country": row.Country or "Unknown",
        "country_code": row.CountryCode or "",
        "region": row.Region or "",
        "city": row.City or "",
        "lat": row.Latitude,
        "lon": row.Longitude,
        "username": row.Username or "",
        "password_attempt": row.PasswordAttempt or "",
        "owasp_top10": infer_owasp_top10(
            source="SSH",
            attack_type=attack_type,
            eventid=row.EventID or "",
            payload=row.CommandInput or "",
        ),
        "ti_abuse_confidence": row.TI_AbuseConfidence or 0,
        "ti_total_reports": row.TI_TotalReports or 0,
        "ti_isp": row.TI_ISP or "",
        "ti_country_name": row.TI_CountryName or "",
    }

def live_row_to_attack(row):
    source = (row.SourceType or "").upper()
    event_time = row.EventTime
    payload = row.Payload or row.EventID or ""
    attack_type = row.AttackType or (
        infer_attack_type(row.EventID, payload, row.RiskLevel) if source == "SSH" else "Unknown"
    )

    return {
        "log_id": f"{source.lower()}-{row.LogID}",
        "timestamp": format_live_event_time(event_time),
        "sort_timestamp": sort_live_event_time(event_time),
        "src_ip": normalize_ip(row.SrcIP),
        "payload": payload,
        "score": row.RiskScore or 0,
        "level": row.RiskLevel or "LOW",
        "eventid": row.EventID or "",
        "attack_type": attack_type,
        "source": source or "Unknown",
        "session_id": row.SessionID or "",
        "method": row.Method or "",
        "notes": row.Notes or "",
        "geo": row.GeoLabel or row.Country or "Unknown",
        "country": row.Country or "Unknown",
        "country_code": row.CountryCode or "",
        "region": row.Region or "",
        "city": row.City or "",
        "lat": row.Latitude,
        "lon": row.Longitude,
        "username": row.Username or "",
        "password_attempt": row.PasswordAttempt or "",
        "owasp_top10": infer_owasp_top10(
            source=source or "Unknown",
            attack_type=attack_type,
            eventid=row.EventID or "",
            payload=f"{payload} {row.Notes or ''}",
            method=row.Method or "",
        ),
        "ti_abuse_confidence": row.TI_AbuseConfidence or 0,
        "ti_total_reports": row.TI_TotalReports or 0,
        "ti_isp": row.TI_ISP or "",
        "ti_country_name": row.TI_CountryName or "",
    }

def fetch_paginated_cowrie_logs(
    page=1,
    per_page=50,
    search="",
    date_mode="7d",
    start_date="",
    end_date="",
    start_hour="0",
    start_minute="0",
    end_hour="23",
    end_minute="59",
):
    page = parse_positive_int(page, 1, 1, 100000)
    per_page = parse_positive_int(per_page, 50, 10, 100)
    offset = (page - 1) * per_page
    where_clause, params = build_cowrie_live_where(
        search,
        date_mode,
        start_date,
        end_date,
        start_hour,
        start_minute,
        end_hour,
        end_minute,
    )

    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()

    stats_query = f"""
        SELECT
            COUNT(*) AS TotalRows,
            SUM(CASE WHEN RiskScore >= 50 THEN 1 ELSE 0 END) AS ThreatRows,
            SUM(CASE WHEN RiskLevel = 'CRITICAL' THEN 1 ELSE 0 END) AS CriticalRows,
            SUM(CASE WHEN RiskLevel = 'HIGH' THEN 1 ELSE 0 END) AS HighRows,
            COUNT(DISTINCT SrcIP) AS UniqueAttackers
        FROM dbo.CowrieLogs
        WHERE {where_clause}
    """
    cursor.execute(stats_query, params)
    stats_row = cursor.fetchone()

    query = f"""
        SELECT
            LogID, EventTime, SrcIP, Username, PasswordAttempt, CommandInput,
            RiskScore, RiskLevel, EventID, AttackType, SessionID,
            Country, CountryCode, Region, City, Latitude, Longitude, GeoLabel,
            TI_AbuseConfidence, TI_TotalReports, TI_ISP, TI_CountryName
        FROM dbo.CowrieLogs
        WHERE {where_clause}
        ORDER BY EventTime DESC, LogID DESC
        OFFSET {offset} ROWS FETCH NEXT {per_page} ROWS ONLY
    """
    cursor.execute(query, params)
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    total = int(stats_row.TotalRows or 0) if stats_row else 0
    total_pages = max(1, (total + per_page - 1) // per_page)
    attacks = [cowrie_row_to_attack(row) for row in rows]
    return attacks, {
        "page": page,
        "per_page": per_page,
        "total": total,
        "total_pages": total_pages,
        "has_prev": page > 1,
        "has_next": page < total_pages,
    }, {
        "total": total,
        "threat_total": int(stats_row.ThreatRows or 0) if stats_row else 0,
        "traffic_total": max(0, total - int(stats_row.ThreatRows or 0)) if stats_row else 0,
        "critical": int(stats_row.CriticalRows or 0) if stats_row else 0,
        "high": int(stats_row.HighRows or 0) if stats_row else 0,
        "unique_attackers": int(stats_row.UniqueAttackers or 0) if stats_row else 0,
        "status": "Active",
    }

def fetch_paginated_live_logs(
    page=1,
    per_page=50,
    search="",
    date_mode="7d",
    start_date="",
    end_date="",
    start_hour="0",
    start_minute="0",
    end_hour="23",
    end_minute="59",
):
    page = parse_positive_int(page, 1, 1, 100000)
    per_page = parse_positive_int(per_page, 50, 10, 100)
    offset = (page - 1) * per_page
    cowrie_where, cowrie_params = build_cowrie_live_where(
        search,
        date_mode,
        start_date,
        end_date,
        start_hour,
        start_minute,
        end_hour,
        end_minute,
    )
    web_where, web_params = build_web_live_where(
        search,
        date_mode,
        start_date,
        end_date,
        start_hour,
        start_minute,
        end_hour,
        end_minute,
    )

    live_events_cte = f"""
        WITH live_events AS (
            SELECT
                CAST('SSH' AS NVARCHAR(10)) AS SourceType,
                LogID,
                EventTime,
                SrcIP,
                ISNULL(Username, '') AS Username,
                ISNULL(PasswordAttempt, '') AS PasswordAttempt,
                ISNULL(CommandInput, '') AS Payload,
                RiskScore,
                RiskLevel,
                ISNULL(EventID, '') AS EventID,
                ISNULL(AttackType, '') AS AttackType,
                ISNULL(SessionID, '') AS SessionID,
                ISNULL(Country, 'Unknown') AS Country,
                ISNULL(CountryCode, '') AS CountryCode,
                ISNULL(Region, '') AS Region,
                ISNULL(City, '') AS City,
                Latitude,
                Longitude,
                ISNULL(GeoLabel, '') AS GeoLabel,
                TI_AbuseConfidence,
                TI_TotalReports,
                ISNULL(TI_ISP, '') AS TI_ISP,
                ISNULL(TI_CountryName, '') AS TI_CountryName,
                CAST('' AS NVARCHAR(20)) AS Method,
                CAST('' AS NVARCHAR(MAX)) AS Notes
            FROM dbo.CowrieLogs
            WHERE {cowrie_where}

            UNION ALL

            SELECT
                CAST('WEB' AS NVARCHAR(10)) AS SourceType,
                LogID,
                EventTime,
                SrcIP,
                ISNULL(UsernameAttempt, '') AS Username,
                ISNULL(PasswordAttempt, '') AS PasswordAttempt,
                COALESCE(Payload, Path, '') AS Payload,
                RiskScore,
                RiskLevel,
                ISNULL(Path, '') AS EventID,
                ISNULL(AttackType, '') AS AttackType,
                ISNULL(SessionID, '') AS SessionID,
                ISNULL(Country, 'Unknown') AS Country,
                ISNULL(CountryCode, '') AS CountryCode,
                ISNULL(Region, '') AS Region,
                ISNULL(City, '') AS City,
                Latitude,
                Longitude,
                ISNULL(GeoLabel, '') AS GeoLabel,
                TI_AbuseConfidence,
                TI_TotalReports,
                ISNULL(TI_ISP, '') AS TI_ISP,
                ISNULL(TI_CountryName, '') AS TI_CountryName,
                ISNULL(Method, '') AS Method,
                ISNULL(Notes, '') AS Notes
            FROM dbo.WebHoneypotLogs
            WHERE {web_where}
        )
    """
    params = cowrie_params + web_params

    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()
    try:
        stats_query = live_events_cte + """
            SELECT
                COUNT(*) AS TotalRows,
                SUM(CASE WHEN RiskScore >= 50 THEN 1 ELSE 0 END) AS ThreatRows,
                SUM(CASE WHEN RiskLevel = 'CRITICAL' THEN 1 ELSE 0 END) AS CriticalRows,
                SUM(CASE WHEN RiskLevel = 'HIGH' THEN 1 ELSE 0 END) AS HighRows,
                COUNT(DISTINCT SrcIP) AS UniqueAttackers
            FROM live_events
        """
        cursor.execute(stats_query, params)
        stats_row = cursor.fetchone()

        query = live_events_cte + f"""
            SELECT
                SourceType, LogID, EventTime, SrcIP, Username, PasswordAttempt, Payload,
                RiskScore, RiskLevel, EventID, AttackType, SessionID,
                Country, CountryCode, Region, City, Latitude, Longitude, GeoLabel,
                TI_AbuseConfidence, TI_TotalReports, TI_ISP, TI_CountryName,
                Method, Notes
            FROM live_events
            ORDER BY EventTime DESC, SourceType DESC, LogID DESC
            OFFSET {offset} ROWS FETCH NEXT {per_page} ROWS ONLY
        """
        cursor.execute(query, params)
        rows = cursor.fetchall()
    finally:
        cursor.close()
        conn.close()

    total = int(stats_row.TotalRows or 0) if stats_row else 0
    threat_total = int(stats_row.ThreatRows or 0) if stats_row else 0
    total_pages = max(1, (total + per_page - 1) // per_page)
    attacks = [live_row_to_attack(row) for row in rows]
    return attacks, {
        "page": page,
        "per_page": per_page,
        "total": total,
        "total_pages": total_pages,
        "has_prev": page > 1,
        "has_next": page < total_pages,
    }, {
        "total": total,
        "threat_total": threat_total,
        "traffic_total": max(0, total - threat_total),
        "critical": int(stats_row.CriticalRows or 0) if stats_row else 0,
        "high": int(stats_row.HighRows or 0) if stats_row else 0,
        "unique_attackers": int(stats_row.UniqueAttackers or 0) if stats_row else 0,
        "status": "Active",
    }

def build_live_monitor_snapshot(
    page=1,
    per_page=50,
    search="",
    date_mode="7d",
    start_date="",
    end_date="",
    start_hour="0",
    start_minute="0",
    end_hour="23",
    end_minute="59",
):
    events, pagination, stats = fetch_paginated_live_logs(
        page=page,
        per_page=per_page,
        search=search,
        date_mode=date_mode,
        start_date=start_date,
        end_date=end_date,
        start_hour=start_hour,
        start_minute=start_minute,
        end_hour=end_hour,
        end_minute=end_minute,
    )

    grouped_stages = defaultdict(set)
    for event in events:
        group_key = event.get("session_id") or event.get("src_ip") or ""
        if group_key:
            grouped_stages[group_key].add(classify_live_monitor_stage(event))

    storyline_groups = {
        group_key: {"stage_count": len(stages)}
        for group_key, stages in grouped_stages.items()
    }
    enriched = [build_live_monitor_event(event, storyline_groups, date_mode=date_mode) for event in events]

    return {
        "events": enriched,
        "pagination": pagination,
        "stats": stats,
        "filters": {
            "search": search,
            "date_mode": date_mode,
            "start_date": start_date,
            "end_date": end_date,
            "start_hour": f"{parse_time_part(start_hour, 0, 0, 23):02d}",
            "start_minute": f"{parse_time_part(start_minute, 0, 0, 59):02d}",
            "end_hour": f"{parse_time_part(end_hour, 23, 0, 23):02d}",
            "end_minute": f"{parse_time_part(end_minute, 59, 0, 59):02d}",
            "page": pagination["page"],
            "per_page": pagination["per_page"],
        },
        "generated_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
    }

def get_live_monitor_filters():
    date_mode = request.args.get("date_mode", "7d")
    if date_mode not in {*LIVE_MONITOR_RELATIVE_DAYS, "custom"}:
        date_mode = "7d"
    return {
        "page": parse_positive_int(request.args.get("page"), 1, 1, 100000),
        "per_page": parse_positive_int(request.args.get("per_page"), 50, 10, 100),
        "search": request.args.get("search", "").strip()[:200],
        "date_mode": date_mode,
        "start_date": request.args.get("start_date", "").strip(),
        "end_date": request.args.get("end_date", "").strip(),
        "start_hour": f"{parse_time_part(request.args.get('start_hour'), 0, 0, 23):02d}",
        "start_minute": f"{parse_time_part(request.args.get('start_minute'), 0, 0, 59):02d}",
        "end_hour": f"{parse_time_part(request.args.get('end_hour'), 23, 0, 23):02d}",
        "end_minute": f"{parse_time_part(request.args.get('end_minute'), 59, 0, 59):02d}",
    }

def fetch_top_targeted_paths(attacks, limit=8):
    counter = Counter()
    for attack in attacks:
        if attack.get("source") == "WEB":
            key = attack.get("eventid") or attack.get("payload") or "Unknown"
            counter[key] += 1
    return [{"path": path, "count": count} for path, count in counter.most_common(limit)]

def fetch_top_payloads(attacks, limit=8):
    counter = Counter()
    for attack in attacks:
        payload = (attack.get("payload") or "").strip()
        if payload:
            counter[payload[:120]] += 1
    return [{"payload": payload, "count": count} for payload, count in counter.most_common(limit)]

def fetch_top_attackers(attacks, limit=12):
    grouped = defaultdict(list)
    for attack in attacks:
        if attack.get("src_ip"):
            grouped[attack["src_ip"]].append(attack)

    profiles = []
    level_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

    for ip, items in grouped.items():
        source_counter = Counter(item.get("source", "Unknown") for item in items)
        attack_counter = Counter(item.get("attack_type", "Unknown") for item in items)
        owasp_counter = Counter(item.get("owasp_top10", "N/A - No Direct Mapping") for item in items)
        highest_level = max((item.get("level", "LOW") for item in items), key=lambda level: level_rank.get(level, 0))

        profiles.append({
            "src_ip": ip,
            "event_count": len(items),
            "first_seen": min(item.get("timestamp", "") for item in items),
            "last_seen": max(item.get("timestamp", "") for item in items),
            "avg_score": round(sum(item.get("score", 0) for item in items) / len(items), 1),
            "highest_level": highest_level,
            "top_attack_type": attack_counter.most_common(1)[0][0] if attack_counter else "Unknown",
            "dominant_owasp": owasp_counter.most_common(1)[0][0] if owasp_counter else "N/A - No Direct Mapping",
            "sources": ", ".join(source for source, _ in source_counter.most_common()),
            "source_count": len(source_counter),
        })

    profiles.sort(key=lambda x: (x["event_count"], x["avg_score"]), reverse=True)
    return profiles[:limit]

def build_overview_data(**filters):
    data = build_dashboard_data(**filters)
    attacks = data["attacks"]
    data["recent_alerts"] = fetch_recent_alerts(attacks, limit=8)
    data["top_paths"] = fetch_top_targeted_paths(attacks, limit=6)
    data["top_attackers"] = fetch_top_attackers(attacks, limit=5)
    return data

def build_live_monitor_data(**filters):
    live_snapshot = build_live_monitor_snapshot(
        page=filters.get("page", 1),
        per_page=filters.get("per_page", 50),
        search=filters.get("search", ""),
        date_mode=filters.get("date_mode", "7d"),
        start_date=filters.get("start_date", ""),
        end_date=filters.get("end_date", ""),
        start_hour=filters.get("start_hour", "0"),
        start_minute=filters.get("start_minute", "0"),
        end_hour=filters.get("end_hour", "23"),
        end_minute=filters.get("end_minute", "59"),
    )
    return {
        "live_events": live_snapshot["events"],
        "pagination": live_snapshot["pagination"],
        "stats": live_snapshot["stats"],
        "charts": {},
        "maps": {},
        "filters": live_snapshot["filters"],
    }

def build_analytics_data(**filters):
    data = build_dashboard_data(**filters)
    attacks = data["attacks"]
    data["top_paths"] = fetch_top_targeted_paths(attacks, limit=10)
    data["top_payloads"] = fetch_top_payloads(attacks, limit=10)
    return data

def build_attacker_profiles_data(focus_ip="", **filters):
    data = build_dashboard_data(**filters)
    profiles = fetch_top_attackers(data["attacks"], limit=20)
    all_storylines, featured_storyline = build_attack_storylines(data["attacks"], focus_ip=focus_ip)
    attack_storylines = all_storylines[:12]
    data["top_attackers"] = profiles[:6]
    data["attacker_profiles"] = profiles
    data["cross_channel_attackers"] = [p for p in profiles if p["source_count"] > 1][:8]
    data["attack_storylines"] = attack_storylines
    data["featured_storyline"] = featured_storyline
    data["correlation_stats"] = {
        "campaigns": len(all_storylines),
        "full_chains": len([storyline for storyline in all_storylines if storyline["chain_label"] == "Full Attack Chain"]),
        "cross_channel": len([storyline for storyline in all_storylines if storyline["source_count"] > 1]),
        "payload_activity": len([storyline for storyline in all_storylines if storyline["stage_counter"].get("Payload", 0) > 0]),
    }
    data["charts"]["correlation_stage_labels"] = ["Recon", "Intrusion", "Payload", "Actions on Objective"]
    data["charts"]["correlation_stage_values"] = [
        sum(1 for storyline in all_storylines if storyline["stage_counter"].get("Recon", 0) > 0),
        sum(1 for storyline in all_storylines if storyline["stage_counter"].get("Intrusion", 0) > 0),
        sum(1 for storyline in all_storylines if storyline["stage_counter"].get("Payload", 0) > 0),
        sum(1 for storyline in all_storylines if storyline["stage_counter"].get("Actions on Objective", 0) > 0),
    ]
    return data

def build_threat_intel_data(**filters):
    return {
        "stats": {"status": "Active"},
        "charts": {},
        "maps": {},
        "filters": filters,
    }

def build_geo_view_data(**filters):
    data = build_dashboard_data(**filters)
    attacks = data["attacks"]

    country_ip_sets = defaultdict(set)
    city_counter = Counter()
    region_counter = Counter()
    origin_points = {}
    threat_arcs = []
    country_markers = {}

    for attack in attacks:
        src_ip = (attack.get("src_ip") or "").strip()
        city = (attack.get("city") or "").strip()
        region = (attack.get("region") or "").strip()
        country = (attack.get("country") or "Unknown").strip()
        country_code = (attack.get("country_code") or "").strip().upper()

        if src_ip and country_code and country not in ["Unknown", "Lab / Internal", "External"]:
            country_ip_sets[country_code].add(src_ip)
        if city:
            city_counter[f"{city}, {country}"] += 1
        if region:
            region_counter[f"{region}, {country}"] += 1

        arc = build_globe_arc(attack)
        if arc:
            threat_arcs.append(arc)
            origin_points[src_ip] = {
                "lat": arc["startLat"],
                "lng": arc["startLng"],
                "size": 0.18 if arc["level"] in ["CRITICAL", "HIGH"] else 0.11,
                "color": arc["color"],
                "label": f"{arc['ip']} • {arc['label']}",
            }

            marker = country_markers.get(country_code)
            if not marker:
                country_markers[country_code] = {
                    "name": country,
                    "country_code": country_code,
                    "lat": arc["startLat"],
                    "lng": arc["startLng"],
                    "count": len(country_ip_sets.get(country_code, set())),
                }

    country_counter = Counter()
    world_region_meta = {}
    for code, ips in country_ip_sets.items():
        sample = next(
            (
                attack for attack in attacks
                if (attack.get("country_code") or "").strip().upper() == code
            ),
            None,
        )
        country_name = (sample or {}).get("country") or code
        count = len(ips)
        country_counter[country_name] = count
        world_region_meta[code] = {
            "country": country_name,
            "count": count,
        }
        if code in country_markers:
            country_markers[code]["count"] = count

    data["top_countries"] = [{"label": k, "count": v} for k, v in country_counter.most_common(10)]
    data["top_cities"] = [{"label": k, "count": v} for k, v in city_counter.most_common(10)]
    data["top_regions"] = [{"label": k, "count": v} for k, v in region_counter.most_common(10)]
    data["recent_geo_alerts"] = fetch_recent_alerts(attacks, limit=6)
    data["stats"]["tracked_origins"] = len(origin_points)
    data["stats"]["active_arcs"] = len(threat_arcs)
    data["charts"]["country_labels"] = [item["label"] for item in data["top_countries"][:8]]
    data["charts"]["country_values"] = [item["count"] for item in data["top_countries"][:8]]
    data["maps"]["world_region_counts"] = {code: meta["count"] for code, meta in world_region_meta.items()}
    data["maps"]["world_region_meta"] = world_region_meta
    data["maps"]["server_location"] = get_defender_location()
    data["maps"]["threat_arcs"] = threat_arcs[:80]
    data["maps"]["threat_origins"] = list(origin_points.values())[:60]
    data["maps"]["country_markers"] = list(country_markers.values())[:30]
    return data

def build_auth_data(**filters):
    data = build_dashboard_data(**filters)
    attacks = data["attacks"]

    auth_attacks = [
        a for a in attacks
        if a.get("attack_type") in ["Brute Force", "Credential Stuffing", "Unauthorized Login"]
        or a.get("eventid") in ["cowrie.login.failed", "cowrie.login.success", "/login"]
    ]

    username_counter = Counter()
    password_counter = Counter()
    brute_force_ips = Counter()
    auth_timeline = defaultdict(int)

    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()
    try:
        time_clause = build_time_clause(filters.get("time_range", "7d"))
        cursor.execute(
            f"""
            SELECT TOP 200 UsernameAttempt, PasswordAttempt, SrcIP, EventTime
            FROM dbo.WebHoneypotLogs
            WHERE EventTime >= {time_clause}
              AND Path = '/login'
            ORDER BY EventTime DESC
            """
        )
        for row in cursor.fetchall():
            if row.UsernameAttempt:
                username_counter[row.UsernameAttempt] += 1
            if row.PasswordAttempt:
                password_counter[row.PasswordAttempt] += 1
            if row.SrcIP:
                brute_force_ips[row.SrcIP] += 1
            ts = str(row.EventTime) if row.EventTime else ""
            label = ts[11:16] if len(ts) >= 16 and filters.get("time_range") in ["1h", "24h"] else ts[:10]
            if label:
                auth_timeline[label] += 1
    finally:
        cursor.close()
        conn.close()

    success_count = len([a for a in auth_attacks if a.get("attack_type") == "Unauthorized Login"])
    failed_count = len([a for a in auth_attacks if a.get("attack_type") in {"Brute Force", "Credential Stuffing"}])

    data["auth_attacks"] = auth_attacks[:80]
    data["stats"]["auth_total"] = len(auth_attacks)
    data["stats"]["auth_success"] = success_count
    data["stats"]["auth_failed"] = failed_count
    data["top_usernames"] = [{"label": k, "count": v} for k, v in username_counter.most_common(10)]
    data["top_passwords"] = [{"label": k, "count": v} for k, v in password_counter.most_common(10)]
    data["bruteforce_ips"] = [{"label": k, "count": v} for k, v in brute_force_ips.most_common(10)]
    data["charts"]["auth_timeline_labels"] = list(sorted(auth_timeline.keys()))
    data["charts"]["auth_timeline_values"] = [auth_timeline[k] for k in sorted(auth_timeline.keys())]
    return data

def build_malware_data(**filters):
    data = build_dashboard_data(**filters)
    attacks = data["attacks"]

    malware_attacks = [
        a for a in attacks
        if a.get("attack_type") in [
            "Malicious File Upload",
            "Payload Execution",
            "Malicious Command Execution",
            "Credential Access",
            "Suspicious File Upload",
            "Structural Anomaly",
        ] or any([
            a.get("yara_matched"),
            a.get("vt_malicious"),
            a.get("mime_mismatch"),
            a.get("extension_suspicious"),
            a.get("filename_suspicious"),
        ])
    ]

    filename_counter = Counter()
    extension_counter = Counter()
    uploader_counter = Counter()
    yara_rule_counter = Counter()
    yara_severity_counter = Counter()
    mime_counter = Counter()
    vt_confirmed = 0
    mime_mismatches = 0
    suspicious_uploads = 0

    for attack in malware_attacks:
        payload = attack.get("payload") or ""
        src_ip = attack.get("src_ip") or "Unknown"
        uploader_counter[src_ip] += 1
        if attack.get("yara_matched"):
            yara_rule_counter[attack.get("yara_rule_name") or "Matched"] += 1
            yara_severity_counter[attack.get("yara_severity") or "UNKNOWN"] += 1
        if attack.get("vt_malicious"):
            vt_confirmed += 1
        if attack.get("mime_mismatch"):
            mime_mismatches += 1
        if any([
            attack.get("extension_suspicious"),
            attack.get("filename_suspicious"),
            attack.get("mime_mismatch"),
            attack.get("yara_matched"),
            attack.get("vt_malicious"),
        ]):
            suspicious_uploads += 1
        if attack.get("mime_type"):
            mime_counter[attack.get("mime_type")] += 1

        if "filename=" in payload:
            name = payload.split("filename=", 1)[1].strip()
            if name:
                filename_counter[name] += 1
                if "." in name:
                    extension_counter[name.rsplit(".", 1)[-1].lower()] += 1
        else:
            trimmed = payload[:80].strip()
            if trimmed:
                filename_counter[trimmed] += 1

    data["malware_events"] = malware_attacks[:80]
    data["suspicious_filenames"] = [{"label": k, "count": v} for k, v in filename_counter.most_common(12)]
    data["top_uploaders"] = [{"label": k, "count": v} for k, v in uploader_counter.most_common(10)]
    data["yara_hits"] = [attack for attack in malware_attacks if attack.get("yara_matched")]
    data["top_yara_rules"] = [{"label": k, "count": v} for k, v in yara_rule_counter.most_common(10)]
    data["stats"]["yara_hits"] = len(data["yara_hits"])
    data["stats"]["vt_confirmed_payloads"] = vt_confirmed
    data["stats"]["mime_mismatches"] = mime_mismatches
    data["stats"]["suspicious_uploads"] = suspicious_uploads
    data["charts"]["extension_labels"] = list(extension_counter.keys())
    data["charts"]["extension_values"] = list(extension_counter.values())
    data["charts"]["yara_severity_labels"] = list(yara_severity_counter.keys())
    data["charts"]["yara_severity_values"] = list(yara_severity_counter.values())
    data["charts"]["mime_labels"] = list(mime_counter.keys())
    data["charts"]["mime_values"] = list(mime_counter.values())
    return data

def build_sessions_data(**filters):
    data = build_dashboard_data(**filters)
    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()
    sessions = []
    try:
        time_clause = build_time_clause(filters.get("time_range", "7d"))
        query = f"""
            SELECT TOP 400
                EventTime, SrcIP, Method, Path, Payload, AttackType, RiskLevel, RiskScore, SessionID
            FROM dbo.WebHoneypotLogs
            WHERE EventTime >= {time_clause}
              AND SessionID IS NOT NULL
              AND LTRIM(RTRIM(SessionID)) <> ''
        """
        params = []
        if filters.get("attack_type_filter") != "ALL":
            query += " AND AttackType = ?"
            params.append(filters["attack_type_filter"])
        if filters.get("risk_filter") != "ALL":
            query += " AND RiskLevel = ?"
            params.append(filters["risk_filter"])
        query += " ORDER BY EventTime DESC"

        cursor.execute(query, params)
        rows = cursor.fetchall()
    finally:
        cursor.close()
        conn.close()

    grouped = defaultdict(list)
    for row in rows:
        grouped[row.SessionID].append(row)

    level_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    timeline_counter = defaultdict(int)

    for session_id, items in grouped.items():
        ordered = sorted(items, key=lambda x: x.EventTime or "")
        start = ordered[0].EventTime
        end = ordered[-1].EventTime
        duration = ""
        if start and end:
            try:
                duration = str(end - start)
            except Exception:
                duration = "N/A"

        highest_level = max((item.RiskLevel or "LOW" for item in ordered), key=lambda level: level_rank.get(level, 0))
        actions = []
        for item in ordered[:8]:
            actions.append({
                "timestamp": str(item.EventTime) if item.EventTime else "",
                "path": item.Path or "",
                "payload": item.Payload or "",
                "attack_type": item.AttackType or "Unknown",
                "risk_level": item.RiskLevel or "LOW",
                "score": item.RiskScore or 0,
            })
            ts = str(item.EventTime) if item.EventTime else ""
            label = ts[11:16] if len(ts) >= 16 and filters.get("time_range") in ["1h", "24h"] else ts[:10]
            if label:
                timeline_counter[label] += 1

        sessions.append({
            "session_id": session_id,
            "src_ip": ordered[0].SrcIP or "Unknown",
            "event_count": len(ordered),
            "first_seen": str(start) if start else "",
            "last_seen": str(end) if end else "",
            "duration": duration,
            "highest_level": highest_level,
            "top_attack_type": Counter(item.AttackType or "Unknown" for item in ordered).most_common(1)[0][0],
            "owasp_top10": infer_owasp_top10(
                source="WEB",
                attack_type=Counter(item.AttackType or "Unknown" for item in ordered).most_common(1)[0][0],
                eventid=ordered[-1].Path or "",
                payload=" ".join((item.Payload or "") for item in ordered[:3]),
                method=ordered[-1].Method or "",
            ),
            "actions": actions,
        })

    sessions.sort(key=lambda x: (x["event_count"], x["last_seen"]), reverse=True)
    data["sessions"] = sessions[:25]
    data["stats"]["session_total"] = len(sessions)
    data["stats"]["longest_session"] = sessions[0]["event_count"] if sessions else 0
    data["stats"]["critical_sessions"] = len([s for s in sessions if s["highest_level"] == "CRITICAL"])
    data["charts"]["session_timeline_labels"] = list(sorted(timeline_counter.keys()))
    data["charts"]["session_timeline_values"] = [timeline_counter[k] for k in sorted(timeline_counter.keys())]
    return data

@app.route("/")
def index():
    return redirect(url_for("overview"))

@app.route("/attack-path")
def attack_path():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    focus_ip = request.args.get("focus_ip", "").strip()
    focus_log_id = request.args.get("focus_log_id", "").strip()
    attacks = fetch_all_logs(
        limit_each=1000 if focus_log_id else 300,
        time_range=filters.get("time_range", "7d"),
        source_filter=filters.get("source_filter", "ALL"),
        attack_type_filter=filters.get("attack_type_filter", "ALL"),
        risk_filter=filters.get("risk_filter", "ALL"),
    )
    return render_template(
        "attack_path.html",
        page="attack_path",
        attack_path=build_attack_path_view_data(attacks, focus_ip=focus_ip, focus_log_id=focus_log_id),
        filters=filters,
    )

@app.route("/api/attack-path/investigation")
def api_attack_path_investigation():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    focus_ip = request.args.get("focus_ip", request.args.get("ip", "")).strip()
    focus_log_id = request.args.get("focus_log_id", "").strip()
    attacks = fetch_all_logs(
        limit_each=1000 if focus_log_id else 300,
        time_range=filters.get("time_range", "7d"),
        source_filter=filters.get("source_filter", "ALL"),
        attack_type_filter=filters.get("attack_type_filter", "ALL"),
        risk_filter=filters.get("risk_filter", "ALL"),
    )
    return jsonify({
        "generated_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "filters": filters,
        "story": build_attack_path_view_data(attacks, focus_ip=focus_ip, focus_log_id=focus_log_id),
    })

@app.route("/overview")
def overview():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    data = build_overview_data(**filters)

    return render_template(
        "overview.html",
        page="overview",
        page_title="Overview",
        page_subtitle="Executive snapshot of honeypot activity, risk posture, and analyst priorities.",
        **data
    )

@app.route("/reports/executive")
def download_executive_report():
    try:
        report_path = Path(generate_executive_report())
    except Exception as exc:
        app.logger.exception("Failed to generate executive SOC report")
        return jsonify({
            "status": "error",
            "message": "Executive report generation failed.",
            "detail": str(exc),
        }), 500

    return send_file(
        report_path,
        as_attachment=True,
        download_name=report_path.name,
        mimetype="text/html",
    )

@app.route("/reports")
def reports_center():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    data = build_dashboard_data(**filters)
    return render_template(
        "reports.html",
        page="reports",
        page_title="Reports",
        page_subtitle="Generate, track, and download executive SOC intelligence reports.",
        reports=list_generated_reports(),
        **data
    )

@app.route("/generate-report", methods=["POST"])
@app.route("/generate_report", methods=["POST"])
def generate_report_ajax():
    payload = request.get_json(silent=True) or request.form
    date_range = (payload.get("date_range") or "24h").strip()
    start_date = (payload.get("start_date") or "").strip() or None
    end_date = (payload.get("end_date") or "").strip() or None
    output_format = (payload.get("format") or payload.get("output_format") or "html").strip().lower()
    report_type = (payload.get("report_type") or "daily").strip().lower()
    report_name = (payload.get("report_name") or "").strip()
    attacker_ip = (payload.get("attacker_ip") or "").strip()
    severity_filter = (payload.get("severity_filter") or "ALL").strip()
    attack_phase_filter = (payload.get("attack_phase_filter") or "ALL").strip()
    include_raw_logs = str(payload.get("include_raw_logs", "1")).lower() in {"1", "true", "yes", "on"}
    email_report = str(payload.get("email_report", "0")).lower() in {"1", "true", "yes", "on"}
    email_recipient = (payload.get("email_recipient") or "").strip()
    if start_date and end_date:
        try:
            if datetime.fromisoformat(end_date) < datetime.fromisoformat(start_date):
                return jsonify({
                    "status": "error",
                    "message": "Invalid date range.",
                    "detail": "End date cannot be earlier than start date.",
                }), 400
        except ValueError:
            return jsonify({
                "status": "error",
                "message": "Invalid date range.",
                "detail": "Start date and end date must be valid calendar dates.",
            }), 400

    try:
        report_path = Path(generate_executive_report(
            date_range=date_range,
            start_date=start_date,
            end_date=end_date,
            output_format=output_format,
            report_type=report_type,
            report_name=report_name,
            attacker_ip=attacker_ip,
            severity_filter=severity_filter,
            attack_phase_filter=attack_phase_filter,
            include_raw_logs=include_raw_logs,
        ))
    except Exception as exc:
        app.logger.exception("Failed to generate executive SOC report")
        return jsonify({
            "status": "error",
            "message": "Report generation failed.",
            "detail": str(exc),
        }), 500

    email_result = None
    if email_report:
        try:
            recipients = send_report_email(report_path, email_recipient)
            email_result = {"status": "sent", "recipients": recipients}
        except Exception as exc:
            app.logger.exception("Failed to email generated SOC report")
            return jsonify({
                "status": "error",
                "message": "Report generated, but email delivery failed.",
                "detail": str(exc),
                "report": {
                    "name": report_name or report_path.name,
                    "filename": report_path.name,
                    "view_url": url_for("view_report_file", filename=report_path.name),
                    "download_url": url_for("download_report_file", filename=report_path.name),
                },
                "reports": list_generated_reports(),
            }), 500

    return jsonify({
        "status": "ok",
        "message": "Report generated and emailed successfully." if email_result else "Report generated successfully.",
        "report": {
            "name": report_name or report_path.name,
            "filename": report_path.name,
            "view_url": url_for("view_report_file", filename=report_path.name),
            "download_url": url_for("download_report_file", filename=report_path.name),
        },
        "email": email_result,
        "reports": list_generated_reports(),
    })

def render_docx_report_preview(report_path):
    try:
        import xml.etree.ElementTree as ET

        with zipfile.ZipFile(report_path) as docx:
            document_xml = docx.read("word/document.xml")
        root = ET.fromstring(document_xml)
        namespace = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
        paragraphs = []
        for paragraph in root.findall(".//w:p", namespace):
            text = "".join(
                node.text or ""
                for node in paragraph.findall(".//w:t", namespace)
            ).strip()
            if text:
                paragraphs.append(text)
    except Exception as exc:
        app.logger.exception("Failed to render DOCX report preview")
        paragraphs = [f"DOCX preview could not be rendered: {exc}"]

    escaped_title = html_escape(report_path.name)
    paragraph_html = "\n".join(
        f"<p>{html_escape(paragraph)}</p>" for paragraph in paragraphs
    ) or "<p>No readable text was found in this DOCX report.</p>"
    return Response(f"""
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{escaped_title}</title>
    <style>
        body {{ margin: 0; background: #eef3f8; color: #152033; font-family: Inter, Segoe UI, Arial, sans-serif; }}
        main {{ max-width: 920px; margin: 0 auto; padding: 34px 22px 48px; }}
        .preview {{ background: #fff; border: 1px solid #d9e2ec; border-radius: 8px; box-shadow: 0 12px 30px rgba(18, 52, 90, 0.08); padding: 28px; }}
        h1 {{ color: #12345a; font-size: 28px; margin: 0 0 18px; }}
        p {{ border-bottom: 1px solid #edf2f7; line-height: 1.65; margin: 0; padding: 10px 0; }}
    </style>
</head>
<body><main><section class="preview"><h1>{escaped_title}</h1>{paragraph_html}</section></main></body>
</html>
""", mimetype="text/html")

@app.route("/reports/view/<path:filename>")
def view_report_file(filename):
    reports_dir = get_reports_dir().resolve()
    report_path = (reports_dir / Path(filename).name).resolve()
    if report_path.parent != reports_dir or not report_path.exists():
        return jsonify({"status": "error", "message": "Report not found."}), 404

    suffix = report_path.suffix.lower()
    if suffix == ".docx":
        return render_docx_report_preview(report_path)

    mimetype = {
        ".html": "text/html",
        ".pdf": "application/pdf",
    }.get(suffix)
    if not mimetype:
        return jsonify({"status": "error", "message": "Report preview is not available for this file type."}), 415
    return send_file(
        report_path,
        as_attachment=False,
        download_name=report_path.name,
        mimetype=mimetype,
    )

@app.route("/reports/email/<path:filename>", methods=["POST"])
def email_report_file(filename):
    reports_dir = get_reports_dir().resolve()
    report_path = (reports_dir / Path(filename).name).resolve()
    if report_path.parent != reports_dir or not report_path.exists():
        return jsonify({"status": "error", "message": "Report not found."}), 404
    payload = request.get_json(silent=True) or request.form
    recipient = (payload.get("recipient") or payload.get("email_recipient") or "").strip()
    try:
        recipients = send_report_email(report_path, recipient)
    except Exception as exc:
        app.logger.exception("Failed to email SOC report")
        return jsonify({
            "status": "error",
            "message": "Report email failed.",
            "detail": str(exc),
        }), 500
    return jsonify({
        "status": "ok",
        "message": "Report emailed successfully.",
        "recipients": recipients,
        "filename": report_path.name,
    })

@app.route("/reports/history")
@app.route("/report_history")
def reports_history():
    process_due_scheduled_reports()
    return jsonify({
        "status": "ok",
        "reports": list_generated_reports(),
    })

@app.route("/reports/download/<path:filename>")
@app.route("/download_report/<path:filename>")
def download_report_file(filename):
    reports_dir = get_reports_dir().resolve()
    report_path = (reports_dir / Path(filename).name).resolve()
    if report_path.parent != reports_dir or not report_path.exists():
        return jsonify({"status": "error", "message": "Report not found."}), 404
    mimetype = {
        ".html": "text/html",
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".pdf": "application/pdf",
    }.get(report_path.suffix.lower(), "application/octet-stream")
    return send_file(
        report_path,
        as_attachment=True,
        download_name=report_path.name,
        mimetype=mimetype,
    )

@app.route("/delete_report/<path:filename>", methods=["POST", "DELETE"])
def delete_report(filename):
    reports_dir = get_reports_dir().resolve()
    report_path = (reports_dir / Path(filename).name).resolve()
    if report_path.parent != reports_dir or not report_path.exists():
        return jsonify({"status": "error", "message": "Report not found."}), 404
    report_path.unlink()
    meta_path = report_path.with_suffix(report_path.suffix + ".json")
    if meta_path.exists():
        meta_path.unlink()
    return jsonify({"status": "ok", "reports": list_generated_reports()})

def get_schedules_path():
    reports_dir = get_reports_dir()
    reports_dir.mkdir(parents=True, exist_ok=True)
    return reports_dir / "scheduled_reports.json"

def list_scheduled_reports():
    path = get_schedules_path()
    if not path.exists():
        return []
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []

def calculate_next_run(frequency, generation_time):
    now = datetime.now()
    hour, minute = 9, 0
    if generation_time:
        try:
            hour, minute = [int(part) for part in generation_time.split(":", 1)]
        except Exception:
            hour, minute = 9, 0
    next_run = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if next_run <= now:
        next_run += timedelta(days=1)
    if frequency == "weekly":
        days_until_monday = (7 - next_run.weekday()) % 7
        next_run += timedelta(days=days_until_monday)
    elif frequency == "monthly":
        next_run = next_run.replace(day=1)
        if next_run <= now:
            month = next_run.month + 1
            year = next_run.year + (1 if month > 12 else 0)
            month = 1 if month > 12 else month
            next_run = next_run.replace(year=year, month=month, day=1)
    return next_run.strftime("%Y-%m-%d %H:%M:%S")

def report_date_range_for_type(report_type):
    report_type = (report_type or "daily").lower()
    if report_type == "weekly":
        return "7d"
    if report_type == "monthly":
        return "30d"
    return "24h"

def process_due_scheduled_reports():
    schedules = list_scheduled_reports()
    if not schedules:
        return []
    now = datetime.now()
    generated = []
    changed = False
    for schedule in schedules:
        if not schedule.get("is_active", True):
            continue
        next_run_text = schedule.get("next_run_time") or ""
        try:
            next_run = datetime.fromisoformat(next_run_text)
        except ValueError:
            next_run = now
        if next_run > now:
            continue
        try:
            report_path = generate_executive_report(
                date_range=schedule.get("date_range") or report_date_range_for_type(schedule.get("report_type")),
                start_date=schedule.get("start_date") or None,
                end_date=schedule.get("end_date") or None,
                output_format=schedule.get("format", "pdf"),
                report_type=schedule.get("report_type", "daily"),
                severity_filter=schedule.get("severity_filter", "ALL"),
                attack_phase_filter=schedule.get("attack_phase_filter", "ALL"),
                include_raw_logs=bool(schedule.get("include_raw_logs", True)),
                generated_by="Sentinel Watcher Scheduler",
            )
            if schedule.get("email_report"):
                send_report_email(report_path, schedule.get("email_recipient") or None)
            schedule["last_generated_at"] = now.strftime("%Y-%m-%d %H:%M:%S")
            schedule["next_run_time"] = calculate_next_run(schedule.get("frequency", "daily"), schedule.get("generation_time", "09:00"))
            schedule["status"] = "Generated"
            generated.append(report_path)
        except Exception as exc:
            app.logger.exception("Scheduled report generation failed")
            schedule["status"] = f"Failed: {exc}"
            schedule["next_run_time"] = calculate_next_run(schedule.get("frequency", "daily"), schedule.get("generation_time", "09:00"))
        changed = True
    if changed:
        get_schedules_path().write_text(json.dumps(schedules, indent=2), encoding="utf-8")
    return generated

@app.before_request
def process_scheduled_reports_on_request():
    global SCHEDULE_CHECK_LAST
    if request.path.startswith("/static/"):
        return None
    now = time.time()
    if now - SCHEDULE_CHECK_LAST < 60:
        return None
    SCHEDULE_CHECK_LAST = now
    process_due_scheduled_reports()
    return None

@app.route("/schedule_report", methods=["POST"])
def schedule_report():
    payload = request.get_json(silent=True) or request.form
    schedules = list_scheduled_reports()
    frequency = (payload.get("frequency") or "daily").strip().lower()
    generation_time = (payload.get("generation_time") or "").strip()
    if not re.fullmatch(r"\d{2}:\d{2}", generation_time):
        return jsonify({"status": "error", "message": "Choose a valid schedule time."}), 400
    hour, minute = [int(part) for part in generation_time.split(":", 1)]
    if hour > 23 or minute > 59:
        return jsonify({"status": "error", "message": "Choose a valid schedule time."}), 400
    date_range = (payload.get("date_range") or report_date_range_for_type(payload.get("report_type"))).strip()
    start_date = (payload.get("start_date") or "").strip()
    end_date = (payload.get("end_date") or "").strip()
    if date_range == "custom":
        if not start_date or not end_date:
            return jsonify({"status": "error", "message": "Choose start and end dates for a custom scheduled report."}), 400
        try:
            if datetime.fromisoformat(end_date) < datetime.fromisoformat(start_date):
                return jsonify({"status": "error", "message": "End date cannot be earlier than start date."}), 400
        except ValueError:
            return jsonify({"status": "error", "message": "Choose valid custom report dates."}), 400
    email_report = str(payload.get("email_report", "0")).lower() in {"1", "true", "yes", "on"}
    email_recipient = (payload.get("email_recipient") or "").strip()
    if email_report:
        try:
            parse_report_email_recipients(email_recipient)
        except ValueError as exc:
            return jsonify({"status": "error", "message": str(exc)}), 400
    schedule = {
        "schedule_id": f"schedule_{datetime.now().strftime('%Y%m%d%H%M%S')}",
        "report_type": (payload.get("report_type") or "daily").strip(),
        "date_range": date_range,
        "start_date": start_date,
        "end_date": end_date,
        "format": (payload.get("format") or "pdf").strip().lower(),
        "frequency": frequency,
        "generation_time": generation_time,
        "severity_filter": (payload.get("severity_filter") or "ALL").strip(),
        "attack_phase_filter": (payload.get("attack_phase_filter") or "ALL").strip(),
        "include_raw_logs": str(payload.get("include_raw_logs", "1")).lower() in {"1", "true", "yes", "on"},
        "email_report": email_report,
        "email_recipient": email_recipient,
        "is_active": True,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "last_generated_at": "",
        "next_run_time": calculate_next_run(frequency, generation_time),
        "status": "Scheduled",
    }
    schedules.append(schedule)
    get_schedules_path().write_text(json.dumps(schedules, indent=2), encoding="utf-8")
    return jsonify({"status": "ok", "schedule": schedule, "schedules": schedules})

@app.route("/live-monitor")
def live_monitor():
    ensure_cowrie_attack_type_exists()
    filters = get_live_monitor_filters()
    data = build_live_monitor_data(**filters)
    return render_template(
        "live_monitor.html",
        page="live_monitor",
        page_title="Live Monitor",
        page_subtitle="",
        **data
    )

@app.route("/analytics")
def analytics():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    data = build_analytics_data(**filters)
    return render_template(
        "analytics.html",
        page="analytics",
        page_title="Attack Analytics",
        page_subtitle="",
        **data
    )

@app.route("/attackers")
def attackers():
    focus_ip = request.args.get("focus_ip", "").strip()
    if focus_ip:
        return redirect(url_for("attack_path", focus_ip=focus_ip))
    return redirect(url_for("attack_path"))

@app.route("/attacker-storyline")
def attacker_storyline():
    focus_ip = request.args.get("focus_ip", "").strip()
    if focus_ip:
        return redirect(url_for("attack_path", focus_ip=focus_ip))
    return redirect(url_for("attack_path"))

@app.route("/threat-intel")
def threat_intel():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    data = build_threat_intel_data(**filters)
    return render_template(
        "threat_intel.html",
        page="threat_intel",
        page_title="Threat Intel",
        page_subtitle="",
        **data
    )

@app.route("/api/threat-intel/check", methods=["POST"])
def manual_threat_intel_check():
    ip = ""
    if request.is_json:
        ip = (request.get_json(silent=True) or {}).get("ip", "")
    if not ip:
        ip = request.form.get("ip", "")
    if not ip:
        ip = request.args.get("ip", "")

    result, status_code = build_manual_threat_intel_result(ip)
    return jsonify(result), status_code

@app.route("/api/alerts/stream")
def alert_stream():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()

    def generate():
        initial_attacks = fetch_all_logs(
            limit_each=40,
            time_range=filters.get("time_range", "7d"),
            source_filter=filters.get("source_filter", "ALL"),
            attack_type_filter=filters.get("attack_type_filter", "ALL"),
            risk_filter=filters.get("risk_filter", "ALL"),
        )
        seen_ids = {attack.get("log_id") for attack in initial_attacks if attack.get("log_id")}

        yield "retry: 5000\n\n"

        while True:
            attacks = fetch_all_logs(
                limit_each=40,
                time_range=filters.get("time_range", "7d"),
                source_filter=filters.get("source_filter", "ALL"),
                attack_type_filter=filters.get("attack_type_filter", "ALL"),
                risk_filter=filters.get("risk_filter", "ALL"),
            )
            pending = [
                attack for attack in reversed(attacks)
                if attack.get("log_id") and attack.get("log_id") not in seen_ids
            ]

            if pending:
                for attack in pending:
                    seen_ids.add(attack["log_id"])
                    payload = build_live_alert_payload(attack)
                    yield f"data: {json.dumps(payload)}\n\n"

                if len(seen_ids) > 500:
                    seen_ids = {attack.get("log_id") for attack in attacks[:200] if attack.get("log_id")}
            else:
                yield ": keepalive\n\n"

            time.sleep(4)

    return Response(generate(), mimetype="text/event-stream")

@app.route("/get_live_attacks")
def get_live_attacks():
    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()
    attacks = []

    def table_columns(table_name):
        cursor.execute("""
            SELECT COLUMN_NAME
            FROM INFORMATION_SCHEMA.COLUMNS
            WHERE TABLE_SCHEMA = 'dbo'
              AND TABLE_NAME = ?
        """, table_name)
        return {str(row.COLUMN_NAME).lower() for row in cursor.fetchall()}

    def select_column(available_columns, column_name, fallback_sql, alias=None):
        alias = alias or column_name
        if column_name.lower() in available_columns:
            return column_name
        return f"{fallback_sql} AS {alias}"

    def row_timestamp(value):
        return value.strftime("%Y-%m-%d %H:%M:%S") if hasattr(value, "strftime") else str(value or "")

    try:
        available_columns = table_columns("CowrieLogs")

        select_fields = [
            select_column(available_columns, "LogID", "NULL"),
            select_column(available_columns, "EventTime", "NULL"),
            select_column(available_columns, "SrcIP", "''"),
            select_column(available_columns, "DestPort", "22"),
            select_column(available_columns, "CommandInput", "''"),
            select_column(available_columns, "RiskScore", "0"),
            select_column(available_columns, "RiskLevel", "'LOW'"),
            select_column(available_columns, "EventID", "''"),
            select_column(available_columns, "AttackType", "''"),
            select_column(available_columns, "SessionID", "''"),
            select_column(available_columns, "Country", "'Unknown'"),
            select_column(available_columns, "CountryCode", "''"),
            select_column(available_columns, "Region", "''"),
            select_column(available_columns, "City", "''"),
            select_column(available_columns, "Latitude", "NULL"),
            select_column(available_columns, "Longitude", "NULL"),
            select_column(available_columns, "GeoLabel", "''"),
        ]
        order_fields = []
        if "eventtime" in available_columns:
            order_fields.append("EventTime DESC")
        if "logid" in available_columns:
            order_fields.append("LogID DESC")
        order_clause = ", ".join(order_fields) or "1"

        cursor.execute(f"""
            SELECT TOP 20
                {", ".join(select_fields)}
            FROM dbo.CowrieLogs
            ORDER BY {order_clause}
        """)
        for row in cursor.fetchall():
            attack_type = row.AttackType or infer_attack_type(row.EventID, row.CommandInput, row.RiskLevel)
            city = row.City or ""
            country = row.Country or "Unknown"
            location = row.GeoLabel or ", ".join(part for part in [city, country] if part) or "Unknown"
            event_time = row.EventTime
            attacks.append({
                "_event_time": event_time,
                "log_id": f"cowrie-{row.LogID}" if row.LogID is not None else "",
                "timestamp": row_timestamp(event_time),
                "src_ip": normalize_ip(row.SrcIP) or (row.SrcIP or ""),
                "city": city or country,
                "country": country,
                "country_code": row.CountryCode or "",
                "region": row.Region or "",
                "location": location,
                "target_port": row.DestPort or 22,
                "dest_port": row.DestPort or 22,
                "attack_type": attack_type,
                "risk_score": row.RiskScore or 0,
                "risk_level": row.RiskLevel or "LOW",
                "eventid": row.EventID or "",
                "payload": row.CommandInput or row.EventID or "",
                "session_id": row.SessionID or "",
                "latitude": row.Latitude,
                "longitude": row.Longitude,
                "lat": row.Latitude,
                "lon": row.Longitude,
                "source": "SSH",
            })

        web_columns = table_columns("WebHoneypotLogs")
        if web_columns:
            web_select_fields = [
                select_column(web_columns, "LogID", "NULL"),
                select_column(web_columns, "EventTime", "NULL"),
                select_column(web_columns, "SrcIP", "''"),
                select_column(web_columns, "Method", "''"),
                select_column(web_columns, "Path", "''"),
                select_column(web_columns, "Payload", "''"),
                select_column(web_columns, "RiskScore", "0"),
                select_column(web_columns, "RiskLevel", "'LOW'"),
                select_column(web_columns, "AttackType", "''"),
                select_column(web_columns, "SessionID", "''"),
                select_column(web_columns, "Country", "'Unknown'"),
                select_column(web_columns, "CountryCode", "''"),
                select_column(web_columns, "Region", "''"),
                select_column(web_columns, "City", "''"),
                select_column(web_columns, "Latitude", "NULL"),
                select_column(web_columns, "Longitude", "NULL"),
                select_column(web_columns, "GeoLabel", "''"),
            ]
            web_order_fields = []
            if "eventtime" in web_columns:
                web_order_fields.append("EventTime DESC")
            if "logid" in web_columns:
                web_order_fields.append("LogID DESC")
            web_order_clause = ", ".join(web_order_fields) or "1"

            cursor.execute(f"""
                SELECT TOP 20
                    {", ".join(web_select_fields)}
                FROM dbo.WebHoneypotLogs
                ORDER BY {web_order_clause}
            """)
            for row in cursor.fetchall():
                city = row.City or ""
                country = row.Country or "Unknown"
                path = row.Path or ""
                method = row.Method or ""
                payload = row.Payload or path or method
                location = row.GeoLabel or ", ".join(part for part in [city, country] if part) or "Unknown"
                event_time = row.EventTime
                attacks.append({
                    "_event_time": event_time,
                    "log_id": f"web-{row.LogID}" if row.LogID is not None else "",
                    "timestamp": row_timestamp(event_time),
                    "src_ip": normalize_ip(row.SrcIP) or (row.SrcIP or ""),
                    "city": city or country,
                    "country": country,
                    "country_code": row.CountryCode or "",
                    "region": row.Region or "",
                    "location": location,
                    "target_port": 80,
                    "dest_port": 80,
                    "attack_type": row.AttackType or "Web Request",
                    "risk_score": row.RiskScore or 0,
                    "risk_level": row.RiskLevel or "LOW",
                    "eventid": path,
                    "payload": payload,
                    "session_id": row.SessionID or "",
                    "latitude": row.Latitude,
                    "longitude": row.Longitude,
                    "lat": row.Latitude,
                    "lon": row.Longitude,
                    "source": "WEB",
                })
    finally:
        cursor.close()
        conn.close()

    attacks.sort(
        key=lambda attack: (
            attack.get("_event_time") is not None,
            attack.get("_event_time") or datetime.min,
            attack.get("log_id") or "",
        ),
        reverse=True,
    )
    for attack in attacks:
        attack.pop("_event_time", None)

    return jsonify(attacks[:20])

@app.route("/geo")
def geo_view():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    data = build_geo_view_data(**filters)
    return render_template(
        "norse_map.html",
        page="geo",
        page_title="Geo View",
        page_subtitle="Geographic distribution of hostile activity across countries, regions, and cities.",
        **data
    )

@app.route("/auth")
def auth_abuse():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    data = build_auth_data(**filters)
    return render_template(
        "auth.html",
        page="auth",
        page_title="Auth Abuse",
        page_subtitle="Brute-force behavior, bait credential usage, and authentication targeting trends.",
        **data
    )

@app.route("/malware")
def malware_uploads():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    data = build_malware_data(**filters)
    return render_template(
        "malware.html",
        page="malware",
        page_title="Malware & Uploads",
        page_subtitle="Suspicious uploads, payload execution, and artifact-focused analyst triage.",
        **data
    )

@app.route("/sessions")
def sessions():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    data = build_sessions_data(**filters)
    return render_template(
        "sessions.html",
        page="sessions",
        page_title="Session Correlation",
        page_subtitle="Grouped web honeypot sessions showing attack chains, timing, and escalation patterns.",
        **data
    )

@app.route("/api/dashboard")
@app.route("/api/dashboard/overview")
def api_dashboard():
    ensure_cowrie_attack_type_exists()
    return jsonify(build_dashboard_data(**get_filters()))

def chart_detail_event_payload(event):
    return {
        "timestamp": event.get("timestamp", ""),
        "source": event.get("source", ""),
        "src_ip": event.get("src_ip", ""),
        "risk_level": event.get("level", "LOW"),
        "risk_score": event.get("score", 0),
        "attack_type": event.get("attack_type", "Unknown"),
        "owasp_top10": event.get("owasp_top10", ""),
        "eventid": event.get("eventid", ""),
        "method": event.get("method", ""),
        "payload": event.get("payload", ""),
        "session_id": event.get("session_id", ""),
        "country": event.get("country", ""),
        "yara_rule": event.get("yara_rule_name", ""),
        "vt_verdict": event.get("vt_verdict", ""),
    }

def event_matches_chart_detail(event, chart_type, value):
    selected = (value or "").strip()
    if not selected:
        return False
    if chart_type == "risk":
        return (event.get("level") or "").upper() == selected.upper()
    if chart_type == "attack_type":
        return (event.get("attack_type") or "") == selected
    if chart_type == "owasp":
        return (event.get("owasp_top10") or "") == selected
    if chart_type == "source":
        return (event.get("source") or "").upper() == selected.upper()
    if chart_type == "src_ip":
        return (event.get("src_ip") or "") == selected
    if chart_type == "timeline":
        timestamp = event.get("timestamp") or ""
        if len(timestamp) >= 19 and selected:
            label = timestamp[11:16] if len(selected) == 5 and ":" in selected else timestamp[:10]
            return label == selected
        return timestamp == selected
    return False

@app.route("/api/chart-details")
def api_chart_details():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    chart_type = (request.args.get("chart") or "").strip().lower()
    value = (request.args.get("value") or "").strip()
    allowed_charts = {"risk", "attack_type", "owasp", "source", "src_ip", "timeline"}
    if chart_type not in allowed_charts or not value:
        return jsonify({
            "status": "error",
            "message": "Choose a valid chart segment.",
            "events": [],
        }), 400

    events = fetch_all_logs(
        limit_each=400,
        time_range=filters.get("time_range", "7d"),
        source_filter=filters.get("source_filter", "ALL"),
        attack_type_filter=filters.get("attack_type_filter", "ALL"),
        risk_filter=filters.get("risk_filter", "ALL"),
        yara_filter=filters.get("yara_filter", "ALL"),
        vt_filter=filters.get("vt_filter", "ALL"),
        mime_filter=filters.get("mime_filter", "ALL"),
        upload_filter=filters.get("upload_filter", "ALL"),
    )
    matched_events = [
        chart_detail_event_payload(event)
        for event in events
        if event_matches_chart_detail(event, chart_type, value)
    ][:80]
    return jsonify({
        "status": "ok",
        "chart": chart_type,
        "value": value,
        "count": len(matched_events),
        "events": matched_events,
    })

@app.route("/api/live-monitor/events")
def api_live_monitor_events():
    ensure_cowrie_attack_type_exists()
    return jsonify(build_live_monitor_snapshot(**get_live_monitor_filters()))

@app.route("/api/attackers/storyline")
def api_attacker_storyline():
    ensure_cowrie_attack_type_exists()
    filters = get_filters()
    focus_ip = request.args.get("focus_ip", "").strip()
    include_benign = request.args.get("include_benign", "1").lower() in {"1", "true", "yes"}
    return jsonify(build_behavioral_profiling_data(focus_ip=focus_ip, include_benign=include_benign, **filters))

@app.route("/get_map_data")
def get_map_data():
    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT COLUMN_NAME
            FROM INFORMATION_SCHEMA.COLUMNS
            WHERE TABLE_SCHEMA = 'dbo'
              AND TABLE_NAME = 'CowrieLogs'
        """)
        available_columns = {str(row.COLUMN_NAME).lower(): str(row.COLUMN_NAME) for row in cursor.fetchall()}
        lat_column = available_columns.get("latitude") or available_columns.get("lat")
        lon_column = available_columns.get("longitude") or available_columns.get("long")
        country_column = available_columns.get("country")
        country_code_column = available_columns.get("countrycode")

        if not country_column and (not lat_column or not lon_column):
            return jsonify({
                "target": {"name": "Malaysia", "Lat": 3.1390, "Long": 101.6869},
                "attacks": [],
            })

        def select_column(column_name, fallback_sql, alias):
            real_column = available_columns.get(column_name.lower())
            if real_column:
                return f"{real_column} AS {alias}"
            return f"{fallback_sql} AS {alias}"

        order_fields = []
        if "eventtime" in available_columns:
            order_fields.append(f"{available_columns['eventtime']} DESC")
        if "logid" in available_columns:
            order_fields.append(f"{available_columns['logid']} DESC")
        order_clause = ", ".join(order_fields) or "1"
        aggregate_order_fields = []
        if "eventtime" in available_columns:
            aggregate_order_fields.append(f"MAX({available_columns['eventtime']}) DESC")
        if "logid" in available_columns:
            aggregate_order_fields.append(f"MAX({available_columns['logid']}) DESC")
        aggregate_order_clause = ", ".join(aggregate_order_fields) or "COUNT(*) DESC"
        cursor.execute(f"""
            SELECT
                MAX({select_column("LogID", "NULL", "LogID").split(" AS ")[0]}) AS LogID,
                MAX({select_column("EventTime", "NULL", "EventTime").split(" AS ")[0]}) AS EventTime,
                COUNT(*) AS EventCount,
                COUNT(DISTINCT {select_column("SrcIP", "''", "SrcIP").split(" AS ")[0]}) AS SourceCount,
                MAX({select_column("RiskScore", "0", "RiskScore").split(" AS ")[0]}) AS RiskScore,
                {select_column("Country", "'Unknown'", "Country")},
                {select_column("CountryCode", "''", "CountryCode")},
                MAX({lat_column or "NULL"}) AS Lat,
                MAX({lon_column or "NULL"}) AS [Long],
                MAX({select_column("GeoLabel", "''", "Location").split(" AS ")[0]}) AS Location
            FROM dbo.CowrieLogs
            GROUP BY
                {select_column("Country", "'Unknown'", "Country").split(" AS ")[0]},
                {select_column("CountryCode", "''", "CountryCode").split(" AS ")[0]}
            ORDER BY {aggregate_order_clause}
        """)
        columns = [column[0] for column in cursor.description]
        rows = [dict(zip(columns, row)) for row in cursor.fetchall()]
    finally:
        cursor.close()
        conn.close()

    attacks = []
    for row in rows:
        src_ip = f"{row.get('SourceCount') or 0} source IPs"
        static_geo = profile_to_geo(STATIC_IP_GEO[src_ip]) if src_ip in STATIC_IP_GEO else None
        country_geo = get_country_map_point(row.get("Country"), row.get("CountryCode"))
        map_geo = country_geo or static_geo
        raw_country = (row.get("Country") or "").strip()
        raw_country_code = (row.get("CountryCode") or "").strip()
        has_country = raw_country and raw_country not in {"Unknown", "Lab / Internal", "External"}
        lat = None
        lon = None
        try:
            lat_value = (map_geo or {}).get("latitude") if map_geo else row.get("Lat")
            lon_value = (map_geo or {}).get("longitude") if map_geo else row.get("Long")
            if lat_value is not None and lon_value is not None:
                lat = float(lat_value)
                lon = float(lon_value)
        except (TypeError, ValueError):
            lat = None
            lon = None
        if lat is not None and lon is not None and not (-90 <= lat <= 90 and -180 <= lon <= 180):
            continue
        if lat is None and lon is None and not has_country:
            continue
        event_time = row.get("EventTime")
        attacks.append({
            "LogID": row.get("LogID"),
            "EventTime": event_time.strftime("%Y-%m-%d %H:%M:%S") if hasattr(event_time, "strftime") else str(event_time or ""),
            "SrcIP": src_ip,
            "Lat": lat,
            "Long": lon,
            "RiskScore": row.get("RiskScore") or 0,
            "EventCount": row.get("EventCount") or 0,
            "SourceCount": row.get("SourceCount") or 0,
            "CountryCode": (map_geo or {}).get("country_code") or raw_country_code,
            "Country": (map_geo or {}).get("country") or row.get("Country") or "Unknown",
            "Location": (
                f"{(map_geo or {}).get('city')}, {(map_geo or {}).get('country')}"
                if map_geo else row.get("Location") or row.get("Country") or "Unknown"
            ),
        })

    return jsonify({
        "target": {"name": "Malaysia", "Lat": 3.1390, "Long": 101.6869},
        "attacks": attacks,
    })

@app.route("/api/cowrie/attack-coordinates")
def api_cowrie_attack_coordinates():
    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT TOP 100
                LogID, EventTime, SrcIP, Latitude, Longitude, Country, CountryCode,
                RiskLevel, RiskScore, AttackType, CommandInput, EventID, SessionID
            FROM dbo.CowrieLogs
            WHERE Latitude IS NOT NULL
              AND Longitude IS NOT NULL
            ORDER BY EventTime DESC, LogID DESC
        """)
        rows = cursor.fetchall()
    finally:
        cursor.close()
        conn.close()

    attacks = []
    for row in rows:
        try:
            lat = float(row.Latitude)
            lon = float(row.Longitude)
        except (TypeError, ValueError):
            continue
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            continue
        attacks.append({
            "log_id": row.LogID,
            "timestamp": row.EventTime.strftime("%Y-%m-%d %H:%M:%S") if row.EventTime else "",
            "src_ip": normalize_ip(row.SrcIP),
            "lat": lat,
            "lon": lon,
            "country": row.Country or "Unknown",
            "country_code": row.CountryCode or "",
            "risk_level": row.RiskLevel or "LOW",
            "risk_score": row.RiskScore or 0,
            "attack_type": row.AttackType or "Unknown",
            "payload": row.CommandInput or row.EventID or "",
            "eventid": row.EventID or "",
            "session_id": row.SessionID or "",
        })

    return jsonify({
        "target": {
            "name": "Kuala Lumpur, Malaysia",
            "lat": 3.1390,
            "lon": 101.6869,
        },
        "attacks": attacks,
    })

if __name__ == "__main__":
    app.run(
        host=os.getenv("SOC_DASHBOARD_HOST", "0.0.0.0"),
        port=int(os.getenv("SOC_DASHBOARD_PORT", "5002")),
        debug=env_flag("SOC_DASHBOARD_DEBUG", "0"),
    )
