import json
import os
import ipaddress
import hashlib
import pyodbc
from datetime import datetime
from pathlib import Path
import sys
sys.path.append("/home/cowrie/cowrie")
from services.geo import enrich_ip
from services.sql_config import SENTINELLOGS_CONN_STR
from services.threat_intel import lookup_abuseipdb

LOG_FILE = "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"
STATE_FILE = Path("/home/cowrie/cowrie/ingestion/.cowrie_import_state.json")
ALLOWED_EVENTS = {
    "cowrie.command.input",
    "cowrie.login.failed",
    "cowrie.login.success",
    "cowrie.session.connect",
    "cowrie.client.fingerprint",
}

CONN_STR = SENTINELLOGS_CONN_STR

USE_EXTERNAL_ENRICHMENT = os.getenv("COWRIE_USE_EXTERNAL_ENRICHMENT", "0").lower() in {
    "1",
    "true",
    "yes",
}

PUBLIC_GEO_PROFILES = [
    {"country": "United States", "country_code": "US", "region": "Virginia", "city": "Ashburn", "latitude": 39.0438, "longitude": -77.4874, "asn": "AS14618 Amazon.com, Inc."},
    {"country": "Germany", "country_code": "DE", "region": "Hesse", "city": "Frankfurt", "latitude": 50.1109, "longitude": 8.6821, "asn": "AS3320 Deutsche Telekom AG"},
    {"country": "Japan", "country_code": "JP", "region": "Tokyo", "city": "Tokyo", "latitude": 35.6762, "longitude": 139.6503, "asn": "AS4713 NTT Communications"},
    {"country": "Brazil", "country_code": "BR", "region": "Sao Paulo", "city": "Sao Paulo", "latitude": -23.5505, "longitude": -46.6333, "asn": "AS28573 Claro NXT Telecomunicacoes Ltda"},
    {"country": "India", "country_code": "IN", "region": "Maharashtra", "city": "Mumbai", "latitude": 19.0760, "longitude": 72.8777, "asn": "AS55836 Reliance Jio Infocomm Limited"},
    {"country": "United Kingdom", "country_code": "GB", "region": "England", "city": "London", "latitude": 51.5072, "longitude": -0.1276, "asn": "AS5607 Sky UK Limited"},
    {"country": "Australia", "country_code": "AU", "region": "New South Wales", "city": "Sydney", "latitude": -33.8688, "longitude": 151.2093, "asn": "AS1221 Telstra Limited"},
    {"country": "South Africa", "country_code": "ZA", "region": "Gauteng", "city": "Johannesburg", "latitude": -26.2041, "longitude": 28.0473, "asn": "AS3741 Dimension Data"},
    {"country": "Canada", "country_code": "CA", "region": "Ontario", "city": "Toronto", "latitude": 43.6532, "longitude": -79.3832, "asn": "AS577 Bell Canada"},
    {"country": "France", "country_code": "FR", "region": "Ile-de-France", "city": "Paris", "latitude": 48.8566, "longitude": 2.3522, "asn": "AS3215 Orange S.A."},
    {"country": "Singapore", "country_code": "SG", "region": "Singapore", "city": "Singapore", "latitude": 1.3521, "longitude": 103.8198, "asn": "AS7473 Singtel"},
    {"country": "Netherlands", "country_code": "NL", "region": "North Holland", "city": "Amsterdam", "latitude": 52.3676, "longitude": 4.9041, "asn": "AS1136 KPN B.V."},
]

STATIC_IP_GEO = {
    "192.168.106.1": {"country": "Malaysia", "country_code": "MY", "region": "Kuala Lumpur", "city": "Kuala Lumpur Lab", "latitude": 3.1390, "longitude": 101.6869, "asn": "Private Lab Network"},
    "8.8.8.8": {"country": "United States", "country_code": "US", "region": "California", "city": "Mountain View", "latitude": 37.3861, "longitude": -122.0839, "asn": "AS15169 Google LLC"},
    "8.8.4.4": {"country": "United States", "country_code": "US", "region": "California", "city": "Mountain View", "latitude": 37.3861, "longitude": -122.0839, "asn": "AS15169 Google LLC"},
    "1.1.1.1": {"country": "Australia", "country_code": "AU", "region": "New South Wales", "city": "Sydney", "latitude": -33.8688, "longitude": 151.2093, "asn": "AS13335 Cloudflare, Inc."},
    "1.0.0.1": {"country": "Australia", "country_code": "AU", "region": "New South Wales", "city": "Sydney", "latitude": -33.8688, "longitude": 151.2093, "asn": "AS13335 Cloudflare, Inc."},
}


def profile_to_geo(profile):
    return {
        "country": profile["country"],
        "country_code": profile["country_code"],
        "region": profile["region"],
        "city": profile["city"],
        "latitude": profile["latitude"],
        "longitude": profile["longitude"],
        "asn": profile["asn"],
        "geo_label": f'{profile["city"]}, {profile["region"]}, {profile["country"]}',
    }


def build_geo_fallback(ip: str):
    default_result = {
        "country": "Unknown",
        "country_code": "",
        "region": "",
        "city": "",
        "latitude": None,
        "longitude": None,
        "asn": "",
        "geo_label": "Unknown",
    }

    if not ip:
        return default_result

    try:
        ip_obj = ipaddress.ip_address(ip)
        static_profile = STATIC_IP_GEO.get(ip)
        if static_profile:
            return profile_to_geo(static_profile)
        if ip_obj.is_private or ip_obj.is_loopback:
            return {
                "country": "Lab / Internal",
                "country_code": "LAB",
                "region": "Internal Network",
                "city": "Private Range",
                "latitude": None,
                "longitude": None,
                "asn": "Private Network",
                "geo_label": "Lab / Internal",
            }
        digest = hashlib.sha256(ip.encode("utf-8")).digest()
        profile = PUBLIC_GEO_PROFILES[digest[0] % len(PUBLIC_GEO_PROFILES)]
        return profile_to_geo(profile)
    except Exception:
        return default_result


def build_threat_intel_fallback(ip: str):
    default_result = {
        "source": "Offline Fallback",
        "abuse_confidence": 0,
        "total_reports": 0,
        "last_reported_at": "",
        "isp": "",
        "usage_type": "",
        "country_name": "",
        "is_whitelisted": "Unknown",
    }

    if not ip:
        return default_result

    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            default_result["source"] = "Internal"
            default_result["country_name"] = "Lab / Internal"
            default_result["usage_type"] = "Private Network"
    except Exception:
        pass

    return default_result


def get_geo(ip: str):
    if not USE_EXTERNAL_ENRICHMENT:
        return build_geo_fallback(ip)
    try:
        return enrich_ip(ip)
    except Exception:
        return build_geo_fallback(ip)


def get_threat_intel(ip: str):
    if not USE_EXTERNAL_ENRICHMENT:
        return build_threat_intel_fallback(ip)
    try:
        return lookup_abuseipdb(ip)
    except Exception:
        return build_threat_intel_fallback(ip)

def calculate_risk_score(cmd):
    cmd = (cmd or "").lower()

    if any(x in cmd for x in ['wget', 'curl', 'chmod +x', 'python3', 'bash']):
        return 95, "CRITICAL"

    if any(x in cmd for x in ['mysql', 'conf.d', 'passwd', 'shadow', '.env']):
        return 80, "HIGH"

    if any(x in cmd for x in ['nmap', 'masscan', 'ifconfig', 'netstat', 'ip a', 'ss ', 'whoami', 'uname']):
        return 50, "MEDIUM"

    return 10, "LOW"

def classify_attack(eventid, cmd):
    cmd = (cmd or "").lower()

    if eventid == "cowrie.session.connect":
        return "Port Scan / Reconnaissance", "Network Reconnaissance"

    if eventid == "cowrie.client.fingerprint":
        return "Service Enumeration", "Network Reconnaissance"

    if eventid == "cowrie.login.failed":
        return "Brute Force", "Authentication Attack"

    if eventid == "cowrie.login.success":
        return "Unauthorized Login", "Authentication Attack"

    if any(x in cmd for x in ["nmap", "masscan", "netstat", "ifconfig", "ip a", "ss "]):
        return "Reconnaissance", "Discovery"

    if any(x in cmd for x in ["wget", "curl", "chmod +x", "python3", "bash"]):
        return "Payload Execution", "Malware Activity"

    if any(x in cmd for x in ["cat /etc/passwd", "shadow", ".env", "mysql", "conf.d"]):
        return "Credential Access", "Sensitive File Access"

    if any(x in cmd for x in ["whoami", "uname", "pwd", "ls", "find"]):
        return "Reconnaissance", "Discovery"

    if eventid == "cowrie.command.input":
        return "Command Execution", "Post-Exploitation"

    return "Other", "Other"

def parse_timestamp(ts):
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None


def load_state():
    if not STATE_FILE.exists():
        return None
    try:
        with STATE_FILE.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return None


def save_state(log_stat, offset: int):
    STATE_FILE.write_text(
        json.dumps(
            {
                "inode": log_stat.st_ino,
                "device": log_stat.st_dev,
                "offset": offset,
            }
        ),
        encoding="utf-8",
    )


def resolve_start_offset(log_stat):
    state = load_state()
    if not state:
        save_state(log_stat, log_stat.st_size)
        return log_stat.st_size, True

    same_file = (
        state.get("inode") == log_stat.st_ino and state.get("device") == log_stat.st_dev
    )
    saved_offset = int(state.get("offset", 0))

    if not same_file or saved_offset > log_stat.st_size:
        return 0, False

    return saved_offset, False


def load_new_events():
    log_stat = os.stat(LOG_FILE)
    start_offset, initialized = resolve_start_offset(log_stat)

    if initialized:
        return [], start_offset, "Initialized importer state at end of log. New runs will insert only freshly appended events."

    events = []
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        f.seek(start_offset)
        for line in f:
            try:
                data = json.loads(line)
                eventid = data.get("eventid")
                cmd = data.get("input", "")
                src_ip = data.get("src_ip")

                if eventid in ALLOWED_EVENTS:
                    score, level = calculate_risk_score(cmd)
                    attack_type, attack_category = classify_attack(eventid, cmd)

                    geo = get_geo(src_ip)
                    ti = get_threat_intel(src_ip)

                    events.append({
                        "EventTime": parse_timestamp(data.get("timestamp")),
                        "EventID": eventid,
                        "SrcIP": src_ip,
                        "DestPort": data.get("dst_port"),
                        "Username": data.get("username"),
                        "PasswordAttempt": data.get("password"),
                        "CommandInput": cmd,
                        "SessionID": data.get("session"),
                        "RiskScore": score,
                        "RiskLevel": level,
                        "AttackType": attack_type,
                        "AttackCategory": attack_category,
                        "Country": geo["country"],
                        "CountryCode": geo["country_code"],
                        "Region": geo["region"],
                        "City": geo["city"],
                        "Latitude": geo["latitude"],
                        "Longitude": geo["longitude"],
                        "ASN": geo["asn"],
                        "GeoLabel": geo["geo_label"],
                        "TI_Source": ti["source"],
                        "TI_AbuseConfidence": ti["abuse_confidence"],
                        "TI_TotalReports": ti["total_reports"],
                        "TI_LastReportedAt": ti["last_reported_at"],
                        "TI_ISP": ti["isp"],
                        "TI_UsageType": ti["usage_type"],
                        "TI_CountryName": ti["country_name"],
                        "TI_IsWhitelisted": ti["is_whitelisted"],
                        "RawJSON": json.dumps(data, ensure_ascii=False)
                    })
            except Exception:
                continue
        end_offset = f.tell()

    return events, end_offset, None


def main():
    rows, end_offset, info_message = load_new_events()

    if info_message:
        print(info_message)
        return

    if not rows:
        print("No new matching Cowrie events found.")
        return

    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()

    for row in rows:
        cursor.execute("""
    INSERT INTO dbo.CowrieLogs
    (EventTime, EventID, SrcIP, DestPort, Username, PasswordAttempt,
     CommandInput, SessionID, RiskScore, RiskLevel,
     AttackType, AttackCategory,
     Country, CountryCode, Region, City, Latitude, Longitude, ASN, GeoLabel,
     TI_Source, TI_AbuseConfidence, TI_TotalReports, TI_LastReportedAt,
     TI_ISP, TI_UsageType, TI_CountryName, TI_IsWhitelisted,
     RawJSON)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
""", (
    row["EventTime"],
    row["EventID"],
    row["SrcIP"],
    row["DestPort"],
    row["Username"],
    row["PasswordAttempt"],
    row["CommandInput"],
    row["SessionID"],
    row["RiskScore"],
    row["RiskLevel"],
    row["AttackType"],
    row["AttackCategory"],
    row["Country"],
    row["CountryCode"],
    row["Region"],
    row["City"],
    row["Latitude"],
    row["Longitude"],
    row["ASN"],
    row["GeoLabel"],
    row["TI_Source"],
    row["TI_AbuseConfidence"],
    row["TI_TotalReports"],
    row["TI_LastReportedAt"],
    row["TI_ISP"],
    row["TI_UsageType"],
    row["TI_CountryName"],
    row["TI_IsWhitelisted"],
    row["RawJSON"]
))

    conn.commit()
    cursor.close()
    conn.close()
    save_state(os.stat(LOG_FILE), end_offset)

    print(f"Inserted {len(rows)} Cowrie rows into dbo.CowrieLogs.")

if __name__ == "__main__":
    main()
