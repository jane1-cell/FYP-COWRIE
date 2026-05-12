import ipaddress
import os
import requests

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
VIRUSTOTAL_API_KEY = os.getenv("VT_API_KEY", "YOUR_VIRUSTOTAL_API_KEY")

def lookup_abuseipdb(ip: str):
    default_result = {
        "source": "AbuseIPDB",
        "abuse_confidence": 0,
        "total_reports": 0,
        "last_reported_at": "",
        "isp": "",
        "usage_type": "",
        "country_name": "",
        "is_whitelisted": "Unknown",
        "lookup_status": "not_queried",
        "error": "",
    }

    if not ip:
        return default_result

    if not ABUSEIPDB_API_KEY:
        default_result["lookup_status"] = "disabled_no_api_key"
        default_result["error"] = "ABUSEIPDB_API_KEY is not configured."
        return default_result

    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            default_result["source"] = "Internal"
            default_result["country_name"] = "Lab / Internal"
            default_result["usage_type"] = "Private Network"
            default_result["lookup_status"] = "internal"
            return default_result
    except Exception:
        return default_result

    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {
            "Accept": "application/json",
            "Key": ABUSEIPDB_API_KEY
        }
        params = {
            "ipAddress": ip,
            "maxAgeInDays": 90,
            "verbose": ""
        }

        response = requests.get(url, headers=headers, params=params, timeout=8)
        if response.status_code == 401:
            default_result["lookup_status"] = "unauthorized"
            default_result["error"] = "AbuseIPDB rejected the configured API key."
            return default_result
        if response.status_code == 429:
            default_result["lookup_status"] = "rate_limited"
            default_result["error"] = "AbuseIPDB rate limit reached."
            return default_result
        response.raise_for_status()
        data = response.json().get("data", {})

        return {
            "source": "AbuseIPDB",
            "abuse_confidence": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "last_reported_at": data.get("lastReportedAt", ""),
            "isp": data.get("isp", ""),
            "usage_type": data.get("usageType", ""),
            "country_name": data.get("countryName", ""),
            "is_whitelisted": str(data.get("isWhitelisted", "Unknown")),
            "lookup_status": "ok",
            "error": "",
        }
    except Exception as exc:
        default_result["lookup_status"] = "error"
        default_result["error"] = str(exc)[:300]
        return default_result
