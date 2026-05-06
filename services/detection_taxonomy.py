def map_owasp_top10(
    attack_type: str = "",
    path: str = "",
    method: str = "",
    payload: str = "",
    login_success=None,
    source: str = "",
    eventid: str = "",
):
    attack_type = (attack_type or "").strip()
    attack_type_lower = attack_type.lower()
    path = (path or "").lower()
    method = (method or "").upper()
    payload = (payload or "").lower()
    source = (source or "").upper()
    eventid = (eventid or "").lower()

    attack_type_map = {
        "SQL Injection": ("A03:2021", "Injection"),
        "Cross-Site Scripting": ("A03:2021", "Injection"),
        "Command Injection": ("A03:2021", "Injection"),
        "Payload Execution": ("A03:2021", "Injection"),
        "Malicious Command Execution": ("A03:2021", "Injection"),
        "Path Traversal": ("A01:2021", "Broken Access Control"),
        "Brute Force": ("A07:2021", "Identification and Authentication Failures"),
        "Credential Stuffing": ("A07:2021", "Identification and Authentication Failures"),
        "Credential Access": ("A07:2021", "Identification and Authentication Failures"),
        "Unauthorized Login": ("A07:2021", "Identification and Authentication Failures"),
        "Scanner Probe": ("A05:2021", "Security Misconfiguration"),
        "Malicious File Upload": ("A05:2021", "Security Misconfiguration"),
        "Reconnaissance": ("A05:2021", "Security Misconfiguration"),
        "Port Scan / Reconnaissance": ("A05:2021", "Security Misconfiguration"),
        "Service Enumeration": ("A05:2021", "Security Misconfiguration"),
    }

    if attack_type in attack_type_map:
        owasp_id, owasp_name = attack_type_map[attack_type]
        return {
            "id": owasp_id,
            "name": owasp_name,
            "label": f"{owasp_id} - {owasp_name}",
        }

    if eventid in {"cowrie.login.failed", "cowrie.login.success"}:
        return {
            "id": "A07:2021",
            "name": "Identification and Authentication Failures",
            "label": "A07:2021 - Identification and Authentication Failures",
        }

    if any(marker in path or marker in eventid or marker in payload for marker in ["/.env", "/config.php", "/backup.zip", "/phpmyadmin"]):
        return {
            "id": "A05:2021",
            "name": "Security Misconfiguration",
            "label": "A05:2021 - Security Misconfiguration",
        }

    if method == "GET" and "/admin" in path and login_success is not True:
        return {
            "id": "A01:2021",
            "name": "Broken Access Control",
            "label": "A01:2021 - Broken Access Control",
        }

    if source == "WEB" and "password" in payload:
        return {
            "id": "A07:2021",
            "name": "Identification and Authentication Failures",
            "label": "A07:2021 - Identification and Authentication Failures",
        }

    return {
        "id": "N/A",
        "name": "No OWASP Mapping",
        "label": "N/A - No Direct Mapping",
    }
