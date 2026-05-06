import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

import pyodbc


CONN_STR = (
    "DRIVER={ODBC Driver 17 for SQL Server};"
    "SERVER=192.168.220.1,1433;"
    "DATABASE=SentinelLogs;"
    "UID=Cowrie;"
    "PWD=Cowrie123!;"
    "TrustServerCertificate=yes;"
)

AUTH_ENDPOINTS = {"/login", "/admin", "/admin/login"}
COMMON_DICTIONARY_USERNAMES = {"root", "admin", "user"}
FAILED_LOGIN_THRESHOLD = 10
FAILED_LOGIN_WINDOW_SECONDS = 60
AUTH_FAILURE_ENDPOINT_THRESHOLD = 20
AUTH_FAILURE_ENDPOINT_WINDOW_SECONDS = 120
CREDENTIAL_STUFFING_USERNAME_THRESHOLD = 5
CREDENTIAL_STUFFING_WINDOW_SECONDS = 300
MALICIOUS_EXTENSIONS = {".php", ".php5", ".phtml", ".jsp", ".aspx", ".exe", ".sh", ".bat", ".py"}
MALICIOUS_FILENAMES = ("shell", "cmd", "backdoor", "payload", "webshell")

SQLI_REGEXES = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in [
        r"\bunion\b.*\bselect\b",
        r"\bselect\b",
        r"\bupdate\b",
        r"\bdrop\b",
        r"or\s+1=1",
        r"'?\s*or\s*'1'='1",
        r"\bsleep\s*\(",
        r"--",
        r"(%27)|(')|(%23)|(#)",
        r";\s*drop\s+table",
        r"\bxp_cmdshell\b",
        r"\binformation_schema\b",
    ]
]

XSS_REGEXES = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in [
        r"<script.*?>",
        r"<img.*?>",
        r"alert\s*\(",
        r"javascript:",
        r"onerror\s*=",
        r"onload\s*=",
        r"<svg.*?>",
    ]
]

TRAVERSAL_REGEXES = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in [
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e%2f",
        r"%2e%2e\\",
        r"/etc/passwd",
        r"c:\\windows\\",
        r"php://filter",
    ]
]

COMMAND_INJECTION_REGEXES = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in [
        r";\s*whoami",
        r"&\s*dir\b",
        r"\|\s*cat\s+/etc/passwd",
        r"\$\(id\)",
        r"\bcurl\b",
        r"\bwget\b",
        r";",
        r"&&",
        r"\|\|",
        r"`",
        r"\$\(",
        r"\b(cat|whoami|id|uname|ls|pwd|curl|wget|bash|sh|nc|dir)\b",
    ]
]

SSH_RECON_REGEXES = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in [r"\bwhoami\b", r"\buname\b", r"\bifconfig\b", r"\bnetstat\b", r"\bls\b", r"\bfind\b", r"\bpwd\b"]
]

SSH_CREDENTIAL_REGEXES = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in [r"cat\s+/etc/passwd", r"shadow", r"\.env", r"mysql", r"conf\.d"]
]

SSH_PAYLOAD_REGEXES = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in [r"\bwget\b", r"\bcurl\b", r"chmod\s+\+x", r"\bpython3?\b", r"\bbash\b"]
]

STAGE_BY_ATTACK_TYPE = {
    "Network Traffic": "",
    "Normal Interaction": "",
    "Scanner Probe": "Recon",
    "Reconnaissance": "Recon",
    "SQL Injection": "Intrusion",
    "Cross-Site Scripting": "Intrusion",
    "Path Traversal": "Intrusion",
    "Brute Force": "Access",
    "Credential Stuffing": "Access",
    "Unauthorized Login": "Access",
    "Malicious File Upload": "Payload",
    "Payload Execution": "Payload",
    "Command Injection": "Actions",
    "Command Execution": "Actions",
    "Malicious Command Execution": "Actions",
    "Credential Access": "Actions",
    "Abnormal Traffic": "Actions",
    "DDoS / Traffic Flood": "Actions",
    "Other": "Unknown",
}


def parse_event_time(value):
    if isinstance(value, datetime):
        return value
    if not value:
        return None

    text = str(value).strip()
    if not text:
        return None

    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue

    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def classify_risk_level(score: int) -> str:
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def stage_for_attack_type(attack_type: str) -> str:
    return STAGE_BY_ATTACK_TYPE.get(attack_type or "", "Unknown")


def matches_any(regexes, value: str) -> bool:
    value = value or ""
    return any(regex.search(value) for regex in regexes)

def detect_sqli(corpus: str) -> bool:
    corpus = corpus or ""
    keyword_hit = any(regex.search(corpus) for regex in SQLI_REGEXES if regex.pattern not in {r"(%27)|(')|(%23)|(#)", r"--"})
    meta_hit = bool(re.search(r"(?i)(%27)|(')|(%23)|(#)|--", corpus))
    sql_term_hit = bool(re.search(r"(?i)\b(select|union|update|drop|sleep|or)\b", corpus))
    return keyword_hit or (meta_hit and sql_term_hit)


def detect_command_injection(corpus: str) -> bool:
    corpus = corpus or ""
    if re.search(r"(?i)(;\s*whoami|&\s*dir\b|\|\s*cat\s+/etc/passwd|\$\(id\))", corpus):
        return True
    return bool(
        re.search(
            r"(?i)(?:;|&&|\|\||\||`|\$\()\s*(cat|whoami|id|uname|ls|pwd|curl|wget|bash|sh|nc|dir)\b",
            corpus,
        )
    )


def is_auth_endpoint(path: str) -> bool:
    path = (path or "").strip().lower()
    return path in AUTH_ENDPOINTS or path.startswith("/admin")


def apply_common_username_risk(score: int, username: str) -> int:
    username = (username or "").strip().lower()
    if username in COMMON_DICTIONARY_USERNAMES:
        return min(100, max(score, 15) + 10)
    return score


def detect_web_attack_type(payload: str, path: str, query_string: str, upload_filename: str = "") -> tuple[str, int]:
    corpus = " ".join([payload or "", path or "", query_string or "", upload_filename or ""])
    lower_filename = (upload_filename or "").lower()

    if detect_command_injection(corpus):
        return "Command Injection", 92
    if detect_sqli(corpus):
        return "SQL Injection", 85
    if matches_any(XSS_REGEXES, corpus):
        return "Cross-Site Scripting", 80
    if matches_any(TRAVERSAL_REGEXES, corpus):
        return "Path Traversal", 90
    ext = ""
    if "." in lower_filename:
        ext = lower_filename[lower_filename.rfind(".") :]
    if ext in MALICIOUS_EXTENSIONS or any(token in lower_filename for token in MALICIOUS_FILENAMES):
        return "Malicious File Upload", 95
    return "Normal Interaction", 10


def classify_web_rows(rows):
    grouped = defaultdict(list)
    for row in rows:
        grouped[(row["src_ip"] or "").strip()].append(row)

    updates = []
    for src_ip, items in grouped.items():
        ordered = sorted(items, key=lambda item: item["event_time"] or datetime.min)
        failed_auth_60 = deque()
        failed_auth_120 = deque()
        failed_auth_300 = deque()

        for row in ordered:
            event_time = row["event_time"] or datetime.min
            path = row["path"] or ""
            method = (row["method"] or "").upper()
            response_code = int(row["response_code"] or 0)
            username = row["username"] or ""
            payload = row["payload"] or ""
            query_string = row["query_string"] or ""
            upload_filename = ""
            if "filename=" in payload:
                upload_filename = payload.split("filename=", 1)[1].strip().strip('"').strip("'")

            while failed_auth_60 and event_time - failed_auth_60[0]["time"] > timedelta(seconds=FAILED_LOGIN_WINDOW_SECONDS):
                failed_auth_60.popleft()
            while failed_auth_120 and event_time - failed_auth_120[0]["time"] > timedelta(seconds=AUTH_FAILURE_ENDPOINT_WINDOW_SECONDS):
                failed_auth_120.popleft()
            while failed_auth_300 and event_time - failed_auth_300[0]["time"] > timedelta(seconds=CREDENTIAL_STUFFING_WINDOW_SECONDS):
                failed_auth_300.popleft()

            is_failed_auth = method == "POST" and is_auth_endpoint(path) and response_code in {401, 403}
            is_success_auth = method == "POST" and is_auth_endpoint(path) and response_code in {302}

            if is_failed_auth:
                entry = {"time": event_time, "username": username}
                failed_auth_60.append(entry)
                failed_auth_120.append(entry)
                failed_auth_300.append(entry)

            attack_type, risk_score = detect_web_attack_type(payload, path, query_string, upload_filename)

            if is_success_auth:
                attack_type = "Unauthorized Login"
                risk_score = 95
                failed_auth_60.clear()
                failed_auth_120.clear()
                failed_auth_300.clear()
            elif is_failed_auth:
                distinct_usernames = {entry["username"].strip().lower() for entry in failed_auth_300 if entry["username"]}
                auth_failures_60 = len(failed_auth_60)
                auth_failures_120 = len(failed_auth_120)

                if len(distinct_usernames) > CREDENTIAL_STUFFING_USERNAME_THRESHOLD:
                    attack_type = "Credential Stuffing"
                    risk_score = 72
                elif auth_failures_60 > FAILED_LOGIN_THRESHOLD or auth_failures_120 > AUTH_FAILURE_ENDPOINT_THRESHOLD:
                    attack_type = "Brute Force"
                    risk_score = 60
                elif attack_type == "Normal Interaction":
                    risk_score = 10

                risk_score = apply_common_username_risk(risk_score, username)

            stage = stage_for_attack_type(attack_type)
            risk_level = classify_risk_level(risk_score)
            updates.append(
                {
                    "log_id": row["log_id"],
                    "attack_type": attack_type,
                    "stage": stage,
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                }
            )
    return updates


def infer_ssh_attack_type(eventid: str, command_input: str, prior_failed_auth_count: int) -> tuple[str, int]:
    eventid = eventid or ""
    command_input = command_input or ""

    if eventid == "cowrie.login.success":
        return "Unauthorized Login", 95
    if eventid == "cowrie.login.failed":
        if prior_failed_auth_count > FAILED_LOGIN_THRESHOLD:
            return "Brute Force", 60
        return "Normal Interaction", 10
    if matches_any(SSH_PAYLOAD_REGEXES, command_input):
        return "Payload Execution", 88
    if matches_any(SSH_CREDENTIAL_REGEXES, command_input):
        return "Credential Access", 82
    if matches_any(SSH_RECON_REGEXES, command_input):
        return "Reconnaissance", 45
    return "Other", 20


def classify_cowrie_rows(rows):
    grouped = defaultdict(list)
    for row in rows:
        grouped[(row["src_ip"] or "").strip()].append(row)

    updates = []
    for src_ip, items in grouped.items():
        ordered = sorted(items, key=lambda item: item["event_time"] or datetime.min)
        failed_auth_60 = deque()

        for row in ordered:
            event_time = row["event_time"] or datetime.min
            while failed_auth_60 and event_time - failed_auth_60[0] > timedelta(seconds=FAILED_LOGIN_WINDOW_SECONDS):
                failed_auth_60.popleft()

            if (row["eventid"] or "") == "cowrie.login.failed":
                failed_auth_60.append(event_time)

            attack_type, risk_score = infer_ssh_attack_type(
                eventid=row["eventid"],
                command_input=row["command_input"],
                prior_failed_auth_count=len(failed_auth_60),
            )
            stage = stage_for_attack_type(attack_type)
            risk_level = classify_risk_level(risk_score)
            updates.append(
                {
                    "log_id": row["log_id"],
                    "attack_type": attack_type,
                    "stage": stage,
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                }
            )
    return updates


def ensure_stage_columns(cursor):
    cursor.execute(
        """
        IF COL_LENGTH('dbo.WebHoneypotLogs', 'Stage') IS NULL
            ALTER TABLE dbo.WebHoneypotLogs ADD Stage VARCHAR(64) NULL
        """
    )
    cursor.execute(
        """
        IF COL_LENGTH('dbo.CowrieLogs', 'Stage') IS NULL
            ALTER TABLE dbo.CowrieLogs ADD Stage VARCHAR(64) NULL
        """
    )


def fetch_web_rows(cursor):
    cursor.execute(
        """
        SELECT
            LogID, EventTime, SrcIP, Method, Path, QueryString, Payload,
            UsernameAttempt, ResponseCode, AttackType, Stage, RiskScore, RiskLevel
        FROM dbo.WebHoneypotLogs
        ORDER BY EventTime ASC, LogID ASC
        """
    )
    rows = []
    for row in cursor.fetchall():
        rows.append(
            {
                "log_id": row.LogID,
                "event_time": parse_event_time(row.EventTime),
                "src_ip": str(row.SrcIP).strip() if row.SrcIP else "",
                "method": row.Method or "",
                "path": row.Path or "",
                "query_string": row.QueryString or "",
                "payload": row.Payload or "",
                "username": row.UsernameAttempt or "",
                "response_code": row.ResponseCode or 0,
                "attack_type": row.AttackType or "",
                "stage": row.Stage or "",
                "risk_score": row.RiskScore or 0,
                "risk_level": row.RiskLevel or "",
            }
        )
    return rows


def fetch_cowrie_rows(cursor):
    cursor.execute(
        """
        SELECT
            LogID, EventTime, SrcIP, EventID, CommandInput, AttackType, Stage, RiskScore, RiskLevel
        FROM dbo.CowrieLogs
        ORDER BY EventTime ASC, LogID ASC
        """
    )
    rows = []
    for row in cursor.fetchall():
        rows.append(
            {
                "log_id": row.LogID,
                "event_time": parse_event_time(row.EventTime),
                "src_ip": str(row.SrcIP).strip() if row.SrcIP else "",
                "eventid": row.EventID or "",
                "command_input": row.CommandInput or "",
                "attack_type": row.AttackType or "",
                "stage": row.Stage or "",
                "risk_score": row.RiskScore or 0,
                "risk_level": row.RiskLevel or "",
            }
        )
    return rows


def apply_web_updates(cursor, updates):
    for update in updates:
        cursor.execute(
            """
            UPDATE dbo.WebHoneypotLogs
            SET AttackType = ?, Stage = ?, RiskScore = ?, RiskLevel = ?
            WHERE LogID = ?
            """,
            (
                update["attack_type"],
                update["stage"],
                update["risk_score"],
                update["risk_level"],
                update["log_id"],
            ),
        )


def apply_cowrie_updates(cursor, updates):
    for update in updates:
        cursor.execute(
            """
            UPDATE dbo.CowrieLogs
            SET AttackType = ?, Stage = ?, RiskScore = ?, RiskLevel = ?
            WHERE LogID = ?
            """,
            (
                update["attack_type"],
                update["stage"],
                update["risk_score"],
                update["risk_level"],
                update["log_id"],
            ),
        )


def run_detection_engine():
    conn = pyodbc.connect(CONN_STR)
    cursor = conn.cursor()
    try:
        ensure_stage_columns(cursor)
        web_rows = fetch_web_rows(cursor)
        cowrie_rows = fetch_cowrie_rows(cursor)

        web_updates = classify_web_rows(web_rows)
        cowrie_updates = classify_cowrie_rows(cowrie_rows)

        apply_web_updates(cursor, web_updates)
        apply_cowrie_updates(cursor, cowrie_updates)
        conn.commit()
        print(f"Updated {len(web_updates)} web rows and {len(cowrie_updates)} cowrie rows.")
    finally:
        cursor.close()
        conn.close()


if __name__ == "__main__":
    run_detection_engine()
