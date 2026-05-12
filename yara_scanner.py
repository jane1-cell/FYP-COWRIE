import hashlib
import os
from datetime import datetime
from pathlib import Path
from typing import Any

import pyodbc

try:
    import yara
except ImportError:  # pragma: no cover - dependency may not be installed in every environment
    yara = None


RULES_DIR = Path("/home/cowrie/cowrie/yara_rules")
_RULES_CACHE = None
_RULES_SIGNATURE = None

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
    "VERY_CRITICAL": 5,
}


def compute_sha256(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(8192)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _current_rules_signature() -> tuple[Any, ...]:
    files = sorted(
        path for path in RULES_DIR.glob("*")
        if path.suffix.lower() in {".yar", ".yara"} and path.is_file()
    )
    return tuple((str(path), path.stat().st_mtime_ns) for path in files)


def _infer_severity(match) -> str:
    severity = str(match.meta.get("severity", "")).strip().upper()
    if severity in SEVERITY_RANK:
        return severity

    tags = {str(tag).lower() for tag in getattr(match, "tags", [])}
    rule_name = str(getattr(match, "rule", "")).lower()
    corpus = " ".join([rule_name, " ".join(sorted(tags))])

    if "webshell" in corpus or "reverse" in corpus:
        return "CRITICAL"
    if "powershell" in corpus or "cmdexec" in corpus or "command" in corpus:
        return "CRITICAL"
    if "downloader" in corpus or "base64" in corpus:
        return "HIGH"
    return "HIGH"


def load_yara_rules():
    global _RULES_CACHE, _RULES_SIGNATURE

    if yara is None:
        raise RuntimeError("yara-python is not installed.")

    RULES_DIR.mkdir(parents=True, exist_ok=True)
    signature = _current_rules_signature()
    if _RULES_CACHE is not None and signature == _RULES_SIGNATURE:
        return _RULES_CACHE

    filepaths = {
        path.stem: str(path)
        for path in RULES_DIR.glob("*")
        if path.suffix.lower() in {".yar", ".yara"} and path.is_file()
    }
    if not filepaths:
        raise FileNotFoundError(f"No YARA rule files found in {RULES_DIR}")

    _RULES_CACHE = yara.compile(filepaths=filepaths)
    _RULES_SIGNATURE = signature
    return _RULES_CACHE


def scan_file(file_path: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "scan_status": "ERROR",
        "matched": False,
        "file_path": file_path,
        "file_name": os.path.basename(file_path),
        "file_hash": "",
        "overall_severity": "LOW",
        "match_count": 0,
        "matches": [],
        "error": "",
    }

    if not file_path or not os.path.exists(file_path):
        result["error"] = "File not found."
        return result

    result["file_hash"] = compute_sha256(file_path)

    try:
        compiled_rules = load_yara_rules()
        matches = compiled_rules.match(file_path)
    except FileNotFoundError as exc:
        result["scan_status"] = "NO_RULES"
        result["error"] = str(exc)
        return result
    except Exception as exc:
        result["error"] = str(exc)
        return result

    parsed_matches = []
    for match in matches:
        parsed_matches.append(
            {
                "rule_name": str(match.rule),
                "severity": _infer_severity(match),
                "description": str(match.meta.get("description", "YARA match detected")).strip(),
                "tags": [str(tag) for tag in getattr(match, "tags", [])],
            }
        )

    result["matches"] = parsed_matches
    result["match_count"] = len(parsed_matches)
    if parsed_matches:
        result["matched"] = True
        result["scan_status"] = "MATCHED"
        result["overall_severity"] = max(
            (item["severity"] for item in parsed_matches),
            key=lambda label: SEVERITY_RANK.get(label, 0),
        )
    else:
        result["scan_status"] = "CLEAN"
        result["overall_severity"] = "LOW"

    return result


def ensure_yara_scan_table(conn) -> None:
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            IF OBJECT_ID('dbo.YaraScanResults', 'U') IS NULL
            BEGIN
                CREATE TABLE dbo.YaraScanResults (
                    ScanID INT IDENTITY(1,1) PRIMARY KEY,
                    SourceType NVARCHAR(32) NOT NULL,
                    RelatedTable NVARCHAR(64) NULL,
                    RelatedLogID INT NULL,
                    RelatedSessionID NVARCHAR(128) NULL,
                    RelatedSrcIP NVARCHAR(64) NULL,
                    FileName NVARCHAR(255) NOT NULL,
                    FilePath NVARCHAR(1024) NOT NULL,
                    FileHash NVARCHAR(128) NULL,
                    MatchedRule NVARCHAR(255) NULL,
                    RuleSeverity NVARCHAR(32) NULL,
                    RuleDescription NVARCHAR(MAX) NULL,
                    RuleTags NVARCHAR(255) NULL,
                    ScanStatus NVARCHAR(32) NOT NULL,
                    ScanTime DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
                );
            END
            """
        )
        conn.commit()
    finally:
        cursor.close()


def persist_scan_result(
    conn_str: str,
    source_type: str,
    related_table: str,
    related_log_id: int | None,
    file_path: str,
    scan_result: dict[str, Any],
    related_session_id: str = "",
    related_src_ip: str = "",
) -> None:
    conn = pyodbc.connect(conn_str)
    try:
        ensure_yara_scan_table(conn)
        cursor = conn.cursor()
        scan_time = datetime.utcnow()
        file_name = scan_result.get("file_name") or os.path.basename(file_path)
        file_hash = scan_result.get("file_hash", "")
        status = scan_result.get("scan_status", "ERROR")
        matches = scan_result.get("matches", [])

        if not matches:
            cursor.execute(
                """
                INSERT INTO dbo.YaraScanResults
                (SourceType, RelatedTable, RelatedLogID, RelatedSessionID, RelatedSrcIP,
                 FileName, FilePath, FileHash, MatchedRule, RuleSeverity, RuleDescription,
                 RuleTags, ScanStatus, ScanTime)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    source_type,
                    related_table,
                    related_log_id,
                    related_session_id,
                    related_src_ip,
                    file_name,
                    file_path,
                    file_hash,
                    "",
                    scan_result.get("overall_severity", "LOW"),
                    scan_result.get("error", "No YARA match detected."),
                    "",
                    status,
                    scan_time,
                ),
            )
        else:
            for match in matches:
                cursor.execute(
                    """
                    INSERT INTO dbo.YaraScanResults
                    (SourceType, RelatedTable, RelatedLogID, RelatedSessionID, RelatedSrcIP,
                     FileName, FilePath, FileHash, MatchedRule, RuleSeverity, RuleDescription,
                     RuleTags, ScanStatus, ScanTime)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source_type,
                        related_table,
                        related_log_id,
                        related_session_id,
                        related_src_ip,
                        file_name,
                        file_path,
                        file_hash,
                        match["rule_name"],
                        match["severity"],
                        match["description"],
                        ", ".join(match.get("tags", [])),
                        status,
                        scan_time,
                    ),
                )
        conn.commit()
    finally:
        conn.close()
