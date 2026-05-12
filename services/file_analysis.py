import hashlib
import json
import mimetypes
import os
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pyodbc
import requests

from services.sql_config import connect_sentinellogs


VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
VT_HASH_LOOKUP_URL = os.getenv("VT_HASH_LOOKUP_URL", "https://www.virustotal.com/api/v3/files/{sha256}")
VT_TIMEOUT_SECONDS = int(os.getenv("VT_TIMEOUT_SECONDS", "8"))
VT_CACHE_TTL_DAYS = int(os.getenv("VT_CACHE_TTL_DAYS", "30"))
VT_QUERY_BENIGN_UNKNOWN_HASHES = os.getenv("VT_QUERY_BENIGN_UNKNOWN_HASHES", "0").lower() in {
    "1",
    "true",
    "yes",
    "on",
}

DEFAULT_SUSPICIOUS_EXTENSIONS = {".php", ".php5", ".phtml", ".jsp", ".aspx", ".exe", ".sh", ".bat", ".py"}
DEFAULT_SUSPICIOUS_FILENAMES = {"shell", "payload", "cmd", "backdoor", "webshell"}

EXPECTED_MIME_BY_EXTENSION = {
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".png": {"image/png"},
    ".gif": {"image/gif"},
    ".pdf": {"application/pdf"},
    ".txt": {"text/plain"},
    ".csv": {"text/csv", "text/plain"},
    ".json": {"application/json", "text/plain"},
    ".zip": {"application/zip", "application/x-zip-compressed"},
    ".php": {"text/x-php", "text/plain"},
    ".php5": {"text/x-php", "text/plain"},
    ".phtml": {"text/x-php", "text/plain"},
    ".jsp": {"text/x-java-source", "text/plain"},
    ".aspx": {"text/plain"},
    ".sh": {"text/x-shellscript", "text/plain"},
    ".bat": {"text/x-msdos-batch", "text/plain"},
    ".ps1": {"text/x-powershell", "text/plain"},
    ".exe": {"application/vnd.microsoft.portable-executable", "application/x-dosexec"},
}

RISK_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4, "VERY_CRITICAL": 5}


def compute_sha256(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def detect_mime_type(file_path: str) -> str:
    try:
        import magic  # type: ignore

        detected = magic.from_file(file_path, mime=True)
        if detected:
            return str(detected)
    except Exception:
        pass

    try:
        data = Path(file_path).read_bytes()[:4096]
    except Exception:
        return "application/octet-stream"

    lowered = data.lower()
    if lowered.startswith(b"\x89png\r\n\x1a\n"):
        return "image/png"
    if lowered.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if lowered.startswith(b"gif87a") or lowered.startswith(b"gif89a"):
        return "image/gif"
    if lowered.startswith(b"%pdf-"):
        return "application/pdf"
    if lowered.startswith(b"mz"):
        return "application/vnd.microsoft.portable-executable"
    if lowered.startswith(b"pk\x03\x04"):
        return "application/zip"
    if b"<?php" in lowered or b"$_get" in lowered or b"$_post" in lowered or b"system(" in lowered:
        return "text/x-php"
    if lowered.startswith(b"#!") and (b"/sh" in lowered[:80] or b"/bash" in lowered[:80]):
        return "text/x-shellscript"
    if b"powershell" in lowered or b"invoke-webrequest" in lowered or b"encodedcommand" in lowered:
        return "text/x-powershell"
    if b"<script" in lowered or b"javascript:" in lowered:
        return "text/html"
    if b"\x00" not in data:
        guessed, _ = mimetypes.guess_type(file_path)
        if guessed and guessed.startswith("text/"):
            return guessed
        return "text/plain"
    return "application/octet-stream"


def expected_mime_types(filename: str) -> set[str]:
    return EXPECTED_MIME_BY_EXTENSION.get(Path(filename).suffix.lower(), set())


def has_mime_mismatch(filename: str, actual_mime: str) -> bool:
    expected = expected_mime_types(filename)
    if not expected:
        return False
    return actual_mime not in expected


def suspicious_extension(filename: str, suspicious_extensions: set[str] | None = None) -> bool:
    extensions = suspicious_extensions or DEFAULT_SUSPICIOUS_EXTENSIONS
    return Path(filename).suffix.lower() in extensions


def suspicious_filename(filename: str, suspicious_keywords: set[str] | None = None) -> bool:
    keywords = suspicious_keywords or DEFAULT_SUSPICIOUS_FILENAMES
    lower_name = filename.lower()
    return any(keyword in lower_name for keyword in keywords)


def summarize_yara(scan_result: dict[str, Any]) -> dict[str, Any]:
    matches = scan_result.get("matches", []) or []
    return {
        "matched": bool(scan_result.get("matched")),
        "rule_name": ", ".join(match.get("rule_name", "") for match in matches if match.get("rule_name")),
        "severity": scan_result.get("overall_severity", "LOW"),
        "description": " | ".join(match.get("description", "") for match in matches if match.get("description")),
    }


def default_vt_result(status: str = "NOT_QUERIED", verdict: str = "NOT_QUERIED", notes: str = "") -> dict[str, Any]:
    return {
        "source": "VirusTotal",
        "status": status,
        "malicious": False,
        "detection_count": 0,
        "reputation": 0,
        "last_checked": None,
        "verdict": verdict,
        "engine_summary": "",
        "notes": notes,
    }


def should_query_virustotal(analysis: dict[str, Any], cached: dict[str, Any] | None) -> bool:
    if cached:
        return False
    if not VT_API_KEY or VT_API_KEY in {"YOUR_VIRUSTOTAL_API_KEY", "VT_API_KEY="}:
        return False
    suspicious_signal = any(
        [
            analysis.get("yara_matched"),
            analysis.get("extension_suspicious"),
            analysis.get("filename_suspicious"),
            analysis.get("mime_mismatch"),
        ]
    )
    return suspicious_signal or VT_QUERY_BENIGN_UNKNOWN_HASHES


def query_virustotal_hash(sha256_hash: str) -> dict[str, Any]:
    result = default_vt_result(status="ERROR", verdict="ERROR")
    url = VT_HASH_LOOKUP_URL.format(sha256=sha256_hash)
    headers = {"x-apikey": VT_API_KEY, "Accept": "application/json"}
    checked_at = datetime.utcnow()

    try:
        response = requests.get(url, headers=headers, timeout=VT_TIMEOUT_SECONDS)
        result["last_checked"] = checked_at
        result["status"] = f"HTTP_{response.status_code}"
        if response.status_code == 404:
            result.update({"verdict": "UNKNOWN_HASH", "notes": "Hash was not found in VirusTotal."})
            return result
        if response.status_code == 429:
            result.update({"verdict": "RATE_LIMITED", "notes": "VirusTotal quota limit reached."})
            return result
        response.raise_for_status()
        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        engine_rows = []
        for engine, engine_result in (attributes.get("last_analysis_results", {}) or {}).items():
            category = str(engine_result.get("category", ""))
            if category in {"malicious", "suspicious"}:
                engine_rows.append(
                    {
                        "engine": engine,
                        "category": category,
                        "result": engine_result.get("result", ""),
                    }
                )
            if len(engine_rows) >= 8:
                break
        result.update(
            {
                "status": "OK",
                "malicious": malicious > 0,
                "detection_count": malicious + suspicious,
                "reputation": int(attributes.get("reputation") or 0),
                "verdict": "MALICIOUS" if malicious > 0 else ("SUSPICIOUS" if suspicious > 0 else "CLEAN"),
                "engine_summary": json.dumps(engine_rows, ensure_ascii=False),
                "notes": f"malicious={malicious}; suspicious={suspicious}",
            }
        )
        return result
    except Exception as exc:
        result.update({"last_checked": checked_at, "notes": str(exc)[:500]})
        return result


def calculate_risk(analysis: dict[str, Any]) -> tuple[int, str]:
    yara_matched = bool(analysis.get("yara_matched"))
    vt_malicious = bool(analysis.get("vt_malicious"))
    mime_mismatch = bool(analysis.get("mime_mismatch"))
    extension_hit = bool(analysis.get("extension_suspicious"))
    filename_hit = bool(analysis.get("filename_suspicious"))
    vt_detection_count = int(analysis.get("vt_detection_count") or 0)

    if yara_matched and vt_malicious:
        return 100, "VERY_CRITICAL"
    if vt_malicious or vt_detection_count > 0:
        return 98, "CRITICAL"
    if yara_matched:
        return 96, "CRITICAL"
    if mime_mismatch:
        return 88, "HIGH"
    if extension_hit or filename_hit:
        return 82, "HIGH"
    return 25, "LOW"


def ensure_file_analysis_schema(conn) -> None:
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            IF OBJECT_ID('dbo.ThreatIntelCache', 'U') IS NULL
            BEGIN
                CREATE TABLE dbo.ThreatIntelCache (
                    CacheID INT IDENTITY(1,1) PRIMARY KEY,
                    SHA256Hash NVARCHAR(128) NOT NULL UNIQUE,
                    VTDetectionCount INT NOT NULL DEFAULT 0,
                    VTMalicious BIT NOT NULL DEFAULT 0,
                    VTReputation INT NOT NULL DEFAULT 0,
                    LastChecked DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
                    Source NVARCHAR(64) NOT NULL DEFAULT 'VirusTotal',
                    Verdict NVARCHAR(64) NOT NULL DEFAULT 'UNKNOWN',
                    EngineSummary NVARCHAR(MAX) NULL,
                    Notes NVARCHAR(MAX) NULL
                );
            END

            IF OBJECT_ID('dbo.FileAnalysisResults', 'U') IS NULL
            BEGIN
                CREATE TABLE dbo.FileAnalysisResults (
                    AnalysisID INT IDENTITY(1,1) PRIMARY KEY,
                    SourceType NVARCHAR(32) NOT NULL,
                    RelatedTable NVARCHAR(64) NULL,
                    RelatedLogID INT NULL,
                    RelatedSessionID NVARCHAR(128) NULL,
                    RelatedSrcIP NVARCHAR(64) NULL,
                    FileName NVARCHAR(255) NOT NULL,
                    FilePath NVARCHAR(1024) NOT NULL,
                    FileSHA256 NVARCHAR(128) NOT NULL,
                    ExtensionSuspicious BIT NOT NULL DEFAULT 0,
                    FilenameSuspicious BIT NOT NULL DEFAULT 0,
                    MimeType NVARCHAR(255) NULL,
                    ExpectedMimeTypes NVARCHAR(512) NULL,
                    MimeMismatch BIT NOT NULL DEFAULT 0,
                    VTStatus NVARCHAR(64) NULL,
                    VTMalicious BIT NOT NULL DEFAULT 0,
                    VTDetectionCount INT NOT NULL DEFAULT 0,
                    VTReputation INT NOT NULL DEFAULT 0,
                    VTLastChecked DATETIME2 NULL,
                    VTEngineSummary NVARCHAR(MAX) NULL,
                    VTVerdict NVARCHAR(64) NULL,
                    YaraMatched BIT NOT NULL DEFAULT 0,
                    YaraRuleName NVARCHAR(512) NULL,
                    YaraSeverity NVARCHAR(32) NULL,
                    YaraDescription NVARCHAR(MAX) NULL,
                    RiskScore INT NOT NULL DEFAULT 0,
                    RiskLevel NVARCHAR(32) NOT NULL DEFAULT 'LOW',
                    AnalysisStatus NVARCHAR(64) NOT NULL DEFAULT 'COMPLETE',
                    AnalysisTime DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
                    UpdatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
                );
            END

            IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'FileSHA256') IS NULL
                ALTER TABLE dbo.WebHoneypotLogs ADD FileSHA256 NVARCHAR(128) NULL;
            IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'MimeType') IS NULL
                ALTER TABLE dbo.WebHoneypotLogs ADD MimeType NVARCHAR(255) NULL;
            IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'MimeMismatch') IS NULL
                ALTER TABLE dbo.WebHoneypotLogs ADD MimeMismatch BIT NOT NULL DEFAULT 0;
            IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'VTMalicious') IS NULL
                ALTER TABLE dbo.WebHoneypotLogs ADD VTMalicious BIT NOT NULL DEFAULT 0;
            IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'VTDetectionCount') IS NULL
                ALTER TABLE dbo.WebHoneypotLogs ADD VTDetectionCount INT NOT NULL DEFAULT 0;
            IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'VTLastChecked') IS NULL
                ALTER TABLE dbo.WebHoneypotLogs ADD VTLastChecked DATETIME2 NULL;
            IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'YaraMatched') IS NULL
                ALTER TABLE dbo.WebHoneypotLogs ADD YaraMatched BIT NOT NULL DEFAULT 0;
            IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'YaraRuleName') IS NULL
                ALTER TABLE dbo.WebHoneypotLogs ADD YaraRuleName NVARCHAR(512) NULL;
            IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'YaraSeverity') IS NULL
                ALTER TABLE dbo.WebHoneypotLogs ADD YaraSeverity NVARCHAR(32) NULL;
            """
        )
        conn.commit()
    finally:
        cursor.close()


def get_cached_vt_result(conn, sha256_hash: str) -> dict[str, Any] | None:
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            SELECT TOP 1 VTDetectionCount, VTMalicious, VTReputation, LastChecked,
                   Source, Verdict, EngineSummary, Notes
            FROM dbo.ThreatIntelCache
            WHERE SHA256Hash = ?
            ORDER BY LastChecked DESC
            """,
            sha256_hash,
        )
        row = cursor.fetchone()
        if not row:
            return None
        last_checked = row.LastChecked
        if last_checked and datetime.utcnow() - last_checked > timedelta(days=VT_CACHE_TTL_DAYS):
            return None
        return {
            "source": row.Source or "VirusTotal",
            "status": "CACHE_HIT",
            "malicious": bool(row.VTMalicious),
            "detection_count": int(row.VTDetectionCount or 0),
            "reputation": int(row.VTReputation or 0),
            "last_checked": last_checked,
            "verdict": row.Verdict or "UNKNOWN",
            "engine_summary": row.EngineSummary or "",
            "notes": row.Notes or "",
        }
    finally:
        cursor.close()


def cache_vt_result(conn, sha256_hash: str, vt_result: dict[str, Any]) -> None:
    checked_at = vt_result.get("last_checked") or datetime.utcnow()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            UPDATE dbo.ThreatIntelCache
            SET VTDetectionCount = ?, VTMalicious = ?, VTReputation = ?, LastChecked = ?,
                Source = ?, Verdict = ?, EngineSummary = ?, Notes = ?
            WHERE SHA256Hash = ?
            """,
            int(vt_result.get("detection_count") or 0),
            1 if vt_result.get("malicious") else 0,
            int(vt_result.get("reputation") or 0),
            checked_at,
            vt_result.get("source", "VirusTotal"),
            vt_result.get("verdict", "UNKNOWN"),
            vt_result.get("engine_summary", ""),
            vt_result.get("notes", ""),
            sha256_hash,
        )
        if cursor.rowcount == 0:
            cursor.execute(
                """
                INSERT INTO dbo.ThreatIntelCache
                (SHA256Hash, VTDetectionCount, VTMalicious, VTReputation, LastChecked,
                 Source, Verdict, EngineSummary, Notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                sha256_hash,
                int(vt_result.get("detection_count") or 0),
                1 if vt_result.get("malicious") else 0,
                int(vt_result.get("reputation") or 0),
                checked_at,
                vt_result.get("source", "VirusTotal"),
                vt_result.get("verdict", "UNKNOWN"),
                vt_result.get("engine_summary", ""),
                vt_result.get("notes", ""),
            )
        conn.commit()
    finally:
        cursor.close()


def build_file_analysis(
    file_path: str,
    filename: str | None = None,
    scan_result: dict[str, Any] | None = None,
    source_type: str = "WEB",
    related_table: str = "",
    related_log_id: int | None = None,
    related_session_id: str = "",
    related_src_ip: str = "",
    suspicious_extensions: set[str] | None = None,
    suspicious_keywords: set[str] | None = None,
    allow_vt_query: bool = False,
) -> dict[str, Any]:
    file_name = filename or os.path.basename(file_path)
    if scan_result is None:
        from yara_scanner import scan_file

        scan_result = scan_file(file_path)

    file_hash = scan_result.get("file_hash") or compute_sha256(file_path)
    actual_mime = detect_mime_type(file_path)
    expected = sorted(expected_mime_types(file_name))
    yara_summary = summarize_yara(scan_result)

    analysis = {
        "source_type": source_type,
        "related_table": related_table,
        "related_log_id": related_log_id,
        "related_session_id": related_session_id,
        "related_src_ip": related_src_ip,
        "file_name": file_name,
        "file_path": file_path,
        "file_sha256": file_hash,
        "extension_suspicious": suspicious_extension(file_name, suspicious_extensions),
        "filename_suspicious": suspicious_filename(file_name, suspicious_keywords),
        "mime_type": actual_mime,
        "expected_mime_types": ", ".join(expected),
        "mime_mismatch": has_mime_mismatch(file_name, actual_mime),
        "yara_matched": yara_summary["matched"],
        "yara_rule_name": yara_summary["rule_name"],
        "yara_severity": yara_summary["severity"],
        "yara_description": yara_summary["description"],
        "vt_status": "NOT_QUERIED",
        "vt_malicious": False,
        "vt_detection_count": 0,
        "vt_reputation": 0,
        "vt_last_checked": None,
        "vt_engine_summary": "",
        "vt_verdict": "NOT_QUERIED",
        "analysis_status": "COMPLETE",
        "vt_lookup_required": False,
    }

    conn = connect_sentinellogs()
    try:
        ensure_file_analysis_schema(conn)
        cached_vt = get_cached_vt_result(conn, file_hash)
        if cached_vt:
            apply_vt_result(analysis, cached_vt)
        elif should_query_virustotal(analysis, cached_vt):
            analysis["vt_lookup_required"] = True
            analysis["analysis_status"] = "VT_PENDING"
            if allow_vt_query:
                vt_result = query_virustotal_hash(file_hash)
                cache_vt_result(conn, file_hash, vt_result)
                apply_vt_result(analysis, vt_result)
                analysis["vt_lookup_required"] = False
                analysis["analysis_status"] = "COMPLETE"
    finally:
        conn.close()

    risk_score, risk_level = calculate_risk(analysis)
    analysis["risk_score"] = risk_score
    analysis["risk_level"] = risk_level
    return analysis


def apply_vt_result(analysis: dict[str, Any], vt_result: dict[str, Any]) -> None:
    analysis["vt_status"] = vt_result.get("status", "UNKNOWN")
    analysis["vt_malicious"] = bool(vt_result.get("malicious"))
    analysis["vt_detection_count"] = int(vt_result.get("detection_count") or 0)
    analysis["vt_reputation"] = int(vt_result.get("reputation") or 0)
    analysis["vt_last_checked"] = vt_result.get("last_checked")
    analysis["vt_engine_summary"] = vt_result.get("engine_summary", "")
    analysis["vt_verdict"] = vt_result.get("verdict", "UNKNOWN")


def persist_file_analysis(analysis: dict[str, Any]) -> int | None:
    conn = connect_sentinellogs()
    try:
        ensure_file_analysis_schema(conn)
        cursor = conn.cursor()
        try:
            cursor.execute(
                """
                SELECT TOP 1 AnalysisID
                FROM dbo.FileAnalysisResults
                WHERE RelatedTable = ?
                  AND (RelatedLogID = ? OR (RelatedLogID IS NULL AND ? IS NULL))
                  AND FileSHA256 = ?
                ORDER BY AnalysisID DESC
                """,
                analysis.get("related_table", ""),
                analysis.get("related_log_id"),
                analysis.get("related_log_id"),
                analysis["file_sha256"],
            )
            existing = cursor.fetchone()
            params = _analysis_sql_params(analysis)
            if existing:
                cursor.execute(
                    """
                    UPDATE dbo.FileAnalysisResults
                    SET SourceType=?, RelatedTable=?, RelatedLogID=?, RelatedSessionID=?, RelatedSrcIP=?,
                        FileName=?, FilePath=?, FileSHA256=?, ExtensionSuspicious=?, FilenameSuspicious=?,
                        MimeType=?, ExpectedMimeTypes=?, MimeMismatch=?, VTStatus=?, VTMalicious=?,
                        VTDetectionCount=?, VTReputation=?, VTLastChecked=?, VTEngineSummary=?, VTVerdict=?,
                        YaraMatched=?, YaraRuleName=?, YaraSeverity=?, YaraDescription=?,
                        RiskScore=?, RiskLevel=?, AnalysisStatus=?, UpdatedAt=SYSUTCDATETIME()
                    WHERE AnalysisID=?
                    """,
                    *params,
                    existing.AnalysisID,
                )
                analysis_id = int(existing.AnalysisID)
            else:
                cursor.execute(
                    """
                    INSERT INTO dbo.FileAnalysisResults
                    (SourceType, RelatedTable, RelatedLogID, RelatedSessionID, RelatedSrcIP,
                     FileName, FilePath, FileSHA256, ExtensionSuspicious, FilenameSuspicious,
                     MimeType, ExpectedMimeTypes, MimeMismatch, VTStatus, VTMalicious,
                     VTDetectionCount, VTReputation, VTLastChecked, VTEngineSummary, VTVerdict,
                     YaraMatched, YaraRuleName, YaraSeverity, YaraDescription,
                     RiskScore, RiskLevel, AnalysisStatus)
                    OUTPUT INSERTED.AnalysisID
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    *params,
                )
                row = cursor.fetchone()
                analysis_id = int(row.AnalysisID if hasattr(row, "AnalysisID") else row[0]) if row else None
            conn.commit()
            analysis["analysis_id"] = analysis_id
            return analysis_id
        finally:
            cursor.close()
    finally:
        conn.close()


def _analysis_sql_params(analysis: dict[str, Any]) -> tuple[Any, ...]:
    return (
        analysis.get("source_type", "WEB"),
        analysis.get("related_table", ""),
        analysis.get("related_log_id"),
        analysis.get("related_session_id", ""),
        analysis.get("related_src_ip", ""),
        analysis.get("file_name", ""),
        analysis.get("file_path", ""),
        analysis.get("file_sha256", ""),
        1 if analysis.get("extension_suspicious") else 0,
        1 if analysis.get("filename_suspicious") else 0,
        analysis.get("mime_type", ""),
        analysis.get("expected_mime_types", ""),
        1 if analysis.get("mime_mismatch") else 0,
        analysis.get("vt_status", "NOT_QUERIED"),
        1 if analysis.get("vt_malicious") else 0,
        int(analysis.get("vt_detection_count") or 0),
        int(analysis.get("vt_reputation") or 0),
        analysis.get("vt_last_checked"),
        analysis.get("vt_engine_summary", ""),
        analysis.get("vt_verdict", "NOT_QUERIED"),
        1 if analysis.get("yara_matched") else 0,
        analysis.get("yara_rule_name", ""),
        analysis.get("yara_severity", ""),
        analysis.get("yara_description", ""),
        int(analysis.get("risk_score") or 0),
        analysis.get("risk_level", "LOW"),
        analysis.get("analysis_status", "COMPLETE"),
    )


def file_analysis_notes(analysis: dict[str, Any]) -> str:
    pieces = [
        f"FileSHA256={analysis.get('file_sha256', '')}",
        f"MIME={analysis.get('mime_type', 'unknown')}",
        f"MIMEMismatch={bool(analysis.get('mime_mismatch'))}",
        f"YARA={analysis.get('yara_rule_name') or analysis.get('yara_severity') or 'None'}",
        f"VT={analysis.get('vt_verdict', 'NOT_QUERIED')}:{analysis.get('vt_detection_count', 0)}",
    ]
    return " | FileAnalysis " + " | ".join(pieces)


def update_web_log_file_analysis(log_id: int, analysis: dict[str, Any], append_notes: bool = True) -> None:
    conn = connect_sentinellogs()
    try:
        ensure_file_analysis_schema(conn)
        cursor = conn.cursor()
        try:
            notes_sql = ", Notes = COALESCE(Notes, '') + ?" if append_notes else ""
            query = f"""
                UPDATE dbo.WebHoneypotLogs
                SET RiskScore = CASE WHEN ISNULL(RiskScore, 0) < ? THEN ? ELSE RiskScore END,
                    RiskLevel = CASE
                        WHEN ? = 'VERY_CRITICAL' THEN 'VERY_CRITICAL'
                        WHEN RiskLevel = 'VERY_CRITICAL' THEN RiskLevel
                        WHEN ? = 'CRITICAL' THEN 'CRITICAL'
                        WHEN RiskLevel = 'CRITICAL' THEN RiskLevel
                        WHEN ? = 'HIGH' THEN 'HIGH'
                        WHEN RiskLevel = 'HIGH' THEN RiskLevel
                        ELSE RiskLevel
                    END,
                    AttackType = CASE
                        WHEN ? = 1 OR ? = 1 OR ? = 1 OR ? = 1 THEN 'Malicious File Upload'
                        ELSE AttackType
                    END,
                    FileSHA256 = ?,
                    MimeType = ?,
                    MimeMismatch = ?,
                    VTMalicious = ?,
                    VTDetectionCount = ?,
                    VTLastChecked = ?,
                    YaraMatched = ?,
                    YaraRuleName = ?,
                    YaraSeverity = ?
                    {notes_sql}
                WHERE LogID = ?
            """
            params: list[Any] = [
                analysis.get("risk_score", 0),
                analysis.get("risk_score", 0),
                analysis.get("risk_level", "LOW"),
                analysis.get("risk_level", "LOW"),
                analysis.get("risk_level", "LOW"),
                1 if analysis.get("yara_matched") else 0,
                1 if analysis.get("vt_malicious") else 0,
                1 if analysis.get("mime_mismatch") else 0,
                1 if analysis.get("extension_suspicious") or analysis.get("filename_suspicious") else 0,
                analysis.get("file_sha256", ""),
                analysis.get("mime_type", ""),
                1 if analysis.get("mime_mismatch") else 0,
                1 if analysis.get("vt_malicious") else 0,
                int(analysis.get("vt_detection_count") or 0),
                analysis.get("vt_last_checked"),
                1 if analysis.get("yara_matched") else 0,
                analysis.get("yara_rule_name", ""),
                analysis.get("yara_severity", ""),
            ]
            if append_notes:
                params.append(file_analysis_notes(analysis))
            params.append(log_id)
            cursor.execute(query, params)
            conn.commit()
        finally:
            cursor.close()
    finally:
        conn.close()


def schedule_vt_lookup_update(analysis: dict[str, Any]) -> bool:
    if not analysis.get("vt_lookup_required"):
        return False

    worker_payload = dict(analysis)
    thread = threading.Thread(target=_vt_lookup_worker, args=(worker_payload,), daemon=True)
    thread.start()
    return True


def _vt_lookup_worker(analysis: dict[str, Any]) -> None:
    conn = None
    try:
        conn = connect_sentinellogs()
        ensure_file_analysis_schema(conn)
        cached = get_cached_vt_result(conn, analysis["file_sha256"])
        vt_result = cached or query_virustotal_hash(analysis["file_sha256"])
        if not cached:
            cache_vt_result(conn, analysis["file_sha256"], vt_result)
        apply_vt_result(analysis, vt_result)
        risk_score, risk_level = calculate_risk(analysis)
        analysis["risk_score"] = risk_score
        analysis["risk_level"] = risk_level
        analysis["analysis_status"] = "COMPLETE"
    except Exception as exc:
        analysis["vt_status"] = "ERROR"
        analysis["vt_verdict"] = "ERROR"
        analysis["analysis_status"] = "VT_ERROR"
        analysis["vt_engine_summary"] = ""
        analysis["vt_last_checked"] = datetime.utcnow()
        analysis["vt_detection_count"] = 0
        analysis["vt_malicious"] = False
        analysis["risk_score"], analysis["risk_level"] = calculate_risk(analysis)
        analysis["vt_error"] = str(exc)[:500]
    finally:
        if conn:
            conn.close()

    persist_file_analysis(analysis)
    if analysis.get("related_table") == "dbo.WebHoneypotLogs" and analysis.get("related_log_id"):
        update_web_log_file_analysis(int(analysis["related_log_id"]), analysis, append_notes=True)
