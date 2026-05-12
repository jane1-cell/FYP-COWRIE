import os
import time
import json
import hashlib
import requests
import sys
import pytz
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import pyodbc
sys.path.append("/home/cowrie/cowrie")
from services.sql_config import SENTINELLOGS_CONN_STR, connect_sentinellogs
from services.file_analysis import build_file_analysis, persist_file_analysis, schedule_vt_lookup_update
from yara_scanner import persist_scan_result, scan_file

# Paths
UPLOAD_FOLDER = "/home/cowrie/cowrie/apps/web_honeypot/uploads"
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()

CONN_STR = SENTINELLOGS_CONN_STR

def get_kl_time():
    kl_tz = pytz.timezone('Asia/Kuala_Lumpur')
    return datetime.now(kl_tz).replace(tzinfo=None)

def check_virustotal(file_hash):
    if not VT_API_KEY:
        return False, 0
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        data = response.json()
        positives = data['data']['attributes']['last_analysis_stats']['malicious']
        return positives > 0, positives
    return False, 0

def scan_already_recorded(file_hash: str, source_type: str = "WEB"):
    try:
        conn = connect_sentinellogs()
        cursor = conn.cursor()
        cursor.execute(
            """
            IF OBJECT_ID('dbo.YaraScanResults', 'U') IS NULL
                SELECT CAST(0 AS INT)
            ELSE
                SELECT TOP 1 1
                FROM dbo.YaraScanResults
                WHERE SourceType = ?
                  AND FileHash = ?
            """,
            source_type,
            file_hash,
        )
        row = cursor.fetchone()
        cursor.close()
        conn.close()
        return bool(row and row[0] == 1)
    except Exception:
        return False

def update_db_with_analysis(file_hash, vt_malicious, vt_positives, scan_result):
    try:
        conn = connect_sentinellogs()
        cursor = conn.cursor()
        # Update Notes with analysis
        matched_rules = ", ".join(match["rule_name"] for match in scan_result.get("matches", []))
        notes_update = (
            f"VT Malicious: {vt_malicious} (Positives: {vt_positives}), "
            f"YARA Status: {scan_result.get('scan_status', 'ERROR')} "
            f"(Rules: {matched_rules or 'None'}, Severity: {scan_result.get('overall_severity', 'LOW')})"
        )
        cursor.execute("""
            UPDATE dbo.WebHoneypotLogs
            SET Notes = Notes + '; Analysis: ' + ?
            WHERE RawJSON LIKE '%' + ? + '%'
        """, (notes_update, file_hash))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"DB Update Error: {e}")

class UploadHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory:
            file_path = event.src_path
            print(f"New file detected: {file_path}")
            # Calculate hash
            with open(file_path, 'rb') as f:
                file_hash = hashlib.sha256(f.read()).hexdigest()
            if scan_already_recorded(file_hash, source_type="WEB"):
                print(f"Analysis already recorded for {file_hash}, skipping duplicate scan write.")
                return
            # Scan YARA
            scan_result = scan_file(file_path)
            # VT is handled by the quota-aware FileAnalysis pipeline.
            vt_mal, vt_pos = False, 0
            # Update DB
            update_db_with_analysis(file_hash, vt_mal, vt_pos, scan_result)
            analysis_result = build_file_analysis(
                file_path,
                filename=os.path.basename(file_path),
                scan_result=scan_result,
                source_type="WEB",
                related_table="dbo.WebHoneypotLogs",
                related_log_id=None,
                allow_vt_query=False,
            )
            persist_file_analysis(analysis_result)
            schedule_vt_lookup_update(analysis_result)
            persist_scan_result(
                CONN_STR,
                source_type="WEB",
                related_table="dbo.WebHoneypotLogs",
                related_log_id=None,
                file_path=file_path,
                scan_result=scan_result,
            )
            print(f"Analysis complete for {file_hash}: VT={vt_mal}, YARA={scan_result.get('scan_status')}")

if __name__ == "__main__":
    # Scan existing files on startup
    print("Scanning existing files in uploads...")
    for filename in os.listdir(UPLOAD_FOLDER):
        file_path = os.path.join(UPLOAD_FOLDER, filename)
        if os.path.isfile(file_path):
            print(f"Processing existing file: {file_path}")
            with open(file_path, 'rb') as f:
                file_hash = hashlib.sha256(f.read()).hexdigest()
            if scan_already_recorded(file_hash, source_type="WEB"):
                print(f"Existing scan found for {file_hash}, skipping {filename}.")
                continue
            scan_result = scan_file(file_path)
            vt_mal, vt_pos = False, 0
            update_db_with_analysis(file_hash, vt_mal, vt_pos, scan_result)
            analysis_result = build_file_analysis(
                file_path,
                filename=filename,
                scan_result=scan_result,
                source_type="WEB",
                related_table="dbo.WebHoneypotLogs",
                related_log_id=None,
                allow_vt_query=False,
            )
            persist_file_analysis(analysis_result)
            schedule_vt_lookup_update(analysis_result)
            persist_scan_result(
                CONN_STR,
                source_type="WEB",
                related_table="dbo.WebHoneypotLogs",
                related_log_id=None,
                file_path=file_path,
                scan_result=scan_result,
            )
            print(f"Analysis complete for existing {filename}: VT={vt_mal}, YARA={scan_result.get('scan_status')}")

    event_handler = UploadHandler()
    observer = Observer()
    observer.schedule(event_handler, UPLOAD_FOLDER, recursive=False)
    observer.start()
    print(f"Monitoring {UPLOAD_FOLDER} for new uploads...")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
