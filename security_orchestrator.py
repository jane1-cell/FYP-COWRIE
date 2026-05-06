import os
import time
import json
import hashlib
import requests
import yara
import sys
import pytz
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import pyodbc

# Paths
UPLOAD_FOLDER = "/home/cowrie/cowrie/apps/web_honeypot/uploads"
YARA_RULES_PATH = "/home/cowrie/cowrie/services/malware_rules.yar"
VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"  # Replace with actual key

# DB Connection
CONN_STR = (
    "DRIVER={ODBC Driver 17 for SQL Server};"
    "SERVER=192.168.220.1,1433;"
    "DATABASE=SentinelLogs;"
    "UID=Cowrie;"
    "PWD=Cowrie123!;"
    "TrustServerCertificate=yes;"
)

def get_kl_time():
    kl_tz = pytz.timezone('Asia/Kuala_Lumpur')
    return datetime.now(kl_tz).replace(tzinfo=None)

def check_virustotal(file_hash):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        data = response.json()
        positives = data['data']['attributes']['last_analysis_stats']['malicious']
        return positives > 0, positives
    return False, 0

def scan_yara(file_path):
    try:
        rules = yara.compile(filepath=YARA_RULES_PATH)
        matches = rules.match(file_path)
        return len(matches) > 0, [str(match) for match in matches]
    except:
        return False, []

def update_db_with_analysis(file_hash, vt_malicious, vt_positives, yara_malicious, yara_matches):
    try:
        conn = pyodbc.connect(CONN_STR)
        cursor = conn.cursor()
        # Update Notes with analysis
        notes_update = f"VT Malicious: {vt_malicious} (Positives: {vt_positives}), YARA Malicious: {yara_malicious} (Matches: {', '.join(yara_matches)})"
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
            # Scan VT
            vt_mal, vt_pos = check_virustotal(file_hash)
            # Scan YARA
            yara_mal, yara_matches = scan_yara(file_path)
            # Update DB
            update_db_with_analysis(file_hash, vt_mal, vt_pos, yara_mal, yara_matches)
            print(f"Analysis complete for {file_hash}: VT={vt_mal}, YARA={yara_mal}")

if __name__ == "__main__":
    # Scan existing files on startup
    print("Scanning existing files in uploads...")
    for filename in os.listdir(UPLOAD_FOLDER):
        file_path = os.path.join(UPLOAD_FOLDER, filename)
        if os.path.isfile(file_path):
            print(f"Processing existing file: {file_path}")
            with open(file_path, 'rb') as f:
                file_hash = hashlib.sha256(f.read()).hexdigest()
            vt_mal, vt_pos = check_virustotal(file_hash)
            yara_mal, yara_matches = scan_yara(file_path)
            update_db_with_analysis(file_hash, vt_mal, vt_pos, yara_mal, yara_matches)
            print(f"Analysis complete for existing {filename}: VT={vt_mal}, YARA={yara_mal}")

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