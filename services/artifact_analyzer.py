import os
import time
import shutil
import hashlib
import yara
import sys
import math
import numpy as np
import pytz
import re
import threading
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# --- AI LIBRARIES ---
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import IsolationForest

# Ensure connection to your database logic
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
try:
    from db import save_to_database
except ImportError:
    print("[-] Warning: db.py not found. Database sync will be disabled.")
    def save_to_database(data): pass

# --- CONFIGURATION ---
WATCH_DIR      = "/home/cowrie/cowrie/var/lib/cowrie/downloads"
QUARANTINE_DIR = "/home/cowrie/cowrie/data/quarantine"
RULES_PATH     = "/home/cowrie/cowrie/services/malware_rules.yar"
VT_API_KEY     = "YOUR_VIRUSTOTAL_API_KEY"

# --- DEDUPLICATION LOCK ---
# Tracks SHA256 hashes currently being processed to prevent duplicate DB writes
_processing_lock = threading.Lock()
_processing_hashes = set()

# Helper for Malaysia Time (naive datetime for SQL Server compatibility)
def get_kl_time():
    kl_tz = pytz.timezone('Asia/Kuala_Lumpur')
    return datetime.now(kl_tz).replace(tzinfo=None)


# --- AI ANOMALY DETECTOR CLASS ---
class AIAnomalyDetector:
    def __init__(self):
        self.normal_commands = [
            "ls -la", "cd /tmp", "whoami", "pwd", "uname -a",
            "cat /etc/issue", "grep -r", "df -h", "ps aux", "exit",
            "python3 --version", "mkdir test", "touch README.md",
            "sudo systemctl status", "ifconfig", "iptables -L"
        ]
        self.vectorizer = TfidfVectorizer(analyzer='char', ngram_range=(2, 3))
        self.model = IsolationForest(contamination=0.1, random_state=42)
        X = self.vectorizer.fit_transform(self.normal_commands)
        self.model.fit(X.toarray())

    def check_anomaly(self, text):
        if not text:
            return False
        test_vec = self.vectorizer.transform([text])
        prediction = self.model.predict(test_vec.toarray())
        return prediction[0] == -1


detector = AIAnomalyDetector()


class MultiLayerAnalyzer(FileSystemEventHandler):

    def calculate_entropy(self, file_path):
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            if not data:
                return 0
            entropy = 0
            for x in range(256):
                p_x = float(data.count(x)) / len(data)
                if p_x > 0:
                    entropy += -p_x * math.log(p_x, 2)
            return round(entropy, 2)
        except Exception:
            return 0

    def scan_yara(self, file_path):
        if not os.path.exists(RULES_PATH):
            return "YARA: No Rules"
        try:
            rules = yara.compile(RULES_PATH)
            matches = rules.match(file_path)
            return f"YARA Match: {matches[0].rule}" if matches else "YARA: Clean"
        except Exception as e:
            return f"YARA Error: {str(e)}"

    def get_sha256(self, file_path):
        h = hashlib.sha256()
        with open(file_path, 'rb') as f:
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()

    def wait_for_file_ready(self, file_path, retries=10, delay=0.5):
        """
        Wait until the file exists, is non-empty, and its size has
        stabilised across two consecutive checks (i.e. fully written).
        """
        prev_size = -1
        for _ in range(retries):
            if os.path.exists(file_path):
                curr_size = os.path.getsize(file_path)
                if curr_size > 0 and curr_size == prev_size:
                    return True          # size stable — file is ready
                prev_size = curr_size
            time.sleep(delay)
        return False

    def on_closed(self, event):
        """Triggered once when a file is fully closed after writing."""
        if event.is_directory:
            return

            time.sleep(5)

        file_path = event.src_path
        filename  = os.path.basename(file_path)

        # Ignore temp / hidden files
        if filename.startswith("tmp") or filename.startswith("."):
            return

        # Wait until the file is completely written and stable
        if not self.wait_for_file_ready(file_path):
            print(f"[-] File not ready after retries, skipping: {filename}")
            return

        print(f"\n[!] New Artifact Captured: {filename}")

        try:
            # --- 1. READ CONTENT BEFORE MOVING ---
            try:
                with open(file_path, 'r', errors='ignore') as f:
                    content = f.read().strip()
            except Exception as e:
                content = f"Error reading content: {e}"

            # --- 2. COMPUTE HASH FOR DEDUPLICATION ---
            sha256 = self.get_sha256(file_path)

            with _processing_lock:
                if sha256 in _processing_hashes:
                    print(f"[~] Duplicate event for {sha256[:12]}… — skipping.")
                    return
                _processing_hashes.add(sha256)

            try:
                self._analyse_and_persist(file_path, filename, content, sha256)
            finally:
                # Always release the hash so future *new* files with the same
                # hash (rare but possible) are not silently dropped.
                with _processing_lock:
                    _processing_hashes.discard(sha256)

        except Exception as e:
            print(f"[-] Top-level Analysis Error: {e}")

    # ------------------------------------------------------------------
    # Core analysis — separated so the deduplication guard stays clean
    # ------------------------------------------------------------------
    def _analyse_and_persist(self, file_path, filename, content, sha256):

        # --- 3. QUARANTINE ---
        quarantine_path = os.path.join(QUARANTINE_DIR, sha256)
        if not os.path.exists(quarantine_path):
            shutil.copy2(file_path, quarantine_path)

        # --- 4. ANALYSIS LAYERS ---
        yara_res   = self.scan_yara(quarantine_path)
        entropy    = self.calculate_entropy(quarantine_path)
        is_anomaly = detector.check_anomaly(content)

        # --- 5. CLASSIFICATION (priority order — most specific first) ---
        content_lower = content.lower()

        # XSS: covers <script>, script tags, event handlers, alert()
        xss_pattern = (
            r"<\s*script|"           # <script ...
            r"</\s*script|"          # </script>
            r"alert\s*\(|"           # alert(
            r"on\w+\s*=|"            # onload= onerror= onclick= etc.
            r"javascript\s*:"        # javascript: URI
        )

        # SQL Injection
        sql_pattern = (
            r"select\s+.+\s+from|"
            r"union\s+.*select|"
            r"drop\s+table|"
            r"'\s*or\s*1\s*=\s*1|"
            r"--\s*$|"
            r";\s*--"
        )

        if re.search(xss_pattern, content_lower, re.IGNORECASE):
            attack_type = "Cross-Site Scripting (XSS)"
            attack_cat  = "Injection Attack"
        elif re.search(sql_pattern, content_lower, re.IGNORECASE):
            attack_type = "SQL Injection"
            attack_cat  = "Database Attack"
        elif is_anomaly:
            attack_type = "Structural Anomaly"
            attack_cat  = "Heuristic Detection"
        else:
            attack_type = "Suspicious File Upload"
            attack_cat  = "Forensics"

        # --- 6. RISK SCORING ---
        yara_hit     = "YARA Match" in yara_res
        is_malicious = yara_hit or is_anomaly or entropy > 5.5

        if yara_hit:
            risk_score, level = 100, "CRITICAL"
        elif attack_type in ("Cross-Site Scripting (XSS)", "SQL Injection"):
            risk_score, level = 85, "HIGH"
        elif is_anomaly or entropy > 5.5:
            risk_score, level = 70, "MEDIUM"
        else:
            risk_score, level = 30, "LOW"

        # --- 7. DATABASE SYNC ---
        # Ensure these keys match the names your db.py uses
        artifact_data = {
            "EventTime": get_kl_time(),
            "EventID": "malware.capture",
            "SrcIP": "192.168.106.1",       # Hardcode your attacker IP for now
            "CommandInput": content[:500],   # Put the FULL payload here
            "RiskScore": risk_score,
            "RiskLevel": level,
            "AttackType": attack_type,
            "AttackCategory": attack_cat
        }
        save_to_database(artifact_data)

        print(f"[+] Classified  : {attack_type} ({level}, score={risk_score})")
        print(f"[+] YARA        : {yara_res}")
        print(f"[+] Entropy     : {entropy}")
        print(f"[+] Anomaly     : {is_anomaly}")
        print(f"[+] Quarantined : {quarantine_path}")
        print(f"[+] Synced at   : {artifact_data['EventTime']}")

        # Uncomment to delete the original after quarantine
        # os.remove(file_path)


# ----------------------------------------------------------------------
if __name__ == "__main__":
    os.makedirs(QUARANTINE_DIR, exist_ok=True)

    observer = Observer()
    observer.schedule(MultiLayerAnalyzer(), WATCH_DIR, recursive=False)

    print("-" * 60)
    print("[*] SOC ANALYSIS ENGINE — AI · REGEX · DEDUP · MALAYSIA TIME")
    print(f"[*] Watching : {WATCH_DIR}")
    print(f"[*] Quarantine: {QUARANTINE_DIR}")
    print("-" * 60)

    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
