import time
import json
import os
import subprocess
from generate_soc_report import generate_soc_report

# Ensure this path is 100% correct
COWRIE_LOG = "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"

def process_line(line):
    try:
        data = json.loads(line)
        eid = data.get('eventid')
        
        # We added 'cowrie.command.input' to the trigger list!
        trigger_events = [
            'cowrie.login.success', 
            'cowrie.session.file_download', 
            'cowrie.command.input'
        ]

        if eid in trigger_events:
            print(f"[!] Alert: High Risk Event Detected: {eid} | Data: {data.get('input', 'Login')}")
            
            # This updates your SQLite database automatically
            subprocess.run(["python3", "unified_parser.py"])
            
            # Logic: If they try to read passwords or download malware, make a report
            if eid == 'cowrie.session.file_download' or 'cat /etc/passwd' in data.get('input', ''):
                print("[+] CRITICAL: Generating SOC Report...")
                generate_soc_report()
                
    except Exception as e:
        pass

def watch_logs():
    print("[+] Sentinel Watcher is active. Scanning for threats...")
    
    # CHECK: Does the file exist?
    if not os.path.exists(COWRIE_LOG):
        print(f"[!] Error: {COWRIE_LOG} not found!")
        return

    with open(COWRIE_LOG, 'r') as f:
        # REMOVE OR COMMENT OUT THE LINE BELOW to read old logs:
        # f.seek(0, os.SEEK_END) 
        
        while True:
            line = f.readline()
            if not line:
                time.sleep(1) 
                continue
            process_line(line)

if __name__ == "__main__":
    watch_logs()
