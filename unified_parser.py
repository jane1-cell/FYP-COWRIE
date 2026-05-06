import json
import os
from datetime import datetime

# --- CONFIGURATION ---
LOG_FILE = 'var/log/cowrie/cowrie.json'

def calculate_risk_score(command):
    """
    FYP Risk Engine: Categorizes attacker intent based on command strings.
    """
    command = command.lower()
    score = 0
    level = "LOW"
    category = "Reconnaissance"

    # Define Danger Zones
    critical_cmds = ['wget', 'curl', 'chmod', 'useradd', 'passwd', 'rm -rf', 'base64']
    high_risk_files = ['/etc/passwd', '/etc/shadow', 'conf.d', 'mysql', 'config', 'backup', '.ssh']
    med_risk_cmds = ['uname', 'id', 'cat /etc/issue', 'lscpu', 'df -h']

    if any(cmd in command for cmd in critical_cmds):
        score = 95
        level = "CRITICAL"
        category = "Malware/Persistence"
    elif any(file in command for file in high_risk_files):
        score = 80
        level = "HIGH"
        category = "Credential Theft"
    elif any(cmd in command for cmd in med_risk_cmds):
        score = 50
        level = "MEDIUM"
        category = "System Discovery"
    else:
        score = 20
        level = "LOW"
        category = "Basic Interaction"

    return score, level, category

def parse_logs():
    if not os.path.exists(LOG_FILE):
        print(f"[-] Error: {LOG_FILE} not found. Did you start Cowrie?")
        return

    print(f"{'='*60}")
    print(f" SENTINEL WATCHER: INTELLIGENCE REPORT - {datetime.now().strftime('%Y-%m-%d')}")
    print(f"{'='*60}")
    print(f"{'TIMESTAMP':<20} | {'RISK':<10} | {'SCORE':<5} | {'COMMAND'}")
    print(f"{'-'*60}")

    with open(LOG_FILE, 'r') as f:
        for line in f:
            try:
                data = json.loads(line)
                
                # We only care about command input events
                if data.get('eventid') == 'cowrie.command.input':
                    timestamp = data.get('timestamp')[:19].replace('T', ' ')
                    cmd = data.get('input', 'Unknown')
                    
                    # Calculate Intelligence Metrics
                    score, level, category = calculate_risk_score(cmd)
                    
                    # Format Output
                    print(f"{timestamp:<20} | {level:<10} | {score:<5} | {cmd}")
                    
            except Exception as e:
                continue

    print(f"{'='*60}")
    print("[*] Analysis Complete. Ready for Dashboard Export.")

if __name__ == "__main__":
    parse_logs()
