import sqlite3
from datetime import datetime

def generate_soc_report():
    conn = sqlite3.connect("sentinel_data.db")
    cursor = conn.cursor()
    
    # 1. Gather Stats
    cursor.execute("SELECT category, COUNT(*) FROM attacks GROUP BY category")
    stats = cursor.fetchall()
    
    cursor.execute("SELECT MAX(risk_score) FROM attacks")
    max_score = cursor.fetchone()[0] or 0

    # 2. Start building the Report String
    report = f"""
==================================================
        SENTINEL SOC SECURITY ASSESSMENT
        Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
==================================================

[1. EXECUTIVE SUMMARY]
System Status: {'CRITICAL' if max_score >= 90 else 'STABLE'}
Total Incidents Tracked: {sum(s[1] for s in stats)}

[2. THREAT BREAKDOWN]"""
    
    for cat, count in stats:
        report += f"\n- {cat}: {count} incidents detected."

    report += "\n\n[3. AUTOMATED REMEDIATION STEPS]"
    
    # 3. Logic-based Recommendations (The "Automation")
    categories = [s[0] for s in stats]
    if "Brute Force" in categories:
        report += "\n[!] HIGH: Brute force detected. Recommendation: Enable Fail2Ban and use SSH Keys."
    if "Unauthorized Access" in categories:
        report += "\n[CRITICAL] BREACH: Successful login recorded. Recommendation: Isolate the server and audit logs."
    if "Malware Delivery" in categories:
        report += "\n[CRITICAL] MALWARE: Download attempt blocked. Recommendation: Update antivirus signatures."

    report += "\n\n================ END OF REPORT ================"
    
    # Save to file
    with open("SOC_Report_Latest.txt", "w") as f:
        f.write(report)
    print("[+] SOC Report Generated: SOC_Report_Latest.txt")

if __name__ == "__main__":
    generate_soc_report()
