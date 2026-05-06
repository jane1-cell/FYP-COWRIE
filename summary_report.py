import sqlite3

def generate_report():
    conn = sqlite3.connect("sentinel_data.db")
    cursor = conn.cursor()

    print("-" * 30)
    print(" SENTINEL SME SECURITY REPORT ")
    print("-" * 30)

    # 1. Total Attack Count
    cursor.execute("SELECT COUNT(*) FROM attacks")
    total = cursor.fetchone()[0]
    print(f"Total Threats Detected: {total}")

    # 2. Risk Level Assessment
    cursor.execute("SELECT MAX(risk_score) FROM attacks")
    max_score = cursor.fetchone()[0] or 0
    
    status = "SAFE"
    if max_score >= 90: status = "CRITICAL - BREACH DETECTED"
    elif max_score >= 70: status = "WARNING - UNAUTHORIZED ACCESS"
    elif max_score >= 1: status = "ATTENTION - ACTIVE SCANNING"
    
    print(f"Current System Status: {status}")
    print("-" * 30)

    # 3. Breakdown by Category
    print("Attack Breakdown:")
    cursor.execute("SELECT category, COUNT(*) FROM attacks GROUP BY category")
    for row in cursor.fetchall():
        print(f" - {row[0]}: {row[1]}")
    
    conn.close()

if __name__ == "__main__":
    generate_report()
