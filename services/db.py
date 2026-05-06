import pyodbc
from datetime import datetime

CONN_STR = (
    "DRIVER={ODBC Driver 17 for SQL Server};"
    "SERVER=192.168.220.1,1433;"
    "DATABASE=SentinelLogs;"
    "UID=Cowrie;"
    "PWD=Cowrie123!;"
    "TrustServerCertificate=yes;"
)

def save_to_database(row):
    try:
        conn = pyodbc.connect(CONN_STR)
        cursor = conn.cursor()
        
        # --- FIX: Ensure Time is stripped of TZ metadata for SQL Server ---
        event_time = row.get("EventTime")
        if event_time and hasattr(event_time, 'tzinfo'):
            # This keeps the KL numbers but removes the "Asia/Kuala_Lumpur" label
            # so the database accepts it as-is.
            event_time = event_time.replace(tzinfo=None)
        
        cursor.execute("""
            INSERT INTO dbo.CowrieLogs 
            (EventTime, EventID, SrcIP, CommandInput, RiskScore, RiskLevel, AttackType, AttackCategory)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event_time, # Use the fixed time
            row.get("EventID"),
            row.get("SrcIP"),
            row.get("CommandInput"),
            row.get("RiskScore"),
            row.get("RiskLevel"),
            row.get("AttackType"),
            row.get("AttackCategory")
        ))
        
        conn.commit()
        cursor.close()
        conn.close()
        print(f"[+] DB Sync: {row.get('AttackType')} logged at {event_time}")
    except Exception as e:
        print(f"[-] Database Error: {e}")