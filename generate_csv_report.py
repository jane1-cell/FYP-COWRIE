import sqlite3
import csv
from datetime import datetime
import os

def export_to_csv():
    # 1. Setup File naming with timestamp
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"Sentinel_Security_Report_{timestamp}.csv"
    
    # 2. Connect to the Sentinel Database
    try:
        conn = sqlite3.connect("sentinel_data.db")
        cursor = conn.cursor()
        
        # Fetch all attack data
        cursor.execute("SELECT * FROM attacks ORDER BY timestamp DESC")
        rows = cursor.fetchall()
        
        # Get column names (headers)
        column_names = [description[0] for description in cursor.description]
        
        # 3. Write to CSV
        with open(filename, mode='w', newline='') as file:
            writer = csv.writer(file)
            writer.writerow(column_names) # Write Header
            writer.writerows(rows)        # Write Data
            
        print(f"[+] Report generated successfully: {filename}")
        print(f"[+] Total incidents exported: {len(rows)}")
        
    except Exception as e:
        print(f"[!] Error generating report: {e}")
    finally:
        conn.close()

if __name__ == "__main__":
    export_to_csv()
