import threading
from scapy.all import sniff, IP, TCP
import sys
import os
from datetime import datetime

# Ensure we can import from the same folder
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from db import save_to_database 

# --- 1. The Network Sniffer (Detection Logic) ---
def network_sniffer():
    print("[*] Network Sniffer started... Watching for Nmap/DoS.")
    
    def packet_callback(pkt):
        # EVERYTHING below this must be indented by 4 or 8 spaces
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            if pkt[TCP].flags == 'S': # Detect SYN Scan
                src_ip = pkt[IP].src
                
                attack_data = {
                    "EventTime": datetime.now(),
                    "EventID": "network.scan",
                    "SrcIP": src_ip,
                    "CommandInput": f"Nmap Port Scan on port {pkt[TCP].dport}",
                    "RiskScore": 50,
                    "RiskLevel": "MEDIUM",
                    "AttackType": "Port Scan / Reconnaissance",
                    "AttackCategory": "Network Reconnaissance"
                }
                
                # Log the detection to the terminal and database
                print(f"[!] SYN Scan detected from {src_ip} on port {pkt[TCP].dport}")
                save_to_database(attack_data)

    # Filter for IP traffic only
    sniff(filter="ip", prn=packet_callback, store=0)

# --- 2. The Cowrie Log Watcher ---
def cowrie_log_watcher():
    print("[*] Cowrie Watcher started... Watching cowrie.json.")
    # (Optional: Add your logic here to tail cowrie.json if you still want SSH logs)
    pass

# --- 3. Run them both together ---
if __name__ == "__main__":
    # Create two threads
    t1 = threading.Thread(target=network_sniffer)
    t2 = threading.Thread(target=cowrie_log_watcher)

    # Start both
    t1.start()
    t2.start()