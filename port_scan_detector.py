from scapy.all import sniff, IP, TCP
import time
import sqlite3
from datetime import datetime


THRESHOLD = 10
TIME_WINDOW = 10

database = sqlite3.connect("netprotect.db", check_same_thread=False)
cursor = database.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    source_ip TEXT,
    destination_ip TEXT,
    ports_contacted INTEGER,
    alert_type TEXT
)
""")

database.commit()

connections = {}

def detect_port_scan(packet):

    if IP in packet and TCP in packet:
        if not (packet[TCP].flags & 0x02) or (packet[TCP].flags & 0x10):
            return
        source = packet[IP].src
        destination = packet[IP].dst
        port = packet[TCP].dport
        current_time = time.time()

        key = (source, destination)

        if key not in connections:
            connections[key] = {
                 "start": current_time,
                 "ports": set(),
                 "alerted": False
            }
        data = connections[key]

        if current_time - data["start"] > TIME_WINDOW:
            data["start"] = current_time
            data["ports"] = set()
            data["alerted"] = False


        data["ports"].add(port)

        print(f"[TCP] {source} -> {destination}:{port}")


        if len(data["ports"]) >= THRESHOLD and not data["alerted"]:

            timestamp = datetime.now().strftime("%Y-%m=%d %H:%M:%S")

            print("\n!!! POSSIBLE PORT SCAN DETECTED !!!")
            print(f"Source IP: {source}")
            print(f"Ports contacted: {len(data['ports'])}")

            cursor.execute("""
                INSERT INTO alerts
                (timestamp, source_ip, destination_ip,
                 ports_contacted, alert_type)
                VALUES (?, ?, ?, ?, ?)
            """, (
                timestamp,
                source,
                destination,
                len(data["ports"]),
                "Port Scan"
            ))

            database.commit()

            print("Alert saved to database!\n")

            data["alerted"] = True

print("NetProtect Port Scan Detector Started")
print("Monitoring interface: enp0s8")
print("Database: netprotect.db")
print("Press CTRL+C to stop.\n")

try:
    sniff(
        iface="enp0s8",
        filter="tcp",
        prn=detect_port_scan,
        store=False
    )

except KeyboardInterrupt:
    print("\nNetProtect monitoring stopped.")

finally:
    database.close()















