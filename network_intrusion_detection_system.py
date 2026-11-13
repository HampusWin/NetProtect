import csv
import queue
import sqlite3
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list
except ImportError:
    sniff = IP = TCP = UDP = ICMP = None
    get_if_list = None


APP_DIR = Path(__file__).resolve().parent
DATABASE_PATH = APP_DIR / "nids_alerts.db"

#Detection thresholds. These are starting values for a small home lab
SCAN_WINDOW_SECONDS = 60
SCAN_UNIQUE_PORT_THRESHOLD = 15
REPEAT_WINDOW_SECONDS = 30
REPEAT_ATTEMPT_THRESHOLD = 10
ICMP_WINDOW_SECONDS = 10
ICMP_THRESHOLD = 30
MAX_RECENT_PACKETS = 250


def timestamp_now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class AlertDatabase:
    """Small SQLite database used to store detection alerts."""

    def __init__(self, database_path):
        self.database_path = str(database_path)
        self.lock = threading.Lock()
        self.create_table()

    def connect(self):
        return sqlite3.connect(self.database_path, timeout=10)

    def create_table(self):
        with self.lock, self.connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    source_ip TEXT,
                    destination_ip TEXT,
                    details TEXT
                )
                """
            )
            connection.commit()

    def add_alert(self, alert):
        with self.lock, self.connect() as connection:
            connection.execute(
                """
                INSERT INTO alerts
                (timestamp, severity, alert_type, source_ip, destination_ip, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["timestamp"],
                    alert["severity"],
                    alert["alert_type"],
                    alert["source_ip"],
                    alert["destination_ip"],
                    alert["details"],
                ),
            )
            connection.commit()

    def get_recent_alerts(self, limit=200):
        with self.lock, self.connect() as connection:
            rows = connection.execute(
                """
                SELECT id, timestamp, severity, alert_type,
                       source_ip, destination_ip, details
                FROM alerts
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return rows

    def export_csv(self, destination):
        rows = self.get_recent_alerts(limit=1000000)
        with open(destination, "w", newline="", encoding="utf-8") as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(
                [
                    "ID", "Timestamp", "Severity", "Alert type",
                    "Source IP", "Destination IP", "Details"
                ]
            )
            writer.writerows(rows)


class DetectionEngine:
    """Rule-based detection for a few common network behaviours."""

    def __init__(self, output_queue, database):
        self.output_queue = output_queue
        self.database = database
        self.lock = threading.Lock()

        #source IP -> deque of (time, destination port)
        self.scan_activity = defaultdict(deque)

        #(source IP, destination IP, destination port) -> deque of times
        self.connection_activity = defaultdict(deque)

        #source IP -> deque of ICMP packet times
        self.icmp_activity = defaultdict(deque)

        #Prevent the same rule from generating alerts continuously.
        self.last_alert_time = {}

    def emit_alert(self, severity, alert_type, source_ip, destination_ip, details):
        now = time.time()
        alert_key = (alert_type, source_ip, destination_ip)

        #Suppress repeated identical alerts for 60 seconds.
        if now - self.last_alert_time.get(alert_key, 0) < 60:
            return

        self.last_alert_time[alert_key] = now
        alert = {
            "timestamp": timestamp_now(),
            "severity": severity,
            "alert_type": alert_type,
            "source_ip": source_ip or "",
            "destination_ip": destination_ip or "",
            "details": details,
        }

        try:
            self.database.add_alert(alert)
        except sqlite3.Error as error:
            self.output_queue.put(("status", f"Database error while saving alert: {error}"))

        self.output_queue.put(("alert", alert))

    @staticmethod
    def remove_old_entries(activity, cutoff):
        while activity and activity[0][0] < cutoff:
            activity.popleft()

    def inspect_packet(self, packet):
        if IP not in packet:
            return

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        protocol = "Other"
        source_port = ""
        destination_port = ""
        flags = ""

        if TCP in packet:
            protocol = "TCP"
            source_port = int(packet[TCP].sport)
            destination_port = int(packet[TCP].dport)
            flags = str(packet[TCP].flags)
        elif UDP in packet:
            protocol = "UDP"
            source_port = int(packet[UDP].sport)
            destination_port = int(packet[UDP].dport)
        elif ICMP in packet:
            protocol = "ICMP"

        packet_info = {
            "timestamp": timestamp_now(),
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol,
            "source_port": source_port,
            "destination_port": destination_port,
            "flags": flags,
        }
        self.output_queue.put(("packet", packet_info))

        current_time = time.time()

        with self.lock:
            #A TCP SYN packet without ACK is a connection initiation.
            #Many legitimate applications generate SYN packets, so this
            #rule only alerts after a configurable number of unique ports.
            if TCP in packet and "S" in flags and "A" not in flags:
                activity = self.scan_activity[source_ip]
                activity.append((current_time, destination_port))
                self.remove_old_entries(activity, current_time - SCAN_WINDOW_SECONDS)

                unique_ports = {port for _, port in activity}
                if len(unique_ports) >= SCAN_UNIQUE_PORT_THRESHOLD:
                    self.emit_alert(
                        "High",
                        "Possible TCP port scan",
                        source_ip,
                        destination_ip,
                        (
                            f"{len(unique_ports)} different destination ports "
                            f"observed from {source_ip} within "
                            f"{SCAN_WINDOW_SECONDS} seconds."
                        ),
                    )

                #Count repeated attempts to the same destination.
                key = (source_ip, destination_ip, destination_port)
                attempts = self.connection_activity[key]
                attempts.append(current_time)
                while attempts and attempts[0] < current_time - REPEAT_WINDOW_SECONDS:
                    attempts.popleft()

                if len(attempts) >= REPEAT_ATTEMPT_THRESHOLD:
                    self.emit_alert(
                        "Medium",
                        "Repeated TCP connection attempts",
                        source_ip,
                        destination_ip,
                        (
                            f"{len(attempts)} TCP SYN attempts to destination "
                            f"port {destination_port} within "
                            f"{REPEAT_WINDOW_SECONDS} seconds."
                        ),
                    )

            #ICMP bursts can be worth investigating, but are not proof of attack.
            if ICMP in packet:
                activity = self.icmp_activity[source_ip]
                activity.append((current_time, 0))
                self.remove_old_entries(activity, current_time - ICMP_WINDOW_SECONDS)

                if len(activity) >= ICMP_THRESHOLD:
                    self.emit_alert(
                        "Low",
                        "High volume of ICMP traffic",
                        source_ip,
                        destination_ip,
                        (
                            f"{len(activity)} ICMP packets observed from "
                            f"{source_ip} within {ICMP_WINDOW_SECONDS} seconds."
                        ),
                    )


class NetworkMonitor:
    """Runs Scapy packet capture in a background thread."""

    def __init__(self, output_queue, detection_engine):
        self.output_queue = output_queue
        self.detection_engine = detection_engine
        self.stop_event = threading.Event()
        self.capture_thread = None

    def start(self, interface=None):
        if sniff is None:
            self.output_queue.put(
                ("error", "Scapy is not installed. Install it with: pip install scapy")
            )
            return

        if self.capture_thread and self.capture_thread.is_alive():
            self.output_queue.put(("status", "Monitoring is already running."))
            return

        self.stop_event.clear()
        self.capture_thread = threading.Thread(
            target=self.capture_loop,
            args=(interface,),
            daemon=True,
        )
        self.capture_thread.start()

    def capture_loop(self, interface):
        self.output_queue.put(("status", "Starting packet capture..."))

        try:
            while not self.stop_event.is_set():
                sniff(
                    iface=interface or None,
                    filter="ip",
                    prn=self.detection_engine.inspect_packet,
                    store=False,
                    timeout=1,
                    stop_filter=lambda packet: self.stop_event.is_set(),
                )
            self.output_queue.put(("status", "Monitoring stopped."))
        except Exception as error:
            self.output_queue.put(
                (
                    "error",
                    "Packet capture failed. On Windows, install Npcap and run "
                    "the program as Administrator. On Linux, packet capture may "
                    f"require elevated privileges. Details: {error}",
                )
            )

    def stop(self):
        self.stop_event.set()


class NIDSApplication:
    def __init__(self, root):
        self.root = root
        self.root.title("NetProtect")
        self.root.geometry("1180x720")
        self.root.minsize(900, 550)

        self.output_queue = queue.Queue()
        self.database = AlertDatabase(DATABASE_PATH)
        self.detection_engine = DetectionEngine(self.output_queue, self.database)
        self.monitor = NetworkMonitor(self.output_queue, self.detection_engine)

        self.packet_count = 0
        self.alert_count = 0

        self.build_interface()
        self.load_saved_alerts()
        self.refresh_queue()
        self.root.protocol("WM_DELETE_WINDOW", self.close_application)

    def build_interface(self):
        header = ttk.Frame(self.root, padding=12)
        header.pack(fill="x")

        ttk.Label(
            header,
            text="Network Intrusion Detection System",
            font=("Segoe UI", 17, "bold"),
        ).pack(side="left")

        self.status_var = tk.StringVar(value="Status: Not monitoring")
        ttk.Label(header, textvariable=self.status_var).pack(side="right")

        controls = ttk.LabelFrame(self.root, text="Monitoring controls", padding=10)
        controls.pack(fill="x", padx=12, pady=5)

        ttk.Label(controls, text="Network interface:").pack(side="left")

        self.interface_var = tk.StringVar(value="Default interface")
        self.interface_box = ttk.Combobox(
            controls,
            textvariable=self.interface_var,
            state="readonly",
            width=48,
        )
        self.interface_box.pack(side="left", padx=8)

        interfaces = ["Default interface"]
        if get_if_list:
            try:
                interfaces.extend(get_if_list())
            except Exception:
                pass
        self.interface_box["values"] = interfaces

        ttk.Button(
            controls, text="Start monitoring", command=self.start_monitoring
        ).pack(side="left", padx=5)

        ttk.Button(
            controls, text="Stop monitoring", command=self.stop_monitoring
        ).pack(side="left", padx=5)

        ttk.Button(
            controls, text="Export alerts to CSV", command=self.export_alerts
        ).pack(side="right", padx=5)

        summary = ttk.Frame(self.root, padding=(12, 5))
        summary.pack(fill="x")

        self.packet_var = tk.StringVar(value="Packets observed: 0")
        self.alert_var = tk.StringVar(value="New alerts: 0")
        ttk.Label(summary, textvariable=self.packet_var).pack(side="left", padx=8)
        ttk.Label(summary, textvariable=self.alert_var).pack(side="left", padx=20)

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=12, pady=8)

        traffic_tab = ttk.Frame(notebook, padding=8)
        alerts_tab = ttk.Frame(notebook, padding=8)
        notebook.add(traffic_tab, text="Recent network traffic")
        notebook.add(alerts_tab, text="Security alerts")

        self.packet_tree = self.create_tree(
            traffic_tab,
            columns=(
                "time", "source", "destination", "protocol",
                "source_port", "destination_port", "flags"
            ),
            headings=(
                "Time", "Source IP", "Destination IP", "Protocol",
                "Source port", "Destination port", "TCP flags"
            ),
            widths=(145, 140, 140, 80, 90, 110, 90),
        )

        self.alert_tree = self.create_tree(
            alerts_tab,
            columns=("time", "severity", "type", "source", "destination", "details"),
            headings=("Time", "Severity", "Alert type", "Source IP",
                      "Destination IP", "Details"),
            widths=(145, 75, 190, 130, 130, 400),
        )

        footer = ttk.Label(
            self.root,
            text=(
                "Use only on networks you own or are authorised to monitor. "
                "Alerts indicate activity to investigate, not confirmed attacks."
            ),
            padding=8,
        )
        footer.pack(fill="x")

    @staticmethod
    def create_tree(parent, columns, headings, widths):
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)

        tree = ttk.Treeview(frame, columns=columns, show="headings")
        vertical_scroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        horizontal_scroll = ttk.Scrollbar(
            frame, orient="horizontal", command=tree.xview
        )
        tree.configure(
            yscrollcommand=vertical_scroll.set,
            xscrollcommand=horizontal_scroll.set,
        )

        for column, heading, width in zip(columns, headings, widths):
            tree.heading(column, text=heading)
            tree.column(column, width=width, minwidth=65, anchor="w")

        tree.grid(row=0, column=0, sticky="nsew")
        vertical_scroll.grid(row=0, column=1, sticky="ns")
        horizontal_scroll.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return tree

    def start_monitoring(self):
        selected = self.interface_var.get()
        interface = None if selected == "Default interface" else selected
        self.monitor.start(interface)
        self.status_var.set("Status: Starting...")

    def stop_monitoring(self):
        self.monitor.stop()
        self.status_var.set("Status: Stopping...")

    def load_saved_alerts(self):
        for row in reversed(self.database.get_recent_alerts()):
            self.alert_tree.insert(
                "", "end",
                values=(row[1], row[2], row[3], row[4], row[5], row[6])
            )

    def refresh_queue(self):
        try:
            while True:
                item_type, data = self.output_queue.get_nowait()

                if item_type == "packet":
                    self.packet_count += 1
                    self.packet_var.set(f"Packets observed: {self.packet_count}")
                    self.packet_tree.insert(
                        "", "end",
                        values=(
                            data["timestamp"],
                            data["source_ip"],
                            data["destination_ip"],
                            data["protocol"],
                            data["source_port"],
                            data["destination_port"],
                            data["flags"],
                        ),
                    )
                    children = self.packet_tree.get_children()
                    if len(children) > MAX_RECENT_PACKETS:
                        self.packet_tree.delete(children[0])

                elif item_type == "alert":
                    self.alert_count += 1
                    self.alert_var.set(f"New alerts: {self.alert_count}")
                    self.alert_tree.insert(
                        "", 0,
                        values=(
                            data["timestamp"],
                            data["severity"],
                            data["alert_type"],
                            data["source_ip"],
                            data["destination_ip"],
                            data["details"],
                        ),
                    )

                elif item_type == "status":
                    self.status_var.set(f"Status: {data}")

                elif item_type == "error":
                    self.status_var.set("Status: Capture error")
                    messagebox.showerror("Monitoring error", data)

        except queue.Empty:
            pass

        self.root.after(200, self.refresh_queue)

    def export_alerts(self):
        destination = filedialog.asksaveasfilename(
            title="Export security alerts",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="nids_alerts.csv",
        )
        if not destination:
            return

        try:
            self.database.export_csv(destination)
            messagebox.showinfo("Export complete", f"Alerts exported to:\n{destination}")
        except OSError as error:
            messagebox.showerror("Export failed", str(error))

    def close_application(self):
        self.monitor.stop()
        self.root.destroy()


def main():
    if sniff is None:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(
            "Missing dependency",
            "Scapy is not installed.\n\n"
            "Open Command Prompt and run:\n"
            "py -m pip install scapy\n\n"
            "Then start this program again.",
        )
        root.destroy()
        return

    root = tk.Tk()
    NIDSApplication(root)
    root.mainloop()


if __name__ == "__main__":
    main()
