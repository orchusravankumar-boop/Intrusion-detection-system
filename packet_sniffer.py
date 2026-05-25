from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP
from collections import defaultdict
import time

# Track scanned ports
scan_tracker = defaultdict(list)

# Settings
PORT_SCAN_THRESHOLD = 10
TIME_WINDOW = 10

# Log file
LOG_FILE = "alerts.log"


def save_alert(message):

    with open(LOG_FILE, "a") as file:

        file.write(message + "\n")


def detect_port_scan(source_ip, scanned_port):

    current_time = time.time()

    # Store scanned ports
    scan_tracker[source_ip].append((scanned_port, current_time))

    # Remove old entries
    scan_tracker[source_ip] = [

        (port, timestamp)

        for port, timestamp in scan_tracker[source_ip]

        if current_time - timestamp <= TIME_WINDOW
    ]

    # Unique ports
    unique_ports = set(

        port for port, timestamp in scan_tracker[source_ip]
    )

    print(f"[DEBUG] {source_ip} scanned ports: {unique_ports}")

    # Detect scan
    if len(unique_ports) >= PORT_SCAN_THRESHOLD:

        alert_message = (
            f"[{time.ctime(current_time)}] "
            f"PORT SCAN DETECTED from {source_ip} | "
            f"Ports: {sorted(unique_ports)}"
        )

        print("\n🚨 PORT SCAN ALERT DETECTED 🚨")
        print(f"Suspicious IP : {source_ip}")
        print(f"Scanned Ports : {sorted(unique_ports)}")
        print(f"Time           : {time.ctime(current_time)}")

        # Save to log file
        save_alert(alert_message)

        print("\n✅ Alert saved to alerts.log")

        # Clear tracker
        scan_tracker[source_ip].clear()


def packet_callback(packet):

    if packet.haslayer(IP):

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        protocol = "OTHER"
        source_port = "N/A"
        destination_port = "N/A"

        # TCP
        if packet.haslayer(TCP):

            protocol = "TCP"

            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport

            # Detect SYN packets
            if packet[TCP].flags == "S":

                detect_port_scan(
                    source_ip,
                    destination_port
                )

        # UDP
        elif packet.haslayer(UDP):

            protocol = "UDP"

            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport

        print("\n===== PACKET DETECTED =====")

        print(f"Source IP        : {source_ip}")
        print(f"Destination IP   : {destination_ip}")
        print(f"Protocol         : {protocol}")
        print(f"Source Port      : {source_port}")
        print(f"Destination Port : {destination_port}")


print("Starting IDS Packet Sniffer...\n")

sniff(prn=packet_callback, store=False)