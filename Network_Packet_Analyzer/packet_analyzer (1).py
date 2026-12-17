"""
Network Packet Analyzer
------------------------
CodSoft Cyber Security Internship - Task 1

A Python application that captures live network packets, inspects them,
and extracts key details such as source IP, destination IP, protocol type,
and payload data. Built using the Scapy library.

Author: Ambika Bains
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime
import csv
import argparse
import os

# ---------------------------------------------------------------------------
# Protocol number -> readable name mapping
# (IANA assigns numbers to protocols; Scapy gives us the raw number)
# ---------------------------------------------------------------------------
PROTOCOL_MAP = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

# Where captured packet summaries get logged for the report
LOG_FILE = "captured_packets.csv"

# Keeps a running count of how many packets we've processed
packet_count = 0


def init_log_file():
    """Create the CSV log file with headers if it doesn't already exist."""
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, mode="w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "No.", "Timestamp", "Source IP", "Destination IP",
                "Protocol", "Src Port", "Dst Port", "Length", "Payload Preview"
            ])


def get_ports(packet):
    """Return (source_port, destination_port) if the packet is TCP or UDP."""
    if packet.haslayer(TCP):
        return packet[TCP].sport, packet[TCP].dport
    elif packet.haslayer(UDP):
        return packet[UDP].sport, packet[UDP].dport
    return "-", "-"


def get_payload_preview(packet, max_len=40):
    """Return a short, safe preview of the packet's raw payload, if any."""
    if packet.haslayer(Raw):
        try:
            payload = bytes(packet[Raw].load)
            # Show printable characters only, replace the rest with a dot
            preview = "".join(
                chr(b) if 32 <= b <= 126 else "." for b in payload[:max_len]
            )
            return preview
        except Exception:
            return "<binary data>"
    return "-"


def process_packet(packet):
    """
    Callback function executed by Scapy for every captured packet.
    Extracts, displays, and logs the relevant details.
    """
    global packet_count

    if not packet.haslayer(IP):
        return  # We only care about IP traffic for this analyzer

    packet_count += 1
    ip_layer = packet[IP]

    src_ip = ip_layer.src
    dst_ip = ip_layer.dst
    proto_num = ip_layer.proto
    proto_name = PROTOCOL_MAP.get(proto_num, f"OTHER({proto_num})")
    length = len(packet)
    src_port, dst_port = get_ports(packet)
    payload_preview = get_payload_preview(packet)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ---- Console output ----
    print(f"[{packet_count}] {timestamp}")
    print(f"    Source IP      : {src_ip}")
    print(f"    Destination IP : {dst_ip}")
    print(f"    Protocol       : {proto_name}")
    print(f"    Src/Dst Port   : {src_port} -> {dst_port}")
    print(f"    Length         : {length} bytes")
    print(f"    Payload        : {payload_preview}")
    print("-" * 60)

    # ---- Log to CSV for the report ----
    with open(LOG_FILE, mode="a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            packet_count, timestamp, src_ip, dst_ip,
            proto_name, src_port, dst_port, length, payload_preview
        ])


def main():
    parser = argparse.ArgumentParser(
        description="A simple Network Packet Analyzer built with Scapy."
    )
    parser.add_argument(
        "-c", "--count", type=int, default=20,
        help="Number of packets to capture (default: 20). Use 0 for unlimited."
    )
    parser.add_argument(
        "-f", "--filter", type=str, default="ip",
        help="BPF filter string, e.g. 'tcp', 'udp', 'icmp', 'port 80' (default: 'ip')"
    )
    parser.add_argument(
        "-i", "--interface", type=str, default=None,
        help="Network interface to sniff on (default: Scapy auto-selects one)"
    )
    args = parser.parse_args()

    init_log_file()

    print("=" * 60)
    print(" Network Packet Analyzer - CodSoft Cyber Security Task 1")
    print("=" * 60)
    print(f"Capturing {'unlimited' if args.count == 0 else args.count} packets "
          f"| Filter: '{args.filter}' | Logging to: {LOG_FILE}\n")

    try:
        sniff(
            filter=args.filter,
            prn=process_packet,
            count=(args.count if args.count > 0 else 0),
            iface=args.interface,
        )
    except PermissionError:
        print("ERROR: Packet capture requires administrator/root privileges.")
        print("Run this script with 'sudo' (Linux/Mac) or as Administrator (Windows).")
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    print(f"\nDone. Captured {packet_count} packet(s). See '{LOG_FILE}' for the full log.")


if __name__ == "__main__":
    main()
