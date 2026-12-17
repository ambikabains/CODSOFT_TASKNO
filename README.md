# Task 1 - Network Packet Analyzer

**CodSoft Cyber Security Internship**

## What it does

This is a Python application that captures live packets flowing over a
network, inspects them, and displays key details in an organized format:

- Source IP address
- Destination IP address
- Protocol (TCP / UDP / ICMP)
- Source and destination ports (for TCP/UDP)
- Packet length
- A safe preview of the packet's payload

It also logs every captured packet to a `captured_packets.csv` file so you
have a permanent record for your report/demo.

## How it works (explanation)

1. **Capturing packets — Scapy's `sniff()`**
   The core of the tool is Scapy's `sniff()` function. It puts the network
   interface into a mode where it can see every packet passing through it
   (not just packets addressed to this machine), and calls a function of
   ours — `process_packet()` — once for every packet it captures.

2. **Filtering with BPF syntax**
   Instead of capturing *everything*, we pass a filter (e.g. `"tcp"`,
   `"udp"`, `"icmp"`, `"port 80"`) using standard Berkeley Packet Filter
   (BPF) syntax — the same filter language used by tools like Wireshark
   and tcpdump — so we can narrow down what we capture.

3. **Reading the IP layer**
   Every packet is made of layers (like an onion): Ethernet → IP →
   TCP/UDP/ICMP → payload. We check `packet.haslayer(IP)` to confirm the
   packet has an IP layer, then pull out `.src` and `.dst` to get the
   source and destination IP addresses.

4. **Identifying the protocol**
   The IP layer stores the protocol as a number (defined by IANA), not a
   name — e.g. `6` = TCP, `17` = UDP, `1` = ICMP. We map these numbers to
   readable names using a dictionary.

5. **Extracting ports**
   If the packet is TCP or UDP, it has its own layer inside the IP layer
   that contains a source port and destination port — these tell us which
   application/service is talking (e.g. port 443 = HTTPS).

6. **Payload preview**
   If the packet is carrying raw data (`Raw` layer), we take the first
   40 bytes and print only the printable characters, replacing anything
   non-printable with a dot — this avoids dumping unreadable binary
   garbage to the screen.

7. **Presenting the data clearly**
   Every captured packet is printed to the console in a labeled,
   easy-to-read block, and simultaneously appended as a row to a CSV
   file — so the same data can be reviewed later, opened in Excel, or
   used as evidence/screenshots in the internship report.

## How to run it

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run (requires admin/root privileges to capture raw packets)

# Windows (run terminal as Administrator):
python packet_analyzer.py

# Linux / Mac:
sudo python3 packet_analyzer.py
```

### Optional arguments

| Flag | Description | Example |
|------|-------------|---------|
| `-c`, `--count` | Number of packets to capture (0 = unlimited) | `-c 50` |
| `-f`, `--filter` | BPF filter for what traffic to capture | `-f "tcp"` |
| `-i`, `--interface` | Specific network interface to use | `-i "Wi-Fi"` |

Example:
```bash
sudo python3 packet_analyzer.py -c 30 -f "tcp or udp"
```

## Program output
<img width="1920" height="1020" alt="Screenshot (122)" src="https://github.com/user-attachments/assets/4496598d-ad13-416b-86db-18dd95baa0e9" />
<img width="1920" height="916" alt="Screenshot (121)" src="https://github.com/user-attachments/assets/5b75a4f7-eb50-4b6a-bfe9-ddd0904d91c0" />
<img width="1920" height="916" alt="Screenshot (120)" src="https://github.com/user-attachments/assets/8e2d79b6-27ad-476b-b33e-b85d78256dce" />
<img width="1920" height="914" alt="Screenshot (119)" src="https://github.com/user-attachments/assets/619b5a12-c2c4-4e48-bcf2-57a515681ccf" />
<img width="1920" height="914" alt="Screenshot (118)" src="https://github.com/user-attachments/assets/3ddf9b51-f9a1-44d0-a80b-1a0e43876a5f" />
<img width="1920" height="848" alt="Screenshot (117)" src="https://github.com/user-attachments/assets/fe355039-33b2-4af0-80bf-844ad863ab7f" />
<img width="1920" height="1015" alt="Screenshot (116)" src="https://github.com/user-attachments/assets/c8231e22-5176-43cf-960b-f8ad97f14d1b" />



## Requirements

- Python 3.8+
- [Scapy](https://scapy.net/) (`pip install scapy`)
- **Windows only:** [Npcap](https://npcap.com/) must be installed for Scapy
  to capture packets at a low level.
- Administrator / root privileges (packet sniffing reads raw network
  traffic, which the OS restricts to privileged users).

## Notes

- This tool is for **educational purposes only**, built as part of the
  CodSoft Cyber Security Internship, to demonstrate understanding of
  network communication and protocol behavior.
- Always ensure you have permission to capture traffic on the network
  you're testing on.
