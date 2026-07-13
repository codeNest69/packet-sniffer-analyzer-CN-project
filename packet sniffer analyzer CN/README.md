# Packet Sniffer and Network Traffic Analyzer

**Course:** Computer Networks (CS305)  
**Semester:** 3rd Semester | Spring 2026  
**Instructor:** Ms. Poma Panezai  
**Department:** Computer Science, Faculty of ICT, BUITEMS  

---

## Project Overview

This is a Python-based network packet sniffer and traffic analyzer built as part of the 3rd Semester Computer Networks course. The tool captures live network packets, extracts useful information such as IP addresses, ports, and protocols, analyzes the traffic, saves it to a CSV file, and generates visual graphs.

---

## Objectives

- Capture live network packets using Python and Scapy
- Extract packet details: source IP, destination IP, ports, protocol, and size
- Save captured data to a CSV file
- Analyze traffic and display statistics
- Generate graphs for protocol distribution and top IPs
- Read packets from existing PCAP files

---

## Features

| Feature | Description |
|--------|-------------|
| Live Capture | Capture packets in real time from the network interface |
| PCAP Reader | Read packets from a saved Wireshark .pcap file |
| Traffic Analysis | Count protocols, top IPs, top ports |
| CSV Export | Save all captured packets to `data/captured_packets.csv` |
| Graph Generation | Bar chart, pie chart, source IPs, destination ports |
| Packet Filtering | Filter by protocol, IP address, or port |
| Menu Interface | Simple numbered menu in the terminal |

---

## Folder Structure

```
packet-sniffer-network-analyzer/
│
├── main.py                  # Entry point — runs the menu
├── packet_sniffer.py        # Captures and processes packets (Scapy)
├── analyzer.py              # Traffic statistics and analysis (Pandas)
├── csv_export.py            # Saves packets to CSV
├── visualizer.py            # Generates graphs (Matplotlib)
├── utils.py                 # Helper functions (banner, menus, formatting)
│
├── requirements.txt         # Required Python libraries
├── README.md                # This file
│
├── data/
│   └── captured_packets.csv # Saved packet records
│
├── graphs/
│   ├── protocol_distribution_bar.png
│   ├── protocol_distribution_pie.png
│   ├── top_source_ips.png
│   └── top_destination_ports.png
│
├── screenshots/             # Add your screenshots here
└── report/                  # Add your final report PDF here
```

---

## Installation

### Step 1: Install Python
Download Python 3.10 or newer from https://python.org

### Step 2: Install Wireshark (Optional but Recommended)
Download from https://www.wireshark.org — useful for verifying captured packets.

On Windows, Wireshark also installs **Npcap**, which Scapy needs for live capture.

### Step 3: Install Python Libraries

```bash
pip install -r requirements.txt
```

This installs:
- `scapy` — for packet capture
- `pandas` — for data analysis
- `matplotlib` — for graphs

---

## How to Run

### On Linux / macOS (requires sudo for live capture):
```bash
sudo python3 main.py
```

### On Windows (run as Administrator):
```bash
python main.py
```

> **Note:** Live packet capture requires Administrator/root permissions because it accesses the raw network interface. If you do not have these permissions, use Option 6 (Read PCAP File) instead.

---

## Menu Options

```
========================================
          MAIN MENU
========================================
  [1] Start Packet Capture
  [2] Stop Capture
  [3] Analyze Traffic
  [4] Export to CSV
  [5] Generate Graphs
  [6] Read PCAP File
  [7] Filter Packets
  [8] Exit
```

---

## Sample Console Output

```
  [ 1] 2026-06-28 10:00:01  192.168.1.5        -> 142.250.80.46      TCP     74 bytes
  [ 2] 2026-06-28 10:00:01  142.250.80.46      -> 192.168.1.5        TCP     1514 bytes
  [ 3] 2026-06-28 10:00:02  192.168.1.5        -> 8.8.8.8            UDP     73 bytes
  [ 4] 2026-06-28 10:00:02  8.8.8.8            -> 192.168.1.5        UDP     120 bytes
  [ 5] 2026-06-28 10:00:03  192.168.1.5        -> 192.168.1.1        ICMP    84 bytes
```

## Sample Analysis Output

```
  ============================================================
          TRAFFIC ANALYSIS SUMMARY
  ============================================================

  Total Packets Captured                             20
  Total Data Transferred                          12345 bytes

  --- Protocol Breakdown ---
  Protocol             Count  Percentage
  TCP                     14       70.0%
  UDP                      4       20.0%
  ICMP                     2       10.0%

  --- Top Source IP Addresses ---
  IP Address                  Packets
  192.168.1.5                      12
  192.168.1.10                      3
  142.250.80.46                     2

  --- Most Common Destination Ports ---
  Port       Service              Packets
  443        HTTPS                      8
  53         DNS                        4
  80         HTTP                       2
```

---

## Libraries Used

| Library | Purpose |
|---------|---------|
| `scapy` | Packet capture and analysis |
| `pandas` | Data processing and statistics |
| `matplotlib` | Graph and chart generation |
| `csv` | Writing CSV files |
| `datetime` | Timestamping packets |
| `collections` | Counting protocols and IPs |
| `threading` | Background capture thread |

---

## Screenshots

> Add your screenshots to the `screenshots/` folder.

---

## Group Members

| Name | Student ID | Contribution |
|------|-----------|-------------|
| Member 1 | | Packet Capture Module |
| Member 2 | | Analysis & CSV Export |
| Member 3 | | Graphs & Report |

---

## References

- Scapy Documentation: https://scapy.readthedocs.io
- Python CSV Module: https://docs.python.org/3/library/csv.html
- Matplotlib Docs: https://matplotlib.org/stable/
- Pandas Docs: https://pandas.pydata.org/docs/
- Wireshark: https://www.wireshark.org
