# ============================================================
# packet_sniffer.py
# Responsible for capturing live network packets using Scapy
# and extracting useful information from each packet.
# ============================================================

import datetime
from scapy.all import sniff, rdpcap, IP, TCP, UDP, ICMP, ARP


class PacketSniffer:
    """
    This class handles all packet capture operations.
    It uses Scapy to sniff packets from the network interface
    and stores extracted information in a list.
    """

    def __init__(self):
        # List to hold all captured packet records (as dictionaries)
        self.captured_packets = []

        # Flag to control the capture loop
        self._stop_flag = False

    def reset(self):
        """
        Clear all previously captured packets.
        Called before starting a fresh capture.
        """
        self.captured_packets = []
        self._stop_flag = False

    def stop_capture(self):
        """
        Signal the capture loop to stop.
        Scapy's sniff() function will stop when this flag is checked.
        """
        self._stop_flag = True

    def _process_packet(self, packet):
        """
        This function is called automatically by Scapy for EVERY packet captured.
        We extract the useful fields and store them as a dictionary.

        Why a dictionary?
        - Easy to convert to CSV later
        - Easy to work with in Pandas
        """

        # Stop if user requested stop
        if self._stop_flag:
            return

        # Start with default values
        record = {
            "Timestamp":  datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "Src_IP":     "N/A",
            "Dst_IP":     "N/A",
            "Src_Port":   "N/A",
            "Dst_Port":   "N/A",
            "Protocol":   "Other",
            "Size":       len(packet),   # Total packet size in bytes
        }

        # -------------------------------------------------------
        # Extract IP layer information
        # Not all packets have an IP layer (e.g., ARP packets)
        # -------------------------------------------------------
        if packet.haslayer(IP):
            record["Src_IP"] = packet[IP].src
            record["Dst_IP"] = packet[IP].dst

        # -------------------------------------------------------
        # Identify the transport layer protocol
        # TCP, UDP, ICMP are the most common ones
        # -------------------------------------------------------
        if packet.haslayer(TCP):
            record["Protocol"] = "TCP"
            record["Src_Port"] = packet[TCP].sport
            record["Dst_Port"] = packet[TCP].dport

        elif packet.haslayer(UDP):
            record["Protocol"] = "UDP"
            record["Src_Port"] = packet[UDP].sport
            record["Dst_Port"] = packet[UDP].dport

        elif packet.haslayer(ICMP):
            record["Protocol"] = "ICMP"

        elif packet.haslayer(ARP):
            record["Protocol"] = "ARP"

        # Save the record to our list
        self.captured_packets.append(record)

        # Print a summary line to the console so the user sees live output
        print(
            f"  [{len(self.captured_packets):>4}] "
            f"{record['Timestamp']}  "
            f"{record['Src_IP']:<18} -> {record['Dst_IP']:<18}  "
            f"{record['Protocol']:<6}  "
            f"{record['Size']} bytes"
        )

    def start_capture(self, packet_count=50, bpf_filter=None):
        """
        Start capturing live packets from the default network interface.

        Parameters:
            packet_count (int): How many packets to capture. 0 = unlimited.
            bpf_filter (str): Optional Berkeley Packet Filter string.
                              Examples: "tcp", "udp", "icmp", "port 80"

        Why Scapy's sniff()?
        - It's simple, powerful, and works on Windows/Linux/macOS
        - It calls our _process_packet function for every captured packet
        - The 'store=0' option means Scapy does NOT keep packets in memory
          (we save them ourselves in our list, which is more memory efficient)
        """
        self._stop_flag = False

        print(f"\n  {'='*60}")
        print(f"  Capturing packets... (count={packet_count or 'unlimited'})")
        print(f"  {'='*60}\n")
        print(f"  {'#':<6} {'Timestamp':<22} {'Src IP':<18}    {'Dst IP':<18}  {'Proto':<6}  Size")
        print(f"  {'-'*80}")

        try:
            sniff(
                prn=self._process_packet,    # Call this function for each packet
                count=packet_count,          # 0 = capture forever
                filter=bpf_filter,           # Optional BPF filter
                store=0,                     # Don't store raw packets in memory
                stop_filter=lambda p: self._stop_flag  # Stop when flag is set
            )
        except PermissionError:
            print("\n  [ERROR] Permission denied!")
            print("  On Linux/Mac: run with 'sudo python main.py'")
            print("  On Windows: run Command Prompt as Administrator")
        except OSError as e:
            print(f"\n  [ERROR] Network interface error: {e}")
            print("  Make sure you have a working network connection.")

        print(f"\n  Capture complete. {len(self.captured_packets)} packets captured.")

    def read_pcap_file(self, filepath):
        """
        Read packets from a saved .pcap file.
        This is useful for:
        - Testing without needing root/admin access
        - Analyzing captured files from Wireshark

        Parameters:
            filepath (str): Path to the .pcap file
        """
        try:
            packets = rdpcap(filepath)
            print(f"\n  Reading {len(packets)} packets from file...\n")
            print(f"  {'#':<6} {'Timestamp':<22} {'Src IP':<18}    {'Dst IP':<18}  {'Proto':<6}  Size")
            print(f"  {'-'*80}")

            for pkt in packets:
                self._process_packet(pkt)

        except FileNotFoundError:
            print(f"  [ERROR] File not found: {filepath}")
        except Exception as e:
            print(f"  [ERROR] Could not read PCAP file: {e}")
