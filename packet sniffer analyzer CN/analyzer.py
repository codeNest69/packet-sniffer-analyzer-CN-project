# ============================================================
# analyzer.py
# Analyzes the captured packet data and produces statistics.
# Uses the Collections module for counting and Pandas for data.
# ============================================================

import pandas as pd
from collections import Counter


class TrafficAnalyzer:
    """
    This class takes the list of captured packet dictionaries
    and performs traffic analysis on them.

    Analysis includes:
    - Protocol counts (TCP, UDP, ICMP, etc.)
    - Top Source IPs
    - Top Destination IPs
    - Most used Destination Ports
    """

    def __init__(self, packet_list):
        """
        Initialize the analyzer with a list of packet records.

        We convert the list of dictionaries into a Pandas DataFrame.
        Why Pandas?
        - Makes it very easy to filter, count, and sort data
        - Works great with tabular data like our packet records
        """
        self.df = pd.DataFrame(packet_list)

    def get_total_packets(self):
        """Return the total number of captured packets."""
        return len(self.df)

    def get_protocol_counts(self):
        """
        Count how many packets belong to each protocol.
        Returns a dictionary like: {"TCP": 40, "UDP": 15, "ICMP": 5}
        """
        if "Protocol" not in self.df.columns:
            return {}

        # value_counts() counts how many times each protocol appears
        counts = self.df["Protocol"].value_counts()
        return counts.to_dict()

    def get_top_src_ips(self, top_n=5):
        """
        Find the top N most active source IP addresses.
        This tells us which IPs are sending the most packets.

        Parameters:
            top_n (int): How many top IPs to return (default 5)
        """
        if "Src_IP" not in self.df.columns:
            return {}

        # Filter out N/A values, then count
        valid = self.df[self.df["Src_IP"] != "N/A"]["Src_IP"]
        counts = valid.value_counts().head(top_n)
        return counts.to_dict()

    def get_top_dst_ips(self, top_n=5):
        """
        Find the top N most common destination IP addresses.
        This tells us which servers or hosts are receiving the most packets.
        """
        if "Dst_IP" not in self.df.columns:
            return {}

        valid = self.df[self.df["Dst_IP"] != "N/A"]["Dst_IP"]
        counts = valid.value_counts().head(top_n)
        return counts.to_dict()

    def get_top_dst_ports(self, top_n=5):
        """
        Find the most commonly used destination ports.
        This helps identify what services/applications are being used.
        Common ports:
            80  = HTTP
            443 = HTTPS
            53  = DNS
            22  = SSH
        """
        if "Dst_Port" not in self.df.columns:
            return {}

        # Filter out N/A values and convert to numeric
        valid = self.df[self.df["Dst_Port"] != "N/A"]["Dst_Port"]
        valid = pd.to_numeric(valid, errors="coerce").dropna()
        counts = valid.value_counts().head(top_n)
        return {int(k): int(v) for k, v in counts.items()}

    def get_total_bytes(self):
        """
        Calculate total data transferred in bytes.
        """
        if "Size" not in self.df.columns:
            return 0
        return int(self.df["Size"].sum())

    def display_summary(self):
        """
        Print a nicely formatted summary of the traffic analysis.
        This is what the user sees when they choose 'Analyze Traffic'.
        """
        total = self.get_total_packets()
        protocol_counts = self.get_protocol_counts()
        top_src = self.get_top_src_ips()
        top_dst = self.get_top_dst_ips()
        top_ports = self.get_top_dst_ports()
        total_bytes = self.get_total_bytes()

        # -------------------------------------------------------
        # Print the analysis summary in a clean table format
        # -------------------------------------------------------
        print("\n")
        print("  " + "=" * 60)
        print("          TRAFFIC ANALYSIS SUMMARY")
        print("  " + "=" * 60)

        # --- General Stats ---
        print(f"\n  {'Total Packets Captured':<35} {total:>10}")
        print(f"  {'Total Data Transferred':<35} {total_bytes:>10} bytes")

        # --- Protocol Breakdown ---
        print(f"\n  {'--- Protocol Breakdown ---':}")
        print(f"  {'-'*45}")
        print(f"  {'Protocol':<20} {'Count':>10} {'Percentage':>12}")
        print(f"  {'-'*45}")

        for proto, count in sorted(protocol_counts.items(), key=lambda x: -x[1]):
            pct = (count / total * 100) if total > 0 else 0
            print(f"  {proto:<20} {count:>10} {pct:>11.1f}%")

        # Explicitly show zero for protocols not captured
        for proto in ["TCP", "UDP", "ICMP"]:
            if proto not in protocol_counts:
                print(f"  {proto:<20} {'0':>10} {'0.0%':>12}")

        # --- Top Source IPs ---
        print(f"\n  {'--- Top Source IP Addresses ---'}")
        print(f"  {'-'*45}")
        print(f"  {'IP Address':<30} {'Packets':>10}")
        print(f"  {'-'*45}")

        if top_src:
            for ip, count in top_src.items():
                print(f"  {ip:<30} {count:>10}")
        else:
            print("  No IP data available.")

        # --- Top Destination IPs ---
        print(f"\n  {'--- Top Destination IP Addresses ---'}")
        print(f"  {'-'*45}")
        print(f"  {'IP Address':<30} {'Packets':>10}")
        print(f"  {'-'*45}")

        if top_dst:
            for ip, count in top_dst.items():
                print(f"  {ip:<30} {count:>10}")
        else:
            print("  No destination IP data available.")

        # --- Top Destination Ports ---
        print(f"\n  {'--- Most Common Destination Ports ---'}")
        print(f"  {'-'*50}")
        print(f"  {'Port':<10} {'Service':<20} {'Packets':>10}")
        print(f"  {'-'*50}")

        # Common port-to-service mapping for readability
        port_services = {
            80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH",
            21: "FTP", 25: "SMTP", 110: "POP3", 143: "IMAP",
            3306: "MySQL", 5432: "PostgreSQL", 8080: "HTTP-Alt",
            3389: "RDP", 23: "Telnet", 67: "DHCP", 123: "NTP"
        }

        if top_ports:
            for port, count in top_ports.items():
                service = port_services.get(port, "Unknown")
                print(f"  {port:<10} {service:<20} {count:>10}")
        else:
            print("  No port data available.")

        print("\n  " + "=" * 60 + "\n")
