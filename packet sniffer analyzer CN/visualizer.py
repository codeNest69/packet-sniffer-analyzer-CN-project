# ============================================================
# visualizer.py
# Generates graphs and charts from captured packet data.
# Uses Matplotlib, which is a popular Python graphing library.
# ============================================================

import os
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from collections import Counter
import pandas as pd


class TrafficVisualizer:
    """
    This class creates visual charts from the captured packet data.

    Graphs generated:
    1. Protocol Distribution Bar Chart
    2. Protocol Distribution Pie Chart
    3. Top Source IPs Bar Chart
    4. Top Destination Ports Bar Chart
    """

    # Graphs are saved in the graphs/ folder
    OUTPUT_DIR = "graphs"

    def __init__(self, packet_list):
        """
        Initialize with the list of packet records and set up the output folder.
        """
        self.packet_list = packet_list
        self.df = pd.DataFrame(packet_list)

        # Create graphs folder if it doesn't exist
        if not os.path.exists(self.OUTPUT_DIR):
            os.makedirs(self.OUTPUT_DIR)

        # Color scheme for the charts — nice and professional
        self.colors = ["#2196F3", "#4CAF50", "#FF5722", "#9C27B0",
                       "#FF9800", "#00BCD4", "#795548", "#607D8B"]

    def _get_protocol_counts(self):
        """
        Count packets per protocol.
        Returns a dict like: {"TCP": 45, "UDP": 20, "ICMP": 5}
        """
        if "Protocol" not in self.df.columns:
            return {}
        return self.df["Protocol"].value_counts().to_dict()

    def _get_top_src_ips(self, top_n=10):
        """
        Get top N source IPs by packet count.
        """
        if "Src_IP" not in self.df.columns:
            return {}
        valid = self.df[self.df["Src_IP"] != "N/A"]["Src_IP"]
        return valid.value_counts().head(top_n).to_dict()

    def _get_top_dst_ports(self, top_n=10):
        """
        Get top N destination ports by usage count.
        """
        if "Dst_Port" not in self.df.columns:
            return {}
        valid = self.df[self.df["Dst_Port"] != "N/A"]["Dst_Port"]
        valid = pd.to_numeric(valid, errors="coerce").dropna().astype(int)
        return valid.value_counts().head(top_n).to_dict()

    def plot_protocol_bar_chart(self):
        """
        Generate a bar chart showing how many packets each protocol has.

        Why bar chart?
        - Easy to compare quantities side by side
        - Clear visual difference between protocols
        """
        protocol_counts = self._get_protocol_counts()

        if not protocol_counts:
            print("  [WARNING] No protocol data to plot.")
            return

        protocols = list(protocol_counts.keys())
        counts = list(protocol_counts.values())

        # Create the figure and axis
        fig, ax = plt.subplots(figsize=(8, 5))

        # Draw bars with our color scheme
        bars = ax.bar(
            protocols,
            counts,
            color=self.colors[:len(protocols)],
            edgecolor="black",
            linewidth=0.5
        )

        # Add count labels on top of each bar
        for bar, count in zip(bars, counts):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.3,
                str(count),
                ha="center",
                va="bottom",
                fontsize=10,
                fontweight="bold"
            )

        # Labels and title
        ax.set_title("Protocol Distribution - Packet Count", fontsize=14, fontweight="bold", pad=15)
        ax.set_xlabel("Protocol", fontsize=12)
        ax.set_ylabel("Number of Packets", fontsize=12)
        ax.set_ylim(0, max(counts) * 1.15)  # Add 15% space for labels
        ax.grid(axis="y", linestyle="--", alpha=0.5)

        plt.tight_layout()

        filepath = os.path.join(self.OUTPUT_DIR, "protocol_distribution_bar.png")
        plt.savefig(filepath, dpi=150, bbox_inches="tight")
        plt.close()

        print(f"  [SAVED] Protocol bar chart: {os.path.abspath(filepath)}")

    def plot_protocol_pie_chart(self):
        """
        Generate a pie chart showing the percentage share of each protocol.

        Why pie chart?
        - Good for showing proportions (percentages)
        - Instantly shows which protocol dominates the traffic
        """
        protocol_counts = self._get_protocol_counts()

        if not protocol_counts:
            print("  [WARNING] No protocol data to plot.")
            return

        protocols = list(protocol_counts.keys())
        counts = list(protocol_counts.values())

        fig, ax = plt.subplots(figsize=(7, 7))

        # Draw the pie chart
        # autopct shows the percentage inside each slice
        wedges, texts, autotexts = ax.pie(
            counts,
            labels=protocols,
            colors=self.colors[:len(protocols)],
            autopct="%1.1f%%",          # Show one decimal percentage
            startangle=140,             # Start from 140 degrees for better layout
            pctdistance=0.8,            # Put percentage labels inside slices
            wedgeprops={"edgecolor": "white", "linewidth": 2}
        )

        # Make percentage text bold and readable
        for autotext in autotexts:
            autotext.set_fontsize(10)
            autotext.set_fontweight("bold")
            autotext.set_color("white")

        ax.set_title("Protocol Distribution - Traffic Share", fontsize=14, fontweight="bold", pad=20)

        plt.tight_layout()

        filepath = os.path.join(self.OUTPUT_DIR, "protocol_distribution_pie.png")
        plt.savefig(filepath, dpi=150, bbox_inches="tight")
        plt.close()

        print(f"  [SAVED] Protocol pie chart: {os.path.abspath(filepath)}")

    def plot_top_src_ips(self):
        """
        Generate a horizontal bar chart of the top source IP addresses.

        Why horizontal bars?
        - IP addresses are long strings, horizontal layout fits better
        - Easier to read IP addresses on the left side
        """
        top_ips = self._get_top_src_ips()

        if not top_ips:
            print("  [WARNING] No IP data to plot.")
            return

        ips = list(top_ips.keys())
        counts = list(top_ips.values())

        fig, ax = plt.subplots(figsize=(9, max(4, len(ips) * 0.6)))

        # Horizontal bar chart (barh)
        bars = ax.barh(
            ips,
            counts,
            color=self.colors[0],
            edgecolor="black",
            linewidth=0.5
        )

        # Add count labels at the end of each bar
        for bar, count in zip(bars, counts):
            ax.text(
                bar.get_width() + 0.1,
                bar.get_y() + bar.get_height() / 2,
                str(count),
                va="center",
                fontsize=9,
                fontweight="bold"
            )

        ax.set_title("Top Source IP Addresses", fontsize=14, fontweight="bold", pad=15)
        ax.set_xlabel("Number of Packets", fontsize=12)
        ax.set_ylabel("Source IP Address", fontsize=12)
        ax.invert_yaxis()   # Put the highest count at the top
        ax.grid(axis="x", linestyle="--", alpha=0.5)

        plt.tight_layout()

        filepath = os.path.join(self.OUTPUT_DIR, "top_source_ips.png")
        plt.savefig(filepath, dpi=150, bbox_inches="tight")
        plt.close()

        print(f"  [SAVED] Top source IPs chart: {os.path.abspath(filepath)}")

    def plot_top_dst_ports(self):
        """
        Generate a bar chart for the most used destination ports.
        Shows which services (HTTP, HTTPS, DNS, etc.) are most active.
        """
        top_ports = self._get_top_dst_ports()

        if not top_ports:
            print("  [WARNING] No port data to plot.")
            return

        # Map port numbers to service names for better readability
        port_services = {
            80: "HTTP\n(80)", 443: "HTTPS\n(443)", 53: "DNS\n(53)",
            22: "SSH\n(22)", 21: "FTP\n(21)", 25: "SMTP\n(25)",
            8080: "HTTP-Alt\n(8080)", 3389: "RDP\n(3389)",
            3306: "MySQL\n(3306)", 123: "NTP\n(123)"
        }

        ports = list(top_ports.keys())
        counts = list(top_ports.values())
        labels = [port_services.get(p, f"Port\n{p}") for p in ports]

        fig, ax = plt.subplots(figsize=(10, 5))

        bars = ax.bar(
            labels,
            counts,
            color=self.colors[2],
            edgecolor="black",
            linewidth=0.5
        )

        for bar, count in zip(bars, counts):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.2,
                str(count),
                ha="center",
                va="bottom",
                fontsize=9,
                fontweight="bold"
            )

        ax.set_title("Top Destination Ports", fontsize=14, fontweight="bold", pad=15)
        ax.set_xlabel("Service / Port", fontsize=12)
        ax.set_ylabel("Number of Packets", fontsize=12)
        ax.set_ylim(0, max(counts) * 1.15)
        ax.grid(axis="y", linestyle="--", alpha=0.5)

        plt.tight_layout()

        filepath = os.path.join(self.OUTPUT_DIR, "top_destination_ports.png")
        plt.savefig(filepath, dpi=150, bbox_inches="tight")
        plt.close()

        print(f"  [SAVED] Top destination ports chart: {os.path.abspath(filepath)}")

    def generate_all_graphs(self):
        """
        Generate ALL available graphs in one go.
        This is called when the user selects 'Generate Graphs' from the menu.
        """
        print("\n  Generating graphs...\n")

        self.plot_protocol_bar_chart()
        self.plot_protocol_pie_chart()
        self.plot_top_src_ips()
        self.plot_top_dst_ports()

        print(f"\n  All graphs saved in: {os.path.abspath(self.OUTPUT_DIR)}/")
