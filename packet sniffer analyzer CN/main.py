# ============================================================
# main.py
# Entry point of the Packet Sniffer and Network Traffic Analyzer
# This file provides the main menu and connects all modules
# ============================================================

import os
import sys
import threading

# Import our custom modules
from packet_sniffer import PacketSniffer
from analyzer import TrafficAnalyzer
from csv_export import CSVExporter
from visualizer import TrafficVisualizer
from utils import print_banner, print_menu, print_success, print_error, print_info

# -------------------------------------------------------
# Global sniffer object shared across the whole program
# -------------------------------------------------------
sniffer = PacketSniffer()
capture_thread = None          # Background thread for live capture
is_capturing = False           # Flag to know if capture is running


def start_capture():
    """
    Start live packet capture on a background thread.
    We use a thread so the menu stays responsive while packets are captured.
    """
    global capture_thread, is_capturing

    if is_capturing:
        print_error("Capture is already running! Stop it first.")
        return

    # Ask how many packets to capture (0 = unlimited)
    try:
        count = int(input("\n  Enter number of packets to capture (0 = unlimited): ").strip())
    except ValueError:
        print_error("Invalid number. Using default: 50 packets.")
        count = 50

    # Ask for optional BPF filter (e.g. "tcp", "udp", "icmp")
    bpf = input("  Enter BPF filter (leave blank for all traffic): ").strip()
    if not bpf:
        bpf = None

    print_info(f"Starting capture... Press Ctrl+C or choose 'Stop Capture' to stop.")

    # Reset captured packets list before new capture
    sniffer.reset()

    is_capturing = True

    # Run sniffer in a daemon thread so it stops when main program exits
    def run():
        global is_capturing
        sniffer.start_capture(packet_count=count, bpf_filter=bpf)
        is_capturing = False

    capture_thread = threading.Thread(target=run, daemon=True)
    capture_thread.start()


def stop_capture():
    """
    Stop the live packet capture.
    """
    global is_capturing

    if not is_capturing:
        print_error("No capture is running.")
        return

    sniffer.stop_capture()
    is_capturing = False
    print_success("Capture stopped.")

    # Show quick summary
    total = len(sniffer.captured_packets)
    print_info(f"Total packets captured: {total}")


def analyze_traffic():
    """
    Analyze the captured packets and display a summary table.
    """
    if not sniffer.captured_packets:
        print_error("No packets captured yet. Start a capture first.")
        return

    analyzer = TrafficAnalyzer(sniffer.captured_packets)
    analyzer.display_summary()


def export_csv():
    """
    Export captured packets to a CSV file.
    """
    if not sniffer.captured_packets:
        print_error("No packets to export. Capture some packets first.")
        return

    exporter = CSVExporter(sniffer.captured_packets)
    exporter.export()


def generate_graphs():
    """
    Generate and save graphs based on captured traffic.
    """
    if not sniffer.captured_packets:
        print_error("No packets to visualize. Capture some packets first.")
        return

    visualizer = TrafficVisualizer(sniffer.captured_packets)
    visualizer.generate_all_graphs()


def read_pcap():
    """
    Read packets from a saved .pcap file instead of live capture.
    Useful for testing without needing root/admin access.
    """
    filepath = input("\n  Enter path to PCAP file: ").strip()

    if not os.path.isfile(filepath):
        print_error(f"File not found: {filepath}")
        return

    sniffer.reset()
    print_info(f"Reading packets from: {filepath}")
    sniffer.read_pcap_file(filepath)
    print_success(f"Loaded {len(sniffer.captured_packets)} packets from file.")


def filter_packets():
    """
    Filter currently captured packets by protocol, IP, or port.
    Displays matching packets on screen.
    """
    if not sniffer.captured_packets:
        print_error("No packets available to filter.")
        return

    print("\n  Filter Options:")
    print("  [1] By Protocol (TCP / UDP / ICMP)")
    print("  [2] By IP Address")
    print("  [3] By Port Number")
    choice = input("\n  Select filter type: ").strip()

    packets = sniffer.captured_packets

    if choice == "1":
        proto = input("  Enter protocol (TCP/UDP/ICMP): ").strip().upper()
        filtered = [p for p in packets if p.get("Protocol", "").upper() == proto]

    elif choice == "2":
        ip = input("  Enter IP address to search: ").strip()
        filtered = [p for p in packets if p.get("Src_IP") == ip or p.get("Dst_IP") == ip]

    elif choice == "3":
        try:
            port = int(input("  Enter port number: ").strip())
        except ValueError:
            print_error("Invalid port number.")
            return
        filtered = [
            p for p in packets
            if p.get("Src_Port") == port or p.get("Dst_Port") == port
        ]
    else:
        print_error("Invalid choice.")
        return

    if not filtered:
        print_info("No packets matched your filter.")
        return

    print_success(f"\n  Found {len(filtered)} matching packets:\n")
    print(f"  {'#':<5} {'Time':<22} {'Src IP':<18} {'Dst IP':<18} {'Proto':<8} {'Size':<8}")
    print("  " + "-" * 82)
    for i, pkt in enumerate(filtered[:50], 1):  # Show max 50
        print(
            f"  {i:<5} {pkt.get('Timestamp',''):<22} "
            f"{pkt.get('Src_IP','N/A'):<18} {pkt.get('Dst_IP','N/A'):<18} "
            f"{pkt.get('Protocol','?'):<8} {pkt.get('Size',0):<8}"
        )


# ============================================================
# Main Program Loop
# ============================================================
def main():
    print_banner()

    while True:
        print_menu(is_capturing)

        choice = input("  Enter your choice: ").strip()

        if choice == "1":
            start_capture()

        elif choice == "2":
            stop_capture()

        elif choice == "3":
            analyze_traffic()

        elif choice == "4":
            export_csv()

        elif choice == "5":
            generate_graphs()

        elif choice == "6":
            read_pcap()

        elif choice == "7":
            filter_packets()

        elif choice == "8":
            print_info("Goodbye! Thank you for using Packet Sniffer.")
            sys.exit(0)

        else:
            print_error("Invalid choice. Please enter a number from 1 to 8.")

        input("\n  Press Enter to continue...")


if __name__ == "__main__":
    main()
