# ============================================================
# utils.py
# Utility/helper functions used across the entire project.
# These are small reusable functions for display and formatting.
# ============================================================

import os
import datetime


def clear_screen():
    """
    Clear the terminal screen.
    Works on both Windows (cls) and Linux/Mac (clear).
    """
    os.system("cls" if os.name == "nt" else "clear")


def print_banner():
    """
    Print the application banner/title at startup.
    This makes the application look professional and polished.
    """
    clear_screen()
    print()
    print("  " + "=" * 58)
    print("  " + " " * 10 + "PACKET SNIFFER & NETWORK ANALYZER")
    print("  " + " " * 12 + "3rd Semester | Computer Networks")
    print("  " + "=" * 58)
    print(f"  Started: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()


def print_menu(is_capturing=False):
    """
    Print the main menu options.

    Parameters:
        is_capturing (bool): If True, show that capture is currently running.
    """
    print()
    print("  " + "=" * 40)
    print("          MAIN MENU")
    print("  " + "=" * 40)

    # Show live capture status
    if is_capturing:
        print("  [ STATUS: CAPTURE RUNNING... ]")
        print("  " + "-" * 40)

    print("  [1] Start Packet Capture")
    print("  [2] Stop Capture")
    print("  [3] Analyze Traffic")
    print("  [4] Export to CSV")
    print("  [5] Generate Graphs")
    print("  [6] Read PCAP File")
    print("  [7] Filter Packets")
    print("  [8] Exit")
    print("  " + "-" * 40)


def print_success(message):
    """
    Print a success message in a clear format.
    """
    print(f"\n  [SUCCESS] {message}")


def print_error(message):
    """
    Print an error message.
    """
    print(f"\n  [ERROR] {message}")


def print_info(message):
    """
    Print an informational message.
    """
    print(f"\n  [INFO] {message}")


def format_bytes(size_bytes):
    """
    Convert bytes to a human-readable format.
    Examples:
        1024 bytes -> "1.00 KB"
        1048576 bytes -> "1.00 MB"

    Parameters:
        size_bytes (int): Size in bytes

    Returns:
        str: Human-readable size string
    """
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 ** 2:
        return f"{size_bytes / 1024:.2f} KB"
    elif size_bytes < 1024 ** 3:
        return f"{size_bytes / (1024 ** 2):.2f} MB"
    else:
        return f"{size_bytes / (1024 ** 3):.2f} GB"


def check_root_permission():
    """
    Check if the program is running with the required permissions.
    On Linux/Mac, packet sniffing requires root (sudo).
    On Windows, it requires Administrator privileges.

    Returns:
        bool: True if running with elevated permissions, False otherwise.
    """
    try:
        # On Linux/Mac, os.getuid() returns 0 for root user
        if os.name != "nt":
            return os.getuid() == 0
        else:
            # On Windows, we try to write to a system directory to check
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def get_available_interfaces():
    """
    Try to get a list of available network interfaces.
    Uses Scapy's get_if_list() function.

    Returns:
        list: List of interface names (e.g., ['eth0', 'wlan0', 'lo'])
    """
    try:
        from scapy.all import get_if_list
        return get_if_list()
    except Exception:
        return []
