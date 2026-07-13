# ============================================================
# csv_export.py
# Exports captured packet data to a CSV file.
# CSV (Comma-Separated Values) is a simple text format that
# can be opened in Excel, Google Sheets, or any text editor.
# ============================================================

import csv
import os
import datetime


class CSVExporter:
    """
    This class handles saving packet records to a CSV file.

    Why CSV?
    - Universal format, works everywhere
    - Easy to open and understand without special software
    - Can be loaded into Pandas for further analysis
    """

    # CSV file will be saved in the data/ folder
    OUTPUT_DIR = "data"
    DEFAULT_FILENAME = "captured_packets.csv"

    def __init__(self, packet_list):
        """
        Initialize with the list of captured packet dictionaries.
        """
        self.packet_list = packet_list

        # Make sure the output folder exists
        if not os.path.exists(self.OUTPUT_DIR):
            os.makedirs(self.OUTPUT_DIR)

    def export(self, filename=None):
        """
        Write all captured packets to a CSV file.

        Parameters:
            filename (str): Optional custom filename. Defaults to captured_packets.csv

        The CSV file will have these columns:
            Timestamp, Src_IP, Dst_IP, Src_Port, Dst_Port, Protocol, Size
        """
        if not self.packet_list:
            print("  [ERROR] No packets to export.")
            return

        # Use default filename if none provided
        if filename is None:
            filename = self.DEFAULT_FILENAME

        filepath = os.path.join(self.OUTPUT_DIR, filename)

        # These are the column headers for the CSV file
        # They must match the keys in our packet dictionaries
        fieldnames = ["Timestamp", "Src_IP", "Dst_IP", "Src_Port", "Dst_Port", "Protocol", "Size"]

        try:
            # Open file for writing
            # newline='' is required for the csv module on Windows
            # encoding='utf-8' ensures compatibility across systems
            with open(filepath, mode="w", newline="", encoding="utf-8") as csv_file:

                # DictWriter allows us to write dictionaries as CSV rows
                writer = csv.DictWriter(csv_file, fieldnames=fieldnames)

                # Write the header row (column names)
                writer.writeheader()

                # Write one row per packet
                for packet in self.packet_list:
                    # Only write fields we defined in fieldnames
                    # extrasaction='ignore' prevents errors if extra keys exist
                    row = {key: packet.get(key, "N/A") for key in fieldnames}
                    writer.writerow(row)

            print(f"\n  [SUCCESS] CSV exported successfully!")
            print(f"  File: {os.path.abspath(filepath)}")
            print(f"  Rows: {len(self.packet_list)} packets saved")

        except PermissionError:
            print(f"  [ERROR] Cannot write to {filepath}. File may be open in another program.")
        except Exception as e:
            print(f"  [ERROR] Failed to export CSV: {e}")

    def export_with_timestamp(self):
        """
        Export CSV with a timestamp in the filename.
        Example: captured_packets_2024-01-15_14-30-00.csv

        Useful when you want to keep multiple captures without overwriting.
        """
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        filename = f"captured_packets_{timestamp}.csv"
        self.export(filename=filename)
