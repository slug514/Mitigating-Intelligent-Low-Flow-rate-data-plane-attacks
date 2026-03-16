#!/usr/bin/env python3
"""
A simple OVS metrics collector for flow table percentage and lookup time.

This script must be run with sudo privileges. It adaptively probes for
lookup time and logs results to the console and a CSV file.
"""
import subprocess
import time
import re
import argparse
import sys
import os
import csv
from datetime import datetime

def check_root():
    """Exit if the script is not run as root."""
    if os.geteuid() != 0:
        sys.exit("Error: This script requires root privileges. Please run with 'sudo'.")

def run_cmd(cmd: list) -> str:
    """
    Runs a command and returns its stdout.
    Handles common errors and suppresses expected failures for a cleaner output.
    """
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            check=True
        )
        return result.stdout.strip()
    except (FileNotFoundError, subprocess.CalledProcessError):
        # Suppress errors for commands we expect might fail (like the profiler on older OVS).
        # This allows the script to adapt gracefully.
        return ""
    except subprocess.TimeoutExpired:
        print(f"Command timed out: {' '.join(cmd)}", file=sys.stderr)
        return ""

def get_metrics(switch: str) -> dict:
    """Collects flow count and, if possible, lookup time from OVS."""
    metrics = {
        'flow_count': 'N/A',
        'lookup_time_us': 'Unsupported'  # Default to unsupported
    }

    # 1. Get Flow Count using 'dump-aggregate' for a simple, reliable count.
    #    The '-O OpenFlow13' flag is used for compatibility.
    cmd_flows = ["ovs-ofctl", "-O", "OpenFlow13", "dump-aggregate", switch]
    stdout_flows = run_cmd(cmd_flows)
    
    match_flows = re.search(r"flow_count=(\d+)", stdout_flows)
    if match_flows:
        # Subtract 1 to exclude the default table-miss rule installed by the controller.
        flow_count = int(match_flows.group(1)) - 1
        metrics['flow_count'] = max(0, flow_count)

    # 2. Try to get Average Lookup Time.
    #    NOTE: This command only succeeds on standard OVS builds (version >= 2.10)
    #    and requires the profiler to be enabled first with:
    #    sudo ovs-appctl dpif/profiler/enable
    cmd_lookup = ["ovs-appctl", "dpif/profiler/show"]
    stdout_lookup = run_cmd(cmd_lookup)

    if stdout_lookup: # This check handles the command failure gracefully.
        match_lookup = re.search(r"avg:\s*([\d.]+)\s*us", stdout_lookup)
        if match_lookup:
            metrics['lookup_time_us'] = match_lookup.group(1)
            
    return metrics

def main():
    parser = argparse.ArgumentParser(
        description="Collects OVS metrics. Lookup time is only shown on newer OVS versions.",
        epilog="Example: sudo python3 metrics_collector.py --switch br0 --csv my_log.csv"
    )
    parser.add_argument("--switch", default="s1", help="OVS bridge name (default: s1)")
    parser.add_argument("--poll", type=int, default=5, help="Polling interval in seconds (default: 5)")
    parser.add_argument("--max-flows", type=int, default=2000, help="Assumed flow table capacity (default: 2000)")
    parser.add_argument("--csv", default="metrics_log.csv", help="CSV log file name (default: metrics_log.csv)")
    args = parser.parse_args()

    check_root()

    print("--- OVS Metrics Monitor ---")
    print(f"Target Switch: {args.switch}")
    print(f"Logging to     : {args.csv}")
    print("\nNote: 'Lookup Time' requires a standard OVS build and enabling the profiler.")
    print("Press Ctrl+C to stop.")
    print("-" * 70)
    print(f"{'Timestamp':<22}{'Flow Count':<15}{'Table Fill (%)':<18}{'Lookup Time (us)':<15}")
    print("=" * 70)

    try:
        with open(args.csv, "w", newline="") as f:
            writer = csv.writer(f)
            # Write the header to the CSV file
            writer.writerow(["timestamp", "flow_count", "table_fill_pct", "lookup_time_us"])

            while True:
                metrics = get_metrics(args.switch)
                flows = metrics['flow_count']
                lookup = metrics['lookup_time_us']
                
                fill_pct_str = "N/A"
                if isinstance(flows, int):
                    fill_pct = (flows / args.max_flows) * 100
                    fill_pct_str = f"{fill_pct:.2f}"

                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                
                # Print to console
                print(f"{ts:<22}{str(flows):<15}{fill_pct_str:<18}{str(lookup):<15}")
                
                # Write to CSV file
                writer.writerow([ts, flows, fill_pct_str, lookup])
                f.flush() # Ensure data is written immediately

                time.sleep(args.poll)

    except KeyboardInterrupt:
        print("\n\nMonitoring stopped by user.")
    except Exception as e:
        print(f"\nAn unexpected error occurred: {e}")

if __name__ == "__main__":
    main()
