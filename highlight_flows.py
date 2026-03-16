#!/usr/bin/env python3
"""
highlight_flows.py — prints per-flow util% and table-level utilization statistics.

New stats printed:
  - simple arithmetic mean of per-flow Util% (excludes util=None and cookie==0 by default)
  - weighted mean by bytes, by packets, by duration
  - median and sample standard deviation of util%
  - overall bits/sec and overall Util% (sum of bits/sec vs link capacity)

Usage:
  python3 highlight_flows.py [--bridge s1] [--link-capacity 1e9] [--max-table-size 256]
                            [--include-cookie-zero]

Defaults:
  link-capacity = 1e9 (1 Gbps)
  max-table-size = 256
"""

import subprocess, re, argparse, math, statistics
from tabulate import tabulate

def run_cmd(cmd): return subprocess.getoutput(cmd)
def safe_float(x, d=0.0):
    try: return float(x)
    except: return d
def safe_int(x, d=0):
    try: return int(x)
    except: return d
def format_alive_time(seconds):
    sec = safe_float(seconds)
    m = int(sec // 60); s = sec % 60
    return f"{m}m {s:.1f}s" if m>0 else f"{s:.1f}s"
def human_bits(bps):
    bps = float(bps)
    if bps >= 1e9: return f"{bps/1e9:.3f} Gbps"
    if bps >= 1e6: return f"{bps/1e6:.3f} Mbps"
    if bps >= 1e3: return f"{bps/1e3:.1f} Kbps"
    return f"{bps:.0f} bps"

parser = argparse.ArgumentParser()
parser.add_argument("--bridge", default="s1")
parser.add_argument("--openflow", default="OpenFlow13")
parser.add_argument("--max-table-size", type=int, default=256)
parser.add_argument("--link-capacity", type=float, default=1e9,
                    help="Link capacity in bps (default 1e9 = 1Gbps)")
parser.add_argument("--include-cookie-zero", action="store_true",
                    help="Include cookie=0 flows in table-level util statistics")
args = parser.parse_args()

BR, OF, MAX_TAB, LINK_CAP = args.bridge, args.openflow, args.max_table_size, args.link_capacity
INCLUDE_COOKIE_ZERO = args.include_cookie_zero

raw = run_cmd(f"sudo ovs-ofctl -O {OF} dump-flows {BR}")

cookie_re = re.compile(r"cookie=0x([0-9a-fA-F]+)")
duration_re = re.compile(r"duration=([\d\.]+)s")
pkt_re = re.compile(r"n_packets=(\d+)")
byte_re = re.compile(r"n_bytes=(\d+)")
prio_re = re.compile(r"priority=(\d+)")
acts_re = re.compile(r"actions=(.*)")
src_re = re.compile(r"dl_src=([0-9a-fA-F:]+)")
dst_re = re.compile(r"dl_dst=([0-9a-fA-F:]+)")

flows, cookies = [], []
for line in raw.splitlines():
    line=line.strip()
    if not line or line.startswith("NXST"): continue

    cm = cookie_re.search(line); cookie = int(cm.group(1),16) if cm else 0
    dm = duration_re.search(line); duration = dm.group(1) if dm else "0"
    pm = pkt_re.search(line); n_packets = safe_int(pm.group(1)) if pm else 0
    bm = byte_re.search(line); n_bytes = safe_int(bm.group(1)) if bm else 0
    pr = prio_re.search(line); priority = pr.group(1) if pr else ""
    am = acts_re.search(line); actions = am.group(1) if am else ""
    sm = src_re.search(line); src = sm.group(1) if sm else ""
    dm2 = dst_re.search(line); dst = dm2.group(1) if dm2 else ""

    dur_sec = safe_float(duration)
    pkts_s = (n_packets / dur_sec) if dur_sec > 0 else float(n_packets)
    bytes_s = (n_bytes / dur_sec) if dur_sec > 0 else float(n_bytes)

    flows.append({
        "cookie": cookie, "alive": format_alive_time(duration),
        "duration_s": dur_sec,
        "n_packets": n_packets, "n_bytes": n_bytes,
        "pkts_s": pkts_s, "bytes_s": bytes_s,
        "priority": priority, "src": src, "dst": dst, "actions": actions
    })
    cookies.append(cookie)

if not flows:
    print("No flows.")
    raise SystemExit(0)

agg = run_cmd(f"sudo ovs-ofctl -O {OF} dump-aggregate {BR}")
fc = re.search(r"flow_count=(\d+)", agg)
pc = re.search(r"packet_count=(\d+)", agg)
bc = re.search(r"byte_count=(\d+)", agg)

flow_count = safe_int(fc.group(1)) if fc else len(flows)
pkt_total = safe_int(pc.group(1)) if pc else sum(f["n_packets"] for f in flows)
byte_total = safe_int(bc.group(1)) if bc else sum(f["n_bytes"] for f in flows)

total_pkts_s = sum(f["pkts_s"] for f in flows)
total_bytes_s = sum(f["bytes_s"] for f in flows)
total_bits_s = total_bytes_s * 8.0
table_fill = (flow_count / MAX_TAB) * 100.0

# compute per-flow fields including util%
for f in flows:
    f["bits_s"] = f["bytes_s"] * 8.0
    f["pct_pkts"] = (f["n_packets"] / pkt_total * 100.0) if pkt_total else 0.0
    f["pct_bytes"] = (f["n_bytes"] / byte_total * 100.0) if byte_total else 0.0
    f["util"] = (f["bits_s"] * 100.0 / LINK_CAP) if LINK_CAP else None

last_cookie = max([c for c in cookies if c!=0], default=0)

rows = []
for f in flows:
    note = "<<< LAST" if f["cookie"]==last_cookie else ""
    util_str = f"{f['util']:.6f}%" if f["util"] is not None else "-"
    rows.append([
        f["cookie"], f["alive"], f["n_packets"], f"{f['pkts_s']:.2f}",
        f["n_bytes"], f"{f['bytes_s']:.2f}", human_bits(f["bits_s"]), util_str,
        f"{f['pct_pkts']:.2f}%", f"{f['pct_bytes']:.2f}%",
        f["priority"], f["src"], f["dst"],
        (f["actions"][:28]+"..") if len(f["actions"])>30 else f["actions"], note
    ])

headers = ["Cookie","Alive","Pkts","Pkts/s","Bytes","Bytes/s","Bits/s","Util%","%Pkts(total)","%Bytes(total)","Priority","Src MAC","Dst MAC","Actions","Note"]
print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))

# ---------------- Table-level utilization statistics ----------------
# Build a list of per-flow util values (as fractions or percentages).
# We'll use percentages for display but calculations will be numeric.
util_values = []
util_weight_bytes = []
util_weight_pkts = []
util_weight_dur = []

for f in flows:
    if f["util"] is None:
        continue
    if (not INCLUDE_COOKIE_ZERO) and f["cookie"] == 0:
        continue
    util_values.append(f["util"])
    util_weight_bytes.append((f["util"], f["n_bytes"]))
    util_weight_pkts.append((f["util"], f["n_packets"]))
    util_weight_dur.append((f["util"], f["duration_s"]))

def weighted_avg(pairs):
    # pairs: list of (value, weight)
    if not pairs:
        return 0.0
    total_w = sum(w for _, w in pairs)
    if total_w == 0:
        return sum(v for v, _ in pairs) / len(pairs)
    return sum(v * w for v, w in pairs) / total_w

# Compute simple statistics
count_utils = len(util_values)
mean_util = statistics.mean(util_values) if count_utils > 0 else 0.0
median_util = statistics.median(util_values) if count_utils > 0 else 0.0
stdev_util = statistics.pstdev(util_values) if count_utils > 0 else 0.0  # population stdev
# Weighted averages
wby_bytes = weighted_avg(util_weight_bytes)
wby_pkts = weighted_avg(util_weight_pkts)
wby_dur = weighted_avg(util_weight_dur)

# Overall table util from summed bits/sec (same as earlier)
overall_table_util_pct = (total_bits_s / LINK_CAP * 100.0) if LINK_CAP else None

print("\n===== Table Utilization Summary =====")
print(f"Flows included in util stats : {count_utils} (exclude cookie=0: {not INCLUDE_COOKIE_ZERO})")
print(f"Arithmetic mean Util%        : {mean_util:.6f}%")
print(f"Median Util%                 : {median_util:.6f}%")
print(f"Population StdDev (Util%)    : {stdev_util:.6f}%")
print(f"Weighted mean Util% (bytes)  : {wby_bytes:.6f}%")
print(f"Weighted mean Util% (pkts)   : {wby_pkts:.6f}%")
print(f"Weighted mean Util% (dur)    : {wby_dur:.6f}%")
if overall_table_util_pct is not None:
    print(f"Overall table Util% (sum)    : {overall_table_util_pct:.6f}% of {human_bits(LINK_CAP)}")
else:
    print("Overall table Util% (sum)    : (link capacity not set)")

# Also print totals for context
print("\n===== Aggregate Switch Metrics =====")
print(f"Total flows in table     : {flow_count}")
print(f"Table filling percentage : {table_fill:.2f}% (max={MAX_TAB})")
print(f"Total packets            : {pkt_total}")
print(f"Total bytes              : {byte_total}")
print(f"Estimated total Pkts/s   : {total_pkts_s:.2f}")
print(f"Estimated total Bits/s   : {total_bits_s:.2f} ({human_bits(total_bits_s)})")

