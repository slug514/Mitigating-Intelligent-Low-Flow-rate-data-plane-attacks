#!/usr/bin/env python3
"""
watcher_blacklister_v2.py

More robust watcher that detects a high-pps single-flow bombard and installs a DROP rule.

Usage example (run on host with ovs access, sudo):
  sudo python3 watcher_blacklister_v2.py \
      --switch s1 --attacker 10.0.0.1 --target 10.0.0.2 \
      --poll 1 --threshold_pps 200 --drop-duration 120

Notes:
 - The script prints helpful debug info (flow dump) if it can't find candidate flow lines.
 - Must run with privileges (sudo) because it calls ovs-ofctl / ovs-vsctl.
"""
import subprocess, time, re, argparse, threading

def run_cmd(cmd):
    try:
        out = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=4)
        return out.stdout
    except Exception as e:
        return ""

def dump_flows(switch):
    return run_cmd(f"sudo ovs-ofctl dump-flows {switch} -O OpenFlow13")

def parse_flows(out):
    """Return list of dicts for each flow line with extracted fields and raw line."""
    flows = []
    for line in out.splitlines():
        line = line.strip()
        if not line or not line.startswith("cookie="):
            continue
        # parse n_packets, n_bytes, priority and raw match/actions chunk
        m_pk = re.search(r"n_packets=(\d+)", line)
        m_bytes = re.search(r"n_bytes=(\d+)", line)
        m_pri = re.search(r"priority=(\d+)", line)
        pkt = int(m_pk.group(1)) if m_pk else 0
        byt = int(m_bytes.group(1)) if m_bytes else 0
        pri = int(m_pri.group(1)) if m_pri else 0
        flows.append({"raw": line, "n_packets": pkt, "n_bytes": byt, "priority": pri})
    return flows

def find_candidate_flows(flows, attacker_ip=None, target_ip=None, dport=None):
    """Return list of flow dicts that look like attacker->target flows."""
    candidates = []
    for f in flows:
        raw = f["raw"]
        ok_src = (attacker_ip is None) or (attacker_ip in raw or re.search(r"nw_src=%s\b" % re.escape(attacker_ip), raw))
        ok_dst = (target_ip is None) or (target_ip in raw or re.search(r"nw_dst=%s\b" % re.escape(target_ip), raw))
        ok_dport = (dport is None) or (("tp_dst=%s" % dport) in raw or (f"tp_dst={dport}" in raw) or (f"tp_dst={dport}" in raw))
        if ok_src and ok_dst:
            candidates.append(f)
    return candidates

def install_drop(switch, attacker_ip, duration=None):
    """Install a DROP rule matching attacker IP (nw_src). If duration set (s), set hard_timeout."""
    if duration and duration > 0:
        cmd = f"sudo ovs-ofctl add-flow {switch} \"priority=200,ip,nw_src={attacker_ip},hard_timeout={int(duration)},actions=drop\" -O OpenFlow13"
    else:
        cmd = f"sudo ovs-ofctl add-flow {switch} \"priority=200,ip,nw_src={attacker_ip},actions=drop\" -O OpenFlow13"
    print("[DEFENDER] Installing drop:", cmd)
    run_cmd(cmd)

def remove_drop(switch, attacker_ip):
    # remove flows matching nw_src (best-effort)
    cmd = f"sudo ovs-ofctl del-flows {switch} \"ip,nw_src={attacker_ip}\" -O OpenFlow13"
    print("[DEFENDER] Removing drop (if present):", cmd)
    run_cmd(cmd)

def watch_loop(switch, attacker, target, poll, threshold_pps, drop_duration, grace):
    prev_counts = {}  # mapping raw->(n_packets, ts)
    time.sleep(grace)
    print(f"[INFO] Starting watcher: switch={switch}, attacker={attacker}, target={target}, poll={poll}s, threshold={threshold_pps}pps, drop_duration={drop_duration}s")
    try:
        while True:
            ts = time.time()
            out = dump_flows(switch)
            flows = parse_flows(out)
            if not flows:
                print(f"[{time.strftime('%H:%M:%S')}] No parsed flow lines found in dump. (Raw dump below, inspect)")
                print(out.strip()[:8000])
                time.sleep(poll)
                continue

            # try to locate candidate flows
            candidates = find_candidate_flows(flows, attacker_ip=attacker, target_ip=target)
            if not candidates:
                # fallback: show top flows by packets for debugging
                flows_sorted = sorted(flows, key=lambda x: x["n_packets"], reverse=True)[:6]
                print(f"[{time.strftime('%H:%M:%S')}] No candidate flows containing attacker/target strings.")
                print("Top flows (n_packets, raw):")
                for f in flows_sorted:
                    print(f"  {f['n_packets']:7d}  {f['raw'][:200]}")
                time.sleep(poll)
                continue

            # compute pps for each candidate and aggregate
            aggregate_delta = 0
            triggered = False
            for f in candidates:
                raw = f["raw"]
                cur = f["n_packets"]
                if raw in prev_counts:
                    prev_n, prev_t = prev_counts[raw]
                    dt = ts - prev_t
                    if dt <= 0:
                        pps = 0.0
                    else:
                        delta = cur - prev_n
                        pps = delta / dt
                    print(f"[{time.strftime('%H:%M:%S')}] Candidate: packets={cur} delta={cur-prev_n} dt={dt:.2f}s -> pps={pps:.1f}   raw={raw[:140]}")
                    aggregate_delta += max(0, cur - prev_n)
                    if pps >= threshold_pps:
                        print(f"[ALERT] Flow exceeded threshold: pps={pps:.1f} >= {threshold_pps}")
                        triggered = True
                        break
                else:
                    print(f"[{time.strftime('%H:%M:%S')}] Observed candidate flow (first seen): packets={cur} raw={raw[:140]}")
                prev_counts[raw] = (cur, ts)

            # also check aggregate across candidates
            if not triggered and len(candidates) > 1:
                # approximate aggregate pps
                # sum deltas over previous timestamp stored in prev_counts for each candidate
                # find earliest prev_t among them
                deltas = 0.0
                earliest_prev_t = None
                for f in candidates:
                    raw = f["raw"]
                    cur = f["n_packets"]
                    if raw in prev_counts:
                        prev_n, prev_t = prev_counts[raw]
                        deltas += max(0, cur - prev_n)
                        earliest_prev_t = prev_t if earliest_prev_t is None else min(earliest_prev_t, prev_t)
                if earliest_prev_t:
                    dt = ts - earliest_prev_t
                    agg_pps = deltas / dt if dt > 0 else 0.0
                    print(f"[{time.strftime('%H:%M:%S')}] Aggregate across {len(candidates)} candidate flows: agg_pps={agg_pps:.1f}")
                    if agg_pps >= threshold_pps:
                        print(f"[ALERT] Aggregate candidate flows exceed threshold: {agg_pps:.1f} >= {threshold_pps}")
                        triggered = True

            if triggered:
                install_drop(switch, attacker, duration=drop_duration)
                if drop_duration and drop_duration > 0:
                    print(f"[INFO] Drop rule installed for {drop_duration}s. Watcher will exit.")
                    return
                else:
                    print("[INFO] Drop rule installed (permanent). Watcher will exit.")
                    return

            time.sleep(poll)

    except KeyboardInterrupt:
        print("\n[INFO] Watcher interrupted by user.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--switch", default="s1")
    parser.add_argument("--attacker", required=True, help="attacker source IP (e.g., 10.0.0.1)")
    parser.add_argument("--target", required=True, help="target IP (e.g., 10.0.0.2)")
    parser.add_argument("--poll", type=float, default=1.0)
    parser.add_argument("--threshold_pps", type=float, default=200.0)
    parser.add_argument("--drop-duration", type=int, default=300,
                        help="hard timeout for drop flow in seconds (0 => permanent)")
    parser.add_argument("--grace", type=float, default=1.0, help="initial warmup seconds")
    args = parser.parse_args()

    watch_loop(args.switch, args.attacker, args.target, args.poll, args.threshold_pps, args.drop_duration, args.grace)

