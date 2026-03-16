#!/usr/bin/env python3
"""
attacker_demo.py

Same logic as the original script but with extra friendly print statements
so non-technical audiences can follow the discovery and renewal process step-by-step.
"""
import time
import subprocess
import sys
import argparse
from typing import Tuple, Optional

# ------------------------------
# Helpers (discovery logic unchanged)
# ------------------------------
def run_ping(target: str, timeout: int = 1) -> Tuple[bool, Optional[float]]:
    """Run a single ping. Returns (success, RTT_ms)."""
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout), target],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                if "time=" in line:
                    try:
                        return True, float(line.split("time=")[1].split()[0])
                    except Exception:
                        return True, None
        return False, None
    except Exception:
        return False, None


def flow_alive(target: str, delay_s: float, baseline_ms: float,
               delta_ms: float, samples: int = 2) -> bool:
    """Check if flow survives a delay (by sending N probes)."""
    # Friendly message about what we're doing
    print(f"    → Waiting {delay_s:.3f}s of idle time, then probing {samples} time(s) to check if the flow is still active...")
    time.sleep(delay_s)
    success_count = 0
    for i in range(samples):
        ok, rtt = run_ping(target)
        if ok and rtt is not None and rtt <= baseline_ms + delta_ms:
            success_count += 1
            print(f"      probe #{i+1}: OK (RTT={rtt:.3f} ms, within baseline+δ).")
        else:
            if ok and rtt is not None:
                print(f"      probe #{i+1}: SLOW (RTT={rtt:.3f} ms, above baseline+δ).")
            else:
                print(f"      probe #{i+1}: FAILED (no reply or ICMP dropped).")
        time.sleep(0.05)
    # majority success required
    alive = success_count >= (samples // 2 + 1)
    print(f"    → Result after probes: {'ALIVE' if alive else 'EXPIRED'} (success_count={success_count}/{samples})")
    return alive


def measure_baseline(target: str, count: int = 5) -> float:
    """Measure stable RTT baseline with friendly output."""
    print("\n[STEP] Measuring baseline RTT (a few quick pings)...")
    rtts = []
    for i in range(count):
        ok, rtt = run_ping(target)
        if ok and rtt is not None:
            rtts.append(rtt)
            print(f"  ping #{i+1}: reply, RTT = {rtt:.3f} ms")
        else:
            print(f"  ping #{i+1}: no reply or RTT unknown")
        time.sleep(0.1)
    if not rtts:
        print("❌ Baseline measurement failed (target unreachable). Exiting.")
        sys.exit(1)
    baseline = sum(rtts) / len(rtts)
    print(f"  → Baseline RTT (average) = {baseline:.3f} ms\n")
    return baseline


# ------------------------------
# Discovery Algorithms (unchanged)
# ------------------------------
def exponential_discovery(target: str, baseline: float, initial: float,
                          factor: float, max_timeout: int,
                          delta_ms: float, samples: int) -> Tuple[float, float]:
    """Find alive/expired boundary with exponential probing, with friendly prints."""
    print("[STEP] Starting exponential (coarse) discovery to find where the flow expires.")
    low = initial
    iteration = 1
    while low < max_timeout and flow_alive(target, low, baseline, delta_ms, samples):
        print(f"  [exponential] Iter {iteration}: flow ALIVE at {low:.3f}s — increasing interval by factor {factor}...")
        low *= factor
        iteration += 1
    # If we left the loop because low >= max_timeout, that means we didn't find expiry within max_timeout
    if low >= max_timeout:
        print(f"  [exponential] Reached max timeout limit ({max_timeout}s) without seeing expiry.")
    else:
        print(f"  [exponential] Flow did NOT survive at {low:.3f}s — found a boundary.")
    # return previous alive (low/factor) and the first expired (low)
    return low / factor, low


def binary_refine(target: str, baseline: float, factor: float, delta_ms: float,
                  low_alive: float, high_expired: float,
                  tol_s: float, samples: int) -> Tuple[float, float]:
    """Refine boundary with binary search, printed for clarity."""
    print("\n[STEP] Refining the boundary with binary search.")
    print(f"  Starting range: ALIVE ≤ {low_alive:.3f}s, EXPIRED ≥ {high_expired:.3f}s")
    iteration = 1
    while high_expired - low_alive > tol_s:
        mid = (low_alive + high_expired) / 2
        print(f"  [binary] Iter {iteration}: testing midpoint {mid:.3f}s ...")
        if flow_alive(target, mid, baseline, delta_ms, samples):
            print(f"    [binary] Flow ALIVE at {mid:.3f}s -> move lower bound up.")
            low_alive = mid
        else:
            print(f"    [binary] Flow EXPIRED at {mid:.3f}s -> move upper bound down.")
            high_expired = mid
        iteration += 1
    print(f"  [binary] Refinement complete: ALIVE ≈ {low_alive:.3f}s, EXPIRED ≈ {high_expired:.3f}s\n")
    return low_alive, high_expired


# ------------------------------
# Utility: ask yes/no
# ------------------------------
def ask_yes_no(prompt: str, default: bool = False) -> bool:
    """Prompt for y/n on CLI. Default False (No)."""
    try:
        resp = input(prompt + " ").strip().lower()
    except EOFError:
        return default
    if not resp:
        return default
    return resp[0] == 'y'


# ------------------------------
# Main
# ------------------------------
def main():
    parser = argparse.ArgumentParser(description="Dynamic Network Idle Timeout Discovery (friendly mode)")
    parser.add_argument("--source", default="h1", help="Source host (default: h1)")
    parser.add_argument("--target", default="h2", help="Target host or IP (default: h2)")
    parser.add_argument("--max-timeout", type=int, default=300, help="Max timeout to test (s)")
    parser.add_argument("--initial-interval", type=int, default=2, help="Initial probing interval (s)")
    parser.add_argument("--factor", type=float, default=1.5, help="Exponential probing factor")
    parser.add_argument("--samples", type=int, default=2, help="Probes per trial for confidence")
    parser.add_argument("--delta-ms", type=float, default=0.5, help="RTT safety margin (ms)")
    parser.add_argument("--tol", type=float, default=0.1, help="Binary search tolerance (s)")

    # Renewal-related options
    parser.add_argument("--renew", action="store_true",
                        help="After discovery, continuously renew the flow to keep it alive")
    parser.add_argument("--renew-factor", type=float, default=0.9,
                        help="Renewal interval factor * idle_timeout (default 0.9)")
    parser.add_argument("--renew-grace", type=float, default=0.05,
                        help="Absolute seconds to subtract from renewal interval to be safe (default 0.05s)")
    parser.add_argument("--renew-max-runs", type=int, default=0,
                        help="If >0, limit renewal iterations (0 = infinite until Ctrl+C)")

    args = parser.parse_args()

    print("\n" + "=" * 70)
    print("🚀 Dynamic Idle Timeout Discovery (friendly view)")
    print("=" * 70)
    print(f" Source: {args.source}, Target: {args.target}")
    print(f" Parameters: max={args.max_timeout}s, initial={args.initial_interval}s, "
          f"factor={args.factor}, samples={args.samples}, δ={args.delta_ms}ms, tol={args.tol}s")
    print("=" * 70)

    # Step 1: Baseline RTT
    baseline = measure_baseline(args.target)
    print(f"📏 Baseline RTT ≈ {baseline:.3f} ms")

    # Step 2: Exponential probing
    low, first_expired = exponential_discovery(
        args.target, baseline, args.initial_interval, args.factor,
        args.max_timeout, args.delta_ms, args.samples
    )
    print(f"📈 Coarse bounds found: ALIVE ≤ {low:.3f}s, EXPIRED ≥ {first_expired:.3f}s")

    # Step 3: Binary refinement
    best_alive, first_expired_precise = binary_refine(
        args.target, baseline, args.factor, args.delta_ms,
        low_alive=low, high_expired=first_expired,
        tol_s=args.tol, samples=args.samples
    )

    # Step 4: Final Report
    print("\n" + "=" * 70)
    print("🎯 FINAL REPORT")
    print("=" * 70)
    print(f"  ✅ Flow ACTIVE up to: {best_alive:.3f} s")
    print(f"  ⚑ Flow EXPIRED by:   {first_expired_precise:.3f} s")
    print(f"  🔧 Resolution (tolerance): ±{args.tol:.3f} s")
    print(f"  🎯 Estimated idle_timeout ≈ {int(round(best_alive))} s")
    print("=" * 70)

    # If user didn't pass --renew, ask whether to start renewal now
    start_renew = args.renew
    if not start_renew:
        start_renew = ask_yes_no("\nStart continuous renewal now to keep the flow alive? (y/N)", default=False)

    # ------------------------------
    # Continuous Renewal Attack (if requested)
    # ------------------------------
    if start_renew:
        # compute renewal interval (slightly earlier than estimated timeout)
        renew_interval = float(best_alive) * float(args.renew_factor)
        # subtract small absolute grace so we don't accidentally hit exactly at expiry
        renew_interval = max(0.01, renew_interval - float(args.renew_grace))

        print("\n" + "=" * 70)
        print("🔁 CONTINUOUS RENEWAL MODE ENABLED")
        print(f"  Estimated idle timeout: {best_alive:.3f}s")
        print(f"  Renewal interval: {renew_interval:.3f}s (renew-factor={args.renew_factor}, grace={args.renew_grace}s)")
        print("  Renewal will continue until you press Ctrl+C (or until renew-max-runs is reached).")
        print("=" * 70)

        run_count = 0
        try:
            while True:
                ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
                ok, rtt = run_ping(args.target)
                if ok:
                    print(f"[{ts}] [Renewal #{run_count+1}] ping OK, RTT={rtt if rtt is not None else 'N/A'} ms", flush=True)
                else:
                    print(f"[{ts}] [Renewal #{run_count+1}] ping FAILED (target unreachable or ICMP dropped)", flush=True)

                run_count += 1
                if args.renew_max_runs > 0 and run_count >= args.renew_max_runs:
                    print(f"[INFO] renew-max-runs ({args.renew_max_runs}) reached — stopping renewal.")
                    break

                # sleep until next renewal
                time.sleep(renew_interval)

        except KeyboardInterrupt:
            print("\n[INFO] Renewal loop stopped by user (Ctrl+C).")

    else:
        print("\n[INFO] Renewal not started. Exiting.")

    print("\n[DONE] Discovery (and renewal if requested) finished.")


if __name__ == "__main__":
    main()

