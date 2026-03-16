#!/usr/bin/env python3
# packet_sniffer.py
# PacketSniffer controller with in-memory evicted-flow table, CSV logging,
# time-decayed utilisation computation, and LOFT mitigation via Safety score.

from ryu.base import app_manager
from threading import Thread
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4
from ryu.lib.packet import ether_types
import time
import os
import csv
import sys
from collections import deque
import math

BLACKLIST_CSV = "/tmp/ryu_blacklist.csv"
CMD_FILE = "/tmp/ryu_cmd"
STATS_POLL_INTERVAL = 1.0  # seconds
DEFAULT_LINK_CAP_BPS = 1_000_000_000  # 1 Gbps default for util% calculations
EVICTED_CSV = "/tmp/evicted_flows.csv"  # evicted flows log for show_blocked.py

# NEW: CSV for lambda sweep metrics
LAMBDA_METRICS_CSV = "/tmp/lambda_metrics.csv"

# NEW: approximate table capacity (match highlight_flows.py default)
MAX_TABLE_SIZE = 256


class PacketSniffer(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(PacketSniffer, self).__init__(*args, **kwargs)

        # ---- existing state ----
        self.mac_to_port = {}    # dpid -> {mac:port}
        self.ip_to_mac = {}      # ip -> mac

        self.installed_flows = {}        # flow_key -> expiry_ts (human display)
        self.cookie_to_flow_key = {}     # cookie -> (src_mac, dst_mac)
        self.flow_cookie_counter = 1

        # timeouts used when installing flows
        self.default_idle_timeout = 5
        self.default_hard_timeout = 0

        # detection & metadata per flow_key
        # flow_key -> {
        #   "last_seen": ts, "last_count": int, "renewal_log": [intervals],
        #   "packet_count": int, "last_packet_count": int,
        #   "last_byte_count": int, "last_stats_ts": ts,
        #   "last_util": float (per-flow util%)
        # }
        self.flow_metadata = {}

        # track install timestamps for flows to compute duration on eviction
        # installed_flow_info: flow_key -> {"install_ts": ts, "cookie": cookie}
        self.installed_flow_info = {}

        # circular buffer for evicted flows
        # stores dicts: {ts, evicted_at_ts, flow_key, cookie, duration_s,
        #                n_packets, n_bytes, pkts_s, bytes_s, bits_s, util_pct, reason}
        self.evicted_flows = deque(maxlen=2000)

        # blacklist storage (macs and IPs)
        self.blacklist = set()

        # detection params
        self.low_rate_threshold = 2   # pps threshold for "low rate"
        self.epsilon = 1.0            # margin before idle timeout considered "near-idle"
        self.window_size = 10
        self.min_renewals = 3

        # only detect/evict when attack_mode is True
        self.attack_mode = False

        # datapaths we know about
        self.datapaths = {}

        # link capacity used when computing util% (bits per second)
        self.link_capacity_bps = DEFAULT_LINK_CAP_BPS

        # basic knobs for LOFT detection / mitigation
        self.evicted_vs_normal_factor = 1.0  # if evicted_util > normal_util * factor => trigger mitigation

        # NEW: expose max table size for approximate fill calculation
        self.max_table_size = MAX_TABLE_SIZE

        # ensure CSVs exist with header
        self._init_blacklist_csv()
        self._init_evicted_csv()
        self._init_lambda_metrics_csv()       # NEW

        # start CLI listener and stats poller
        self._start_cli_listener()
        self._start_stats_poller()

        self.logger.info("PacketSniffer initialized (blacklisting + evictions + decayed util + mitigation).")
        print("[PacketSniffer] initialized. Use /tmp/ryu_cmd for commands "
              "(attack_mode on/off, unblacklist <id>, show blacklist, "
              "show evicted, util evicted [lambda] [max_age_secs], "
              "lambda_sweep [max_age] [lam1 lam2 ...])", flush=True)

    # ---------------- Helper utilities ----------------
    def _init_blacklist_csv(self):
        try:
            if not os.path.exists(BLACKLIST_CSV):
                with open(BLACKLIST_CSV, "w", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow(["ts", "entry", "type"])
                    f.flush()
        except Exception as e:
            self.logger.error(f"Could not initialize blacklist CSV: {e}")
            print(f"[ERROR] Could not initialize blacklist CSV: {e}", flush=True)

    def _append_blacklist_csv(self, entry: str, etype: str):
        try:
            with open(BLACKLIST_CSV, "a", newline="") as f:
                writer = csv.writer(f)
                writer.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), entry, etype])
                f.flush()
        except Exception as e:
            self.logger.error(f"Failed to write blacklist CSV: {e}")
            print(f"[ERROR] Failed to write blacklist CSV: {e}", flush=True)

    def _init_evicted_csv(self):
        """Create evicted flows CSV with header if it doesn't exist."""
        try:
            if not os.path.exists(EVICTED_CSV):
                with open(EVICTED_CSV, "w", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow([
                        "ts",           # human timestamp
                        "flow_key",     # string repr of (src,dst) or None
                        "cookie",       # int
                        "duration_s",   # float
                        "n_packets",    # int
                        "n_bytes",      # int
                        "pkts_s",       # float
                        "bytes_s",      # float
                        "bits_s",       # float
                        "util_pct",     # float
                        "reason"        # string
                    ])
                    f.flush()
        except Exception as e:
            self.logger.error(f"Could not initialize evicted CSV: {e}")
            print(f"[ERROR] Could not initialize evicted CSV: {e}", flush=True)

    def _append_evicted_csv(self, ev):
        """Append one evicted_entry dict to CSV in the format show_blocked.py expects."""
        try:
            with open(EVICTED_CSV, "a", newline="") as f:
                writer = csv.writer(f)
                writer.writerow([
                    ev.get("ts", ""),
                    str(ev.get("flow_key", "")),
                    ev.get("cookie", ""),
                    ev.get("duration_s", 0.0),
                    ev.get("n_packets", 0),
                    ev.get("n_bytes", 0),
                    ev.get("pkts_s", 0.0),
                    ev.get("bytes_s", 0.0),
                    ev.get("bits_s", 0.0),
                    ev.get("util_pct", ""),
                    ev.get("reason", "")
                ])
                f.flush()
        except Exception as e:
            self.logger.error(f"Failed to append evicted CSV: {e}")
            print(f"[ERROR] Failed to append evicted CSV: {e}", flush=True)

    # NEW: lambda metrics CSV init/append -------------------
    def _init_lambda_metrics_csv(self):
        try:
            if not os.path.exists(LAMBDA_METRICS_CSV):
                with open(LAMBDA_METRICS_CSV, "w", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow([
                        "ts",
                        "lambda",
                        "max_age",
                        "evicted_weighted_util_pct",
                        "evicted_unweighted_util_pct",
                        "active_table_mean_util_pct",
                        "evicted_entries_used",
                        "active_flow_count",
                        "table_fill_pct"
                    ])
                    f.flush()
        except Exception as e:
            self.logger.error(f"Could not initialize lambda metrics CSV: {e}")
            print(f"[ERROR] Could not initialize lambda metrics CSV: {e}", flush=True)

    def _append_lambda_metrics_csv(self, lam, max_age, evicted_weighted,
                                   evicted_unweighted, active_mean,
                                   evicted_count, active_flows, table_fill_pct):
        try:
            with open(LAMBDA_METRICS_CSV, "a", newline="") as f:
                writer = csv.writer(f)
                writer.writerow([
                    time.strftime("%Y-%m-%d %H:%M:%S"),
                    lam,
                    max_age if max_age is not None else "",
                    evicted_weighted,
                    evicted_unweighted,
                    active_mean,
                    evicted_count,
                    active_flows,
                    table_fill_pct
                ])
                f.flush()
        except Exception as e:
            self.logger.error(f"Failed to append lambda metrics CSV: {e}")
            print(f"[ERROR] Failed to append lambda metrics CSV: {e}", flush=True)

    # ---------------- Switch Features ----------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        dpid = datapath.id
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        # register datapath
        self.datapaths[dpid] = datapath
        self.logger.info(f"Registered datapath: {dpid}")
        print(f"[PacketSniffer] Registered datapath: {dpid}", flush=True)

        # install table-miss to controller (cookie=0)
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_MAX)]
        self.add_flow(datapath, 0, match, actions, cookie=0, idle_timeout=0, hard_timeout=0)
        self.logger.info("Installed table-miss => controller (cookie=0).")
        print("[PacketSniffer] Installed table-miss => controller (cookie=0).", flush=True)

    # ---------------- Add Flow ----------------
    def add_flow(self, datapath, priority, match, actions,
                 cookie=None, idle_timeout=None, hard_timeout=None):
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        if cookie is None:
            cookie = self.flow_cookie_counter
            self.flow_cookie_counter += 1

        if idle_timeout is None:
            idle_timeout = self.default_idle_timeout
        if hard_timeout is None:
            hard_timeout = self.default_hard_timeout

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            cookie=cookie,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
            flags=ofproto.OFPFF_SEND_FLOW_REM
        )
        datapath.send_msg(mod)
        return cookie

    # ---------------- Flow Removed ----------------
    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def _flow_removed_handler(self, ev):
        msg = ev.msg
        reason = msg.reason
        datapath = msg.datapath
        ofproto = datapath.ofproto

        reason_str = {
            ofproto.OFPRR_IDLE_TIMEOUT: "Idle timeout",
            ofproto.OFPRR_HARD_TIMEOUT: "Hard timeout",
        }.get(reason, "Other")

        self.logger.info(f"Flow removed ({reason_str}) cookie={msg.cookie}")
        print(f"[FlowRemoved] cookie={msg.cookie} reason={reason_str}", flush=True)

        cookie = msg.cookie
        # map cookie -> flow_key if known
        flow_key = self.cookie_to_flow_key.pop(cookie, None)

        # remove installed flow bookkeeping if present
        if flow_key in self.installed_flows:
            self.installed_flows.pop(flow_key, None)

        # determine removal stats (try msg attributes, otherwise fallback to stored metadata)
        removed_packet_count = getattr(msg, "packet_count", None)
        removed_byte_count = getattr(msg, "byte_count", None)
        # duration may be present as duration_sec in some ryu versions; fallback
        duration_from_msg = getattr(msg, "duration_sec", None) or getattr(msg, "duration_ns", None)

        now = time.time()

        # if we recorded install timestamp, use it to compute duration
        install_info = None
        if flow_key:
            install_info = self.installed_flow_info.pop(flow_key, None)
        install_ts = install_info.get("install_ts") if install_info else None
        duration = 0.0
        if install_ts:
            duration = now - install_ts
        elif duration_from_msg:
            try:
                duration = float(duration_from_msg)
            except Exception:
                duration = 0.0

        # fallback to metadata last polled counts if message lacks counts
        if removed_packet_count is None or removed_byte_count is None:
            fmeta = self.flow_metadata.get(flow_key, {})
            removed_packet_count = removed_packet_count if removed_packet_count is not None else fmeta.get("last_packet_count", 0)
            removed_byte_count = removed_byte_count if removed_byte_count is not None else fmeta.get("last_byte_count", 0)

        removed_packet_count = int(removed_packet_count or 0)
        removed_byte_count = int(removed_byte_count or 0)
        duration = float(duration or 0.0)

        # compute rates and util
        if duration > 0:
            bytes_per_sec = removed_byte_count / duration
            pkts_per_sec = removed_packet_count / duration
        else:
            bytes_per_sec = float(removed_byte_count)
            pkts_per_sec = float(removed_packet_count)

        bits_per_sec = bytes_per_sec * 8.0
        util_pct = (bits_per_sec / self.link_capacity_bps) * 100.0 if self.link_capacity_bps else None

        # prepare evicted entry with both human ts and epoch ts for aging calc
        evicted_entry = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "evicted_at_ts": now,
            "flow_key": flow_key,
            "cookie": cookie,
            "duration_s": duration,
            "n_packets": removed_packet_count,
            "n_bytes": removed_byte_count,
            "pkts_s": pkts_per_sec,
            "bytes_s": bytes_per_sec,
            "bits_s": bits_per_sec,
            "util_pct": util_pct,
            "reason": reason_str
        }

        # push into deque + log line
        self.evicted_flows.append(evicted_entry)
        self.logger.info(f"[EvictedFlow] {evicted_entry}")
        print(f"[EvictedFlow] {evicted_entry}", flush=True)

        # also log to CSV so show_blocked.py can compute time-weighted utilisation
        self._append_evicted_csv(evicted_entry)

        # update renewal metadata for detection (preserve existing logic)
        if flow_key:
            fmeta = self.flow_metadata.setdefault(flow_key, {
                "last_seen": now,
                "last_count": 0,
                "renewal_log": [],
                "packet_count": 0,
                "last_packet_count": 0,
                "last_byte_count": 0,
                "last_stats_ts": now
            })
            time_since_last = now - fmeta.get("last_seen", now)
            fmeta["last_seen"] = now
            fmeta["renewal_log"].append(time_since_last)
            if len(fmeta["renewal_log"]) > self.window_size:
                fmeta["renewal_log"].pop(0)

            if self.attack_mode:
                self.detect_and_blacklist(flow_key, fmeta)
            else:
                print(f"[FlowRenewal] attack_mode OFF — skipping detection for {flow_key}", flush=True)

    # ---------------- FlowStats Reply Handler ----------------
    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        now = time.time()
        for stat in ev.msg.body:
            cookie = getattr(stat, "cookie", None)
            if cookie is None:
                continue
            if cookie not in self.cookie_to_flow_key:
                continue
            flow_key = self.cookie_to_flow_key[cookie]
            src, dst = flow_key

            n_packets = getattr(stat, "packet_count", None)
            n_bytes = getattr(stat, "byte_count", None)

            fmeta = self.flow_metadata.setdefault(flow_key, {
                "last_seen": now,
                "last_count": n_packets or 0,
                "renewal_log": [],
                "packet_count": n_packets or 0,
                "last_packet_count": n_packets or 0,
                "last_byte_count": n_bytes or 0,
                "last_stats_ts": now,
                "last_util": None
            })

            # update last polled counts (used as fallback on eviction)
            if n_packets is not None:
                fmeta["last_packet_count"] = n_packets
            if n_bytes is not None:
                fmeta["last_byte_count"] = n_bytes
            fmeta["last_stats_ts"] = now

            # approximate per-flow utilisation based on bytes since install
            install_info = self.installed_flow_info.get(flow_key)
            if install_info and n_bytes is not None:
                install_ts = install_info.get("install_ts", now)
                dur = max(now - install_ts, 1e-3)
                bytes_per_sec = n_bytes / dur
                bits_per_sec = bytes_per_sec * 8.0
                util_pct = (bits_per_sec / self.link_capacity_bps) * 100.0 if self.link_capacity_bps else None
                fmeta["last_util"] = util_pct

            prev_count = fmeta.get("last_count", 0)
            prev_seen = fmeta.get("last_seen", now)
            if n_packets is not None and n_packets > prev_count:
                inter_arrival = now - prev_seen
                if inter_arrival >= (self.default_idle_timeout - self.epsilon):
                    fmeta["renewal_log"].append(inter_arrival)
                    if len(fmeta["renewal_log"]) > self.window_size:
                        fmeta["renewal_log"].pop(0)
                    self.logger.info(f"[RenewalObserve-STATS] {src}->{dst} inter={inter_arrival:.2f}s (near-idle)")
                    print(f"[RenewalObserve-STATS] {src}->{dst} inter={inter_arrival:.2f}s (near-idle)", flush=True)
                    if self.attack_mode:
                        self.detect_and_blacklist(flow_key, fmeta)
                fmeta["last_seen"] = now
                fmeta["last_count"] = n_packets
                fmeta["packet_count"] = n_packets

    # ---------------- Detection Algorithm ----------------
    def detect_and_blacklist(self, flow_key, fmeta):
        src, dst = flow_key

        renewals = fmeta.get("renewal_log", [])
        if not renewals:
            return

        near_idle_count = sum(1 for t in renewals if t >= (self.default_idle_timeout - self.epsilon))
        duration = sum(renewals) if sum(renewals) > 0 else 1.0
        avg_rate = fmeta.get("packet_count", 0) / duration

        self.logger.info(f"[FlowCheck] {src}->{dst} near_idle={near_idle_count}/{len(renewals)} avg_rate={avg_rate:.2f}pps")
        print(f"[FlowCheck] {src}->{dst} near_idle={near_idle_count}/{len(renewals)} avg_rate={avg_rate:.2f}pps", flush=True)

        if near_idle_count >= self.min_renewals and avg_rate < self.low_rate_threshold:
            if src not in self.blacklist:
                self.blacklist.add(src)
                associated_ips = [ip for ip, mac in self.ip_to_mac.items() if mac == src]

                msg = (
                    f"\n🚨 [DETECTED] Persistent near-idle renewal pattern!\n"
                    f"    Flow: {src} -> {dst}\n"
                    f"    Renewals near idle: {near_idle_count}/{len(renewals)}\n"
                    f"    Avg rate: {avg_rate:.2f} pps\n"
                    f"    → Blacklisting MAC: {src}\n"
                )
                self.logger.warning(msg)
                print(msg, flush=True)

                self._append_blacklist_csv(src, "MAC")
                for ip in associated_ips:
                    if ip not in self.blacklist:
                        self.blacklist.add(ip)
                        self._append_blacklist_csv(ip, "IP")
                        self.logger.warning(f"Also blacklisting associated IP: {ip}")
                        print(f"Also blacklisting associated IP: {ip}", flush=True)

    # ---------------- Packet In (learning switch behavior) ----------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        in_port = msg.match.get('in_port', None)

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return

        src_mac = eth.src
        dst_mac = eth.dst
        eth_type = eth.ethertype

        # learn MAC->port
        self.mac_to_port.setdefault(dpid, {})
        if in_port is not None:
            self.mac_to_port[dpid][src_mac] = in_port

        # ARP handling
        if eth_type == ether_types.ETH_TYPE_ARP:
            self.handle_arp(datapath, in_port, pkt, msg)
            return

        # IP handling
        if eth_type == ether_types.ETH_TYPE_IP:
            ip_pkt = pkt.get_protocol(ipv4.ipv4)
            if not ip_pkt:
                return
            src_ip = ip_pkt.src
            dst_ip = ip_pkt.dst

            # learn ip->mac
            self.ip_to_mac[src_ip] = src_mac

            # check blacklist
            if src_ip in self.blacklist or src_mac in self.blacklist:
                self.logger.warning(f"🚫 Dropping packet from blacklisted host: {src_ip}/{src_mac}")
                print(f"[Drop] {src_ip}/{src_mac} (blacklisted)", flush=True)
                return

            out_port = self.mac_to_port[dpid].get(dst_mac, ofproto.OFPP_FLOOD)
            flow_key = (src_mac, dst_mac)
            rev_key = (dst_mac, src_mac)

            now = time.time()

            # prepare metadata
            fmeta = self.flow_metadata.setdefault(flow_key, {
                "last_seen": now,
                "last_count": 0,
                "renewal_log": [],
                "packet_count": 0,
                "last_packet_count": 0,
                "last_byte_count": 0,
                "last_stats_ts": now,
                "last_util": None
            })

            # update packet_count & last_seen immediately
            fmeta["packet_count"] = fmeta.get("packet_count", 0) + 1
            fmeta["last_seen"] = now

            # install forward flow if needed
            if flow_key not in self.installed_flows:
                match_fwd = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                            eth_src=src_mac,
                                            eth_dst=dst_mac)
                actions_fwd = [parser.OFPActionOutput(out_port)]
                cookie_fwd = self.add_flow(datapath, 1, match_fwd, actions_fwd)
                self.cookie_to_flow_key[cookie_fwd] = flow_key
                self.installed_flows[flow_key] = time.time() + self.default_idle_timeout
                # record install info for duration calculation later
                self.installed_flow_info[flow_key] = {"install_ts": time.time(), "cookie": cookie_fwd}
                self.logger.info(f"Installed IPv4 forward flow: {src_mac} -> {dst_mac} (cookie={cookie_fwd})")
                print(f"[Install] {src_mac}->{dst_mac} cookie={cookie_fwd}", flush=True)

            # reverse flow install if possible
            if dst_mac in self.mac_to_port[dpid] and rev_key not in self.installed_flows:
                match_rev = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                            eth_src=dst_mac,
                                            eth_dst=src_mac)
                actions_rev = [parser.OFPActionOutput(in_port)]
                cookie_rev = self.add_flow(datapath, 1, match_rev, actions_rev)
                self.cookie_to_flow_key[cookie_rev] = rev_key
                self.installed_flows[rev_key] = time.time() + self.default_idle_timeout
                self.installed_flow_info[rev_key] = {"install_ts": time.time(), "cookie": cookie_rev}
                self.logger.info(f"Installed IPv4 reverse flow: {dst_mac} -> {src_mac} (cookie={cookie_rev})")
                print(f"[Install] {dst_mac}->{src_mac} cookie={cookie_rev}", flush=True)

            # forward the triggering packet out
            data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
            out = parser.OFPPacketOut(datapath=datapath,
                                      buffer_id=msg.buffer_id,
                                      in_port=in_port,
                                      actions=[parser.OFPActionOutput(out_port)],
                                      data=data)
            datapath.send_msg(out)

    # ---------------- ARP Handling ----------------
    def handle_arp(self, datapath, in_port, pkt, msg):
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        arp_pkt = pkt.get_protocol(arp.arp)
        if not arp_pkt:
            return

        self.ip_to_mac[arp_pkt.src_ip] = arp_pkt.src_mac
        self.mac_to_port.setdefault(datapath.id, {})[arp_pkt.src_mac] = in_port

        if arp_pkt.src_ip in self.blacklist or arp_pkt.src_mac in self.blacklist:
            self.logger.warning(f"🚫 Ignoring ARP from blacklisted host: {arp_pkt.src_ip}/{arp_pkt.src_mac}")
            print(f"[Drop ARP] {arp_pkt.src_ip}/{arp_pkt.src_mac} (blacklisted)", flush=True)
            return

        if arp_pkt.opcode == arp.ARP_REQUEST:
            if arp_pkt.dst_ip in self.ip_to_mac:
                dst_mac = self.ip_to_mac[arp_pkt.dst_ip]
                arp_reply = packet.Packet()
                arp_reply.add_protocol(ethernet.ethernet(ethertype=ether_types.ETH_TYPE_ARP,
                                                        dst=arp_pkt.src_mac, src=dst_mac))
                arp_reply.add_protocol(arp.arp(opcode=arp.ARP_REPLY,
                                               src_mac=dst_mac, src_ip=arp_pkt.dst_ip,
                                               dst_mac=arp_pkt.src_mac, dst_ip=arp_pkt.src_ip))
                arp_reply.serialize()
                actions = [parser.OFPActionOutput(in_port)]
                out = parser.OFPPacketOut(datapath=datapath,
                                          buffer_id=ofproto.OFP_NO_BUFFER,
                                          in_port=ofproto.OFPP_CONTROLLER,
                                          actions=actions,
                                          data=arp_reply.data)
                datapath.send_msg(out)
            else:
                actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
                out = parser.OFPPacketOut(datapath=datapath,
                                          buffer_id=msg.buffer_id,
                                          in_port=in_port,
                                          actions=actions,
                                          data=msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None)
                datapath.send_msg(out)

    # ---------------- Stats Poller ----------------
    def _start_stats_poller(self):
        def poller():
            print(f"[StatsPoller] starting (interval={STATS_POLL_INTERVAL}s)", flush=True)
            while True:
                try:
                    for dp in list(self.datapaths.values()):
                        parser = dp.ofproto_parser
                        req = parser.OFPFlowStatsRequest(dp)
                        dp.send_msg(req)
                except Exception as e:
                    self.logger.error(f"Stats poller error: {e}")
                time.sleep(STATS_POLL_INTERVAL)
        Thread(target=poller, daemon=True).start()

    # ---------------- CLI Command Thread ----------------
    def _start_cli_listener(self):
        def listen():
            try:
                open(CMD_FILE, "a").close()
            except Exception:
                pass

            print("[CLI] Listening on /tmp/ryu_cmd. Commands: "
                  "attack_mode on|off, unblacklist <id>, show blacklist, "
                  "show evicted, util evicted [lambda] [max_age_secs], "
                  "lambda_sweep [max_age] [lam1 lam2 ...]", flush=True)
            while True:
                try:
                    if os.path.exists(CMD_FILE):
                        with open(CMD_FILE, "r") as f:
                            cmd = f.read().strip()
                        if cmd:
                            lc = cmd.lower().strip()
                            parts = lc.split()
                            if lc.startswith("attack_mode"):
                                if len(parts) == 2 and parts[1].lower() in ("on", "off"):
                                    mode = parts[1].lower() == "on"
                                    self.attack_mode = mode
                                    self.logger.info(f"attack_mode set to: {self.attack_mode}")
                                    print(f"[CLI] attack_mode set to: {self.attack_mode}", flush=True)
                                else:
                                    print("[CLI] Usage: attack_mode on|off", flush=True)

                            elif lc.startswith("unblacklist"):
                                if len(parts) == 2:
                                    target = parts[1]
                                    if target in self.blacklist:
                                        self.blacklist.remove(target)
                                        self.logger.info(f"{target} unblacklisted")
                                        print(f"[CLI] ✅ {target} unblacklisted", flush=True)
                                    else:
                                        print(f"[CLI] ℹ️ {target} was not blacklisted", flush=True)
                                else:
                                    print("[CLI] Usage: unblacklist <mac|ip>", flush=True)

                            elif lc == "show blacklist":
                                print(f"[CLI] blacklist: {list(self.blacklist) or 'Empty'}", flush=True)
                                self.logger.info(f"show blacklist -> {list(self.blacklist) or 'Empty'}")

                            elif lc == "show evicted":
                                self._cli_show_evicted()

                            elif parts and parts[0] == "util" and len(parts) >= 2 and parts[1] == "evicted":
                                # usage: util evicted [lambda] [max_age_seconds]
                                lam = 0.001
                                max_age = None
                                if len(parts) >= 3:
                                    try:
                                        lam = float(parts[2])
                                    except Exception:
                                        lam = 0.001
                                if len(parts) >= 4:
                                    try:
                                        max_age = float(parts[3])
                                    except Exception:
                                        max_age = None
                                self._cli_util_evicted(lam=lam, max_age=max_age)

                            # NEW: lambda_sweep command
                            elif parts and parts[0] == "lambda_sweep":
                                # usage: lambda_sweep [max_age] [lam1 lam2 ...]
                                max_age = None
                                lam_list = [0.001, 0.01, 0.1]  # default sweep
                                if len(parts) >= 2:
                                    try:
                                        max_age = float(parts[1])
                                    except Exception:
                                        max_age = None
                                if len(parts) >= 3:
                                    lam_list = []
                                    for tok in parts[2:]:
                                        try:
                                            lam_list.append(float(tok))
                                        except Exception:
                                            pass
                                self._cli_lambda_sweep(lam_list, max_age)

                            else:
                                print(f"[CLI] Unknown command: {cmd}", flush=True)
                            try:
                                open(CMD_FILE, "w").close()
                            except Exception:
                                pass
                    time.sleep(1.0)
                except Exception as e:
                    self.logger.error(f"CLI listener error: {e}")
                    print(f"[CLI ERROR] {e}", flush=True)
                    time.sleep(1.0)

        Thread(target=listen, daemon=True).start()

    # ---------------- CLI helper to print evicted flows ----------------
    def _cli_show_evicted(self):
        print("=== Last evicted flows ===", flush=True)
        if not self.evicted_flows:
            print("(none)", flush=True)
            return
        # print up to last 100 evicted flows with readable age
        now = time.time()
        for e in list(self.evicted_flows)[-100:]:
            age = now - e.get("evicted_at_ts", now)
            util = e.get("util_pct")
            print(
                f"{e.get('ts')} | cookie={e.get('cookie')} | flow={e.get('flow_key')} | "
                f"util={util:.6f}% | age={age:.1f}s | "
                f"bytes={e.get('n_bytes')} pkts={e.get('n_packets')} reason={e.get('reason')}",
                flush=True
            )
        # also print the default weighted average by bytes (legacy helper)
        avg, total_w, count = self.weighted_average_util(weight_by="bytes")
        print(f"[WeightedAvg - by bytes] util%={avg:.6f} total_weight={total_w} count={count}", flush=True)

    # ---------------- helper: current active-table average utilisation ----------------
    def _compute_active_table_avg_util(self):
        """Compute simple arithmetic mean of last_util across active flows."""
        utils = []
        for flow_key, fmeta in self.flow_metadata.items():
            u = fmeta.get("last_util")
            if u is not None:
                utils.append(u)
        if not utils:
            return 0.0
        return sum(utils) / float(len(utils))

    # ---------------- helper: delete flows for a given src MAC ----------------
    def _delete_flows_for_src(self, src_mac: str):
        """Send FlowMod delete for all flows matching eth_src=src_mac on all datapaths."""
        for dpid, dp in self.datapaths.items():
            parser = dp.ofproto_parser
            ofproto = dp.ofproto
            match = parser.OFPMatch(eth_src=src_mac)
            mod = parser.OFPFlowMod(
                datapath=dp,
                command=ofproto.OFPFC_DELETE,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                match=match
            )
            dp.send_msg(mod)
            print(f"[Mitigation] Sent delete for flows with eth_src={src_mac} on dpid={dpid}", flush=True)

    # ---------------- LOFT mitigation via Safety score ----------------
    def mitigate_loft_attack(self, reason: str, evicted_util: float, normal_util: float):
        """
        Build a Safety score per source MAC and eliminate low-score ones.

        Components:
          - per-flow rating: fewer flows per MAC => higher score
          - utilisation: higher avg per-flow util => higher score
        """
        print("\n[Mitigation] LOFT mitigation triggered.")
        print(f"[Mitigation] Reason : {reason}")
        print(f"[Mitigation] evicted_util={evicted_util:.6f}% normal_util={normal_util:.6f}%")

        # 1) Count active flows per src_mac
        host_flow_counts = {}
        for (src_mac, dst_mac) in self.installed_flows.keys():
            host_flow_counts[src_mac] = host_flow_counts.get(src_mac, 0) + 1

        if not host_flow_counts:
            print("[Mitigation] No active IPv4 flows to analyse.", flush=True)
            return

        max_flows = max(host_flow_counts.values()) or 1

        # 2) Compute per-host average utilisation from flow_metadata
        host_util_acc = {}
        for flow_key, fmeta in self.flow_metadata.items():
            src, dst = flow_key
            util = fmeta.get("last_util")
            if util is None:
                continue
            acc = host_util_acc.setdefault(src, {"sum": 0.0, "count": 0})
            acc["sum"] += util
            acc["count"] += 1

        host_avg_util = {}
        for src, acc in host_util_acc.items():
            if acc["count"] > 0:
                host_avg_util[src] = acc["sum"] / float(acc["count"])

        # 3) Compute Safety score per host
        scores = []
        for src, fc in host_flow_counts.items():
            # normalise flow count: fewer flows -> closer to 1.0
            per_flow_score = (max_flows - fc) / float(max_flows)

            # utilisation score: higher util -> better. Convert % to 0..1
            util_pct = host_avg_util.get(src, 0.0)
            util_score = util_pct / 100.0

            # ---- WEIGHTS (equal by default) ----
            # To change relative importance, edit these two constants:
            w_flows = 0.5   # <<< increase this to favour "few flows" more
            w_util = 0.5    # <<< increase this to favour "higher utilisation" more

            safety = w_flows * per_flow_score + w_util * util_score

            scores.append((safety, src, fc, util_pct))

        if not scores:
            print("[Mitigation] No hosts with sufficient utilisation data; skipping.", flush=True)
            return

        # 4) Choose threshold and act on low-score hosts
        mean_score = sum(s for (s, _, _, _) in scores) / float(len(scores))
        # Simple heuristic threshold: half of the mean Safety score
        threshold = mean_score * 0.5   # <<< tweak this factor (0.5) to make mitigation more/less aggressive

        print(f"[Mitigation] Global mean Safety score = {mean_score:.3f}")
        print(f"[Mitigation] Safety threshold         = {threshold:.3f}")
        print("\n[Mitigation] Per-host Safety scores:")
        for s, src, fc, u in sorted(scores):
            print(f"  host={src} flows={fc} avg_util={u:.3f}% safety={s:.3f}", flush=True)

        print("\n[Mitigation] Hosts below threshold will be treated as LOFT attackers.")
        for s, src, fc, u in sorted(scores):
            if s < threshold:
                if src not in self.blacklist:
                    self.blacklist.add(src)
                    self._append_blacklist_csv(src, "MAC")
                print(f"[Mitigation] 🚫 Blacklisting and cleaning flows for {src} (safety={s:.3f}, flows={fc}, util={u:.3f}%)", flush=True)
                self._delete_flows_for_src(src)

        print("[Mitigation] Completed this mitigation cycle.\n", flush=True)

    # ----------- core helper: compute evicted weighted util (used by both CLI commands) ----
    def _compute_evicted_util(self, lam=0.001, max_age=None):
        """
        Internal helper: compute time-weighted stats over evicted_flows.

        Returns dict:
          {
            "weighted_mean": float or None,
            "unweighted_mean": float or None,
            "total_weight": float,
            "count": int,
            "included": [(entry_dict, age_seconds, weight), ...]
          }
        """
        now = time.time()
        weighted_sum = 0.0
        total_weight = 0.0
        values = []
        included = []

        for e in list(self.evicted_flows):
            ts = e.get("evicted_at_ts")
            if ts is None:
                continue
            t = now - float(ts)
            if t < 0:
                t = 0.0
            if (max_age is not None) and (t > max_age):
                continue
            util = e.get("util_pct")
            if util is None:
                continue
            w = math.exp(-float(lam) * float(t))
            weighted_sum += util * w
            total_weight += w
            values.append(util)
            included.append((e, t, w))

        if not included:
            return {
                "weighted_mean": None,
                "unweighted_mean": None,
                "total_weight": 0.0,
                "count": 0,
                "included": included
            }

        weighted_mean = weighted_sum / total_weight if total_weight > 0 else None
        unweighted_mean = sum(values) / len(values) if values else None

        return {
            "weighted_mean": weighted_mean,
            "unweighted_mean": unweighted_mean,
            "total_weight": total_weight,
            "count": len(values),
            "included": included
        }

    # ---------------- CLI helper to compute time-decayed weighted util ----------------
    def _cli_util_evicted(self, lam=0.001, max_age=None):
        """
        Compute weighted mean util% of evicted_flows using weight w(t)=exp(-lam * t)
        lam: decay constant (per second)
        max_age: ignore entries older than max_age seconds (None to include all)

        Also:
          - compute current active-table mean utilisation
          - compare and trigger mitigation if evicted > normal
        """
        summary = self._compute_evicted_util(lam=lam, max_age=max_age)

        if summary["count"] == 0:
            print("[CLI] No evicted flows with usable util_pct found (after filtering).", flush=True)
            return

        weighted_mean = summary["weighted_mean"]
        unweighted_mean = summary["unweighted_mean"]
        total_weight = summary["total_weight"]
        values = summary["count"]
        included = summary["included"]

        print("\n=== Evicted-flows utilization (time-weighted) ===", flush=True)
        print(f"Entries included           : {values}", flush=True)
        if max_age:
            print(f"Max-age filter             : {int(max_age)}s", flush=True)
        print(f"Lambda (decay)             : {lam}", flush=True)
        print(f"Total weight (sum w_i)     : {total_weight:.6f}", flush=True)
        print(f"Weighted mean Util%        : {weighted_mean:.6f}%", flush=True)
        print(f"Unweighted mean Util%      : {unweighted_mean:.6f}%", flush=True)

        # top contributors by weight
        top = sorted(included, key=lambda x: x[2], reverse=True)[:10]
        print("\nTop contributing evicted entries (by weight):", flush=True)
        for e, t, w in top:
            age_h = self._human_time_ago(t)
            print(
                f"  ts={e.get('ts')} age={age_h:>8} weight={w:.6f} "
                f"util%={e.get('util_pct'):.6f} cookie={e.get('cookie')} flow={e.get('flow_key')}",
                flush=True
            )

        # ---- Compare against current normal table utilisation ----
        normal_mean_util = self._compute_active_table_avg_util()
        print("\n[Compare] Active-table mean Util% (from FlowStats) : "
              f"{normal_mean_util:.6f}%", flush=True)
        print("[Compare] Evicted time-weighted mean Util%        : "
              f"{weighted_mean:.6f}%", flush=True)

        # Trigger mitigation if evicted util is higher than normal util
        if weighted_mean is not None:
            if weighted_mean > normal_mean_util * self.evicted_vs_normal_factor:
                print("\n[Compare] Evicted Util% is higher than normal table Util% "
                      "→ possible LOFT attack. Triggering mitigation...", flush=True)
                self.mitigate_loft_attack(
                    reason="evicted_weighted_util > normal_table_mean_util",
                    evicted_util=weighted_mean,
                    normal_util=normal_mean_util
                )
            else:
                print("\n[Compare] Evicted Util% is NOT higher than normal table Util%. "
                      "No mitigation triggered this time.", flush=True)

    # NEW: lambda sweep CLI helper (logs to CSV)
    def _cli_lambda_sweep(self, lam_list, max_age=None):
        """
        Run evicted util computation for each lambda in lam_list,
        print a compact summary, and log to /tmp/lambda_metrics.csv.
        """
        if not self.evicted_flows:
            print("[lambda_sweep] No evicted flows available yet.", flush=True)
            return

        print("\n[lambda_sweep] Starting sweep...", flush=True)
        print(f"[lambda_sweep] max_age = {max_age if max_age is not None else 'None'}", flush=True)
        print(f"[lambda_sweep] lambdas = {lam_list}", flush=True)

        for lam in lam_list:
            summary = self._compute_evicted_util(lam=lam, max_age=max_age)
            if summary["count"] == 0:
                print(f"[lambda_sweep] λ={lam} -> no evicted entries with util_pct (after filtering).", flush=True)
                continue

            weighted_mean = summary["weighted_mean"]
            unweighted_mean = summary["unweighted_mean"]
            count = summary["count"]

            active_mean = self._compute_active_table_avg_util()
            active_flows = len(self.installed_flows)
            table_fill_pct = 0.0
            if self.max_table_size:
                table_fill_pct = (active_flows / float(self.max_table_size)) * 100.0

            print("\n[lambda_sweep] λ={:.6f}".format(lam), flush=True)
            print(f"  evicted_weighted_util    : {weighted_mean:.6f}%", flush=True)
            print(f"  evicted_unweighted_util  : {unweighted_mean:.6f}%", flush=True)
            print(f"  active_table_mean_util   : {active_mean:.6f}%", flush=True)
            print(f"  evicted_entries_used     : {count}", flush=True)
            print(f"  active_flow_count        : {active_flows}", flush=True)
            print(f"  table_fill_pct (approx)  : {table_fill_pct:.2f}% (max={self.max_table_size})", flush=True)

            # write CSV row
            self._append_lambda_metrics_csv(
                lam=lam,
                max_age=max_age,
                evicted_weighted=weighted_mean,
                evicted_unweighted=unweighted_mean,
                active_mean=active_mean,
                evicted_count=count,
                active_flows=active_flows,
                table_fill_pct=table_fill_pct
            )

        print("\n[lambda_sweep] Sweep complete. Metrics logged to:", LAMBDA_METRICS_CSV, flush=True)

    # ---------------- Weighted average util computation (by bytes/packets/etc) ----------------
    def weighted_average_util(self, weight_by="bytes"):
        """
        Compute weighted average util_pct of stored evicted flows.

        weight_by: "bytes" | "pkts" | "duration" | "equal"
        returns (weighted_average_util_pct, total_weight, count)
        """
        entries = list(self.evicted_flows)
        if not entries:
            return (0.0, 0.0, 0)

        weights = []
        utils = []
        for e in entries:
            util = e.get("util_pct") or 0.0
            if weight_by == "bytes":
                w = e.get("n_bytes", 0)
            elif weight_by == "pkts":
                w = e.get("n_packets", 0)
            elif weight_by == "duration":
                w = e.get("duration_s", 0.0)
            else:
                w = 1.0
            weights.append(float(w))
            utils.append(float(util))

        total_weight = sum(weights)
        if total_weight == 0:
            # fallback: simple average
            return (sum(utils) / len(utils), 0.0, len(utils))

        weighted_avg = sum(u * w for u, w in zip(utils, weights)) / total_weight
        return (weighted_avg, total_weight, len(entries))

    def _human_time_ago(self, seconds):
        if seconds < 1:
            return "0s"
        m, s = divmod(int(seconds), 60)
        h, m = divmod(m, 60)
        d, h = divmod(h, 24)
        parts = []
        if d:
            parts.append(f"{d}d")
        if h:
            parts.append(f"{h}h")
        if m:
            parts.append(f"{m}m")
        if s:
            parts.append(f"{s}s")
        return " ".join(parts)

    def start(self):
        super(PacketSniffer, self).start()
        self.logger.info("PacketSniffer controller started. Waiting for events...")
        print("[PacketSniffer] controller started. Waiting for events...", flush=True)

