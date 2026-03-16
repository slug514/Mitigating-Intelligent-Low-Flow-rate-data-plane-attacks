# LOFT Attack Detection & Mitigation on SDN (OpenFlow)

A research project demonstrating the **Low-rate Overflow of Flow Table (LOFT)** attack on Software-Defined Networks and its mitigation using a custom Ryu SDN controller.

## Overview

This project simulates a complete LOFT attack lifecycle within a Mininet-based SDN environment:

1. **Normal Traffic** — Hosts communicate through an OpenFlow switch managed by a Ryu controller.
2. **Reconnaissance** — An attacker discovers the switch's flow idle timeout via timing-based probing.
3. **LOFT Attack** — The attacker exploits the discovered timeout to keep malicious flows alive, exhausting the flow table.
4. **Mitigation** — The controller detects persistent near-idle renewal patterns and blacklists the attacker.

## Architecture

```
┌─────────┐     ┌─────────┐     ┌─────────┐
│   h1    │     │   h2    │     │   h3    │
│ attacker│     │ target  │     │ normal  │
└────┬────┘     └────┬────┘     └────┬────┘
     │               │               │
     └───────┬───────┴───────┬───────┘
             │               │
        ┌────┴────┐          │
        │   s1    │ (OVS OpenFlow13)
        └────┬────┘
             │
        ┌────┴────┐
        │   c0    │ (Ryu Controller @ 127.0.0.1:6653)
        └─────────┘
```

## Project Files

| File | Description |
|------|-------------|
| `simple_topo.py` | Mininet topology — 3 hosts (h1, h2, h3) connected to one OVS switch with a remote Ryu controller |
| `packet_sniffer.py` | Ryu SDN controller with learning switch, flow eviction tracking, LOFT detection via Safety score, and blacklist-based mitigation |
| `attacker_demo.py` | Idle timeout discovery tool using exponential probing + binary search refinement, with optional continuous flow renewal attack |
| `watcher_blacklister.py` | OVS flow watcher that monitors packets-per-second and installs DROP rules when a threshold is exceeded |
| `highlight_flows.py` | Flow table visualizer — shows per-flow utilization %, weighted averages, and aggregate switch metrics |
| `metrics_collector.py` | OVS metrics monitor — logs flow count, table fill %, and lookup time to console and CSV |
| `attack_menu.sh` | Interactive shell script with preset attack configurations for the flow flooder |

---

## Prerequisites

- **Ubuntu** (tested on 18.04 / 20.04 / 22.04)
- **Python 3.6+**
- **Mininet** (with Open vSwitch)
- **Ryu SDN Framework**
- **tabulate** Python package (for `highlight_flows.py`)

---

## Setup — Python Virtual Environment

### Create and activate a virtual environment

```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate

# Verify activation
which python3
```

### Install dependencies

```bash
pip install ryu
pip install tabulate
```

### Deactivate when done

```bash
deactivate
```

---

## Running the Project

> **Important:** Most commands require `sudo`. When using a virtual environment with `sudo`, you need to reference the venv Python path explicitly, or activate the venv in a root shell.

### Step 1 — Start the Ryu Controller

Open **Terminal 1** and start the Ryu controller:

```bash
# With venv activated
ryu-manager packet_sniffer.py
```

Or with verbose logging:

```bash
ryu-manager --verbose packet_sniffer.py
```

### Step 2 — Start Mininet Topology

Open **Terminal 2** and launch the Mininet topology:

```bash
sudo python3 simple_topo.py
```

This creates 3 hosts (`h1`, `h2`, `h3`) connected to switch `s1` with a remote controller at `127.0.0.1:6653`.

### Step 3 — Generate Normal Traffic (in Mininet CLI)

Inside the Mininet CLI (`mininet>`):

```bash
# Test connectivity between all hosts
pingall

# Ping between specific hosts
h1 ping h2
h2 ping h3

# Ping with count
h1 ping -c 5 h2
```

### Step 4 — Run the Attacker (Idle Timeout Discovery)

Open **Terminal 3** and run the attacker from within a Mininet host:

```bash
# From Mininet CLI — open xterm for the attacker host
mininet> xterm h1
```

In the h1 xterm window:

```bash
# Discover the idle timeout using exponential probing + binary search
python3 attacker_demo.py --target 10.0.0.2

# With custom parameters
python3 attacker_demo.py --target 10.0.0.2 --initial-interval 2 --factor 1.5 --tol 0.1

# Discover and immediately start renewal attack
python3 attacker_demo.py --target 10.0.0.2 --renew

# With renewal tuning
python3 attacker_demo.py --target 10.0.0.2 --renew --renew-factor 0.9 --renew-grace 0.05 --renew-max-runs 100
```

### Step 5 — Enable Attack Detection (via Controller CLI)

Send commands to the running Ryu controller through the command file:

```bash
# Enable attack detection mode
echo "attack_mode on" > /tmp/ryu_cmd

# Disable attack detection
echo "attack_mode off" > /tmp/ryu_cmd

# View blacklisted hosts
echo "show blacklist" > /tmp/ryu_cmd

# View evicted flows
echo "show evicted" > /tmp/ryu_cmd

# Compute time-decayed utilization of evicted flows
echo "util evicted 0.001 60" > /tmp/ryu_cmd

# Run lambda sweep analysis
echo "lambda_sweep 60 0.001 0.01 0.1" > /tmp/ryu_cmd

# Unblacklist a host
echo "unblacklist 00:00:00:00:00:01" > /tmp/ryu_cmd
```

### Step 6 — Run the Watcher / Blacklister

Open **Terminal 4** to monitor and auto-block high-rate flows:

```bash
sudo python3 watcher_blacklister.py \
    --switch s1 \
    --attacker 10.0.0.1 \
    --target 10.0.0.2 \
    --poll 1 \
    --threshold_pps 200 \
    --drop-duration 120
```

---

## Monitoring & Visualization

### View Flow Table

```bash
# Detailed per-flow utilization table
sudo python3 highlight_flows.py --bridge s1

# With custom link capacity and table size
sudo python3 highlight_flows.py --bridge s1 --link-capacity 1e9 --max-table-size 256

# Include cookie=0 flows in stats
sudo python3 highlight_flows.py --bridge s1 --include-cookie-zero
```

### Collect OVS Metrics

```bash
# Start metrics collection (logs to CSV)
sudo python3 metrics_collector.py --switch s1 --poll 5

# With custom parameters
sudo python3 metrics_collector.py --switch s1 --poll 2 --max-flows 256 --csv my_metrics.csv
```

### Raw OVS / OpenFlow Commands

```bash
# Dump all flows on switch s1
sudo ovs-ofctl dump-flows s1 -O OpenFlow13

# Dump aggregate statistics
sudo ovs-ofctl dump-aggregate s1 -O OpenFlow13

# Show switch description
sudo ovs-ofctl show s1 -O OpenFlow13

# Delete all flows
sudo ovs-ofctl del-flows s1 -O OpenFlow13

# Manually add a drop rule
sudo ovs-ofctl add-flow s1 "priority=200,ip,nw_src=10.0.0.1,hard_timeout=120,actions=drop" -O OpenFlow13

# Delete a specific drop rule
sudo ovs-ofctl del-flows s1 "ip,nw_src=10.0.0.1" -O OpenFlow13
```

---

## Mininet Useful Commands

```bash
# Start Mininet with the custom topology
sudo python3 simple_topo.py

# Inside Mininet CLI:
mininet> help                  # Show available commands
mininet> nodes                 # List all nodes
mininet> net                   # Show network topology
mininet> links                 # Show all links
mininet> dump                  # Dump node info
mininet> pingall               # Test all-pairs connectivity
mininet> h1 ping -c 3 h2      # Ping from h1 to h2
mininet> h1 ifconfig           # Show h1 interface config
mininet> xterm h1              # Open terminal for h1
mininet> xterm h1 h2 h3        # Open terminals for multiple hosts
mininet> iperf h1 h2           # Bandwidth test between h1 and h2
mininet> exit                  # Stop Mininet
```

### Clean up after Mininet

```bash
sudo mn -c
```

---

## Attack Preset Menu

Use the interactive attack menu for quick preset configurations:

```bash
bash attack_menu.sh
```

**Presets available:**
| Preset | Flows | Rate (pps) | Workers |
|--------|-------|------------|---------|
| Flood 256 (default) | 300 | 400 | 6 |
| Flood heavy | 500 | 800 | 8 |
| Flood low rate | 300 | 150 | 4 |
| Custom | User-defined | User-defined | User-defined |

---

## Output Files

| File | Description |
|------|-------------|
| `/tmp/ryu_blacklist.csv` | Log of blacklisted MACs and IPs |
| `/tmp/evicted_flows.csv` | Log of evicted flows with utilization data |
| `/tmp/lambda_metrics.csv` | Lambda sweep analysis results |
| `/tmp/ryu_cmd` | Command interface file for the Ryu controller |
| `metrics_log.csv` | OVS metrics log (flow count, table fill %, lookup time) |

---

## Quick Start (All terminals)

```bash
# Terminal 1: Start Ryu controller
source venv/bin/activate
ryu-manager packet_sniffer.py

# Terminal 2: Start Mininet
sudo python3 simple_topo.py

# Terminal 3: Monitor flows
sudo python3 highlight_flows.py --bridge s1

# Terminal 4: Collect metrics
sudo python3 metrics_collector.py --switch s1

# Terminal 5 (from Mininet): Launch attacker
mininet> xterm h1
# In h1 xterm:
python3 attacker_demo.py --target 10.0.0.2 --renew

# Terminal 6: Enable detection
echo "attack_mode on" > /tmp/ryu_cmd
```

---

## Stopping the Project

1. **Mininet CLI**: Type `exit` or press `Ctrl+D`
2. **Ryu Controller**: Press `Ctrl+C`
3. **Other scripts**: Press `Ctrl+C`
4. **Clean up**: Run `sudo mn -c`
5. **Deactivate venv**: Run `deactivate`
