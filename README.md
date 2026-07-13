# VxlanTunnelMonitor

An EOS SDK agent that passively monitors VXLAN tunnel liveness on Arista switches. Detects "zombie" VTEPs — control plane up, data plane broken — by correlating Vxlan1 interface status, EVPN MAC activity, and VTEP peer list presence.

## How it works

Three signals are correlated to determine per-VTEP health:

| Signal | Source | Speed |
|--------|--------|-------|
| Vxlan1 interface status | `IntfHandler` | Real-time |
| EVPN remote MAC events | `MacTableHandler` | Real-time |
| VTEP peer list & address table | `eapi_mgr` (periodic) | Configurable |

Per-VTEP health states: **UP** → **DEGRADED** → **DOWN**

| Transition | Trigger |
|------------|---------|
| UP → DEGRADED | VTEP absent 1 cycle, 50%+ MAC loss, or inactivity > `degraded_threshold` |
| UP/DEGRADED → DOWN | Vxlan1 down, absent ≥ `absent_cycles_down`, or inactivity > `down_threshold` |
| Any → UP | VTEP present, MACs ≥ `min_mac_count`, recent activity |

## Getting started

### Prerequisites

- Arista switch running EOS with EosSdk support
- Python 3 (for `.py` version) or `g++` with `-leos -ljansson` (for C++ version)

### Install (Python)

```bash
scp VxlanTunnelMonitor.py switch:/mnt/flash/
```

```
configure
daemon VxlanTunnelMonitor
   exec /usr/bin/python3 /mnt/flash/VxlanTunnelMonitor.py
   no shutdown
```

### Install (C++)

Build on the switch:

```bash
g++ -std=c++17 -o /mnt/flash/VxlanTunnelMonitor VxlanTunnelMonitor.cpp -leos -ljansson
```

```
configure
daemon VxlanTunnelMonitor
   exec /mnt/flash/VxlanTunnelMonitor
   no shutdown
```

## Configuration

Set via daemon options (all optional):

```
daemon VxlanTunnelMonitor
   option poll_interval value 30
   option down_threshold value 120
   option degraded_threshold value 60
   option min_mac_count value 1
   option absent_cycles_down value 3
```

| Option | Default | Description |
|--------|---------|-------------|
| `poll_interval` | 30 | Seconds between eAPI health checks |
| `down_threshold` | 120 | Seconds of inactivity before DOWN |
| `degraded_threshold` | 60 | Seconds of inactivity before DEGRADED |
| `min_mac_count` | 1 | Minimum EVPN MACs for UP status |
| `absent_cycles_down` | 3 | Consecutive absent polls before DOWN |

Options can be changed at runtime — the agent reloads on `on_agent_option`.

## Viewing status

```
show daemon VxlanTunnelMonitor
```

Example output:

```
Agent: VxlanTunnelMonitor (running)
  agent_status:             running
  vxlan1_status:            UP
  vtep_count:               3
  summary:                  vteps=3 up=2 degraded=1 down=0
  vtep/10.0.0.1/health:    UP
  vtep/10.0.0.1/mac_count: 47
  vtep/10.0.0.1/reason:    healthy
  vtep/10.0.0.2/health:    DEGRADED
  vtep/10.0.0.2/mac_count: 3
  vtep/10.0.0.2/reason:    mac_count dropped 28->3
  vtep/10.0.0.3/health:    UP
  vtep/10.0.0.3/mac_count: 22
  vtep/10.0.0.3/reason:    healthy
```

## Logs

Agent logs are written to `/var/log/agents/VxlanTunnelMonitor-*`. Enable verbose tracing:

```
trace VxlanTunnelMonitor-VxlanTunnelMonitor setting VxlanTunnelMonitor/0-9
```

## Running tests

Tests mock the `eossdk` module and run off-switch:

```bash
python3 -m pytest tests/ -v
```

## Limitations

- **Passive only** — cannot detect data-plane-only failures where the VTEP is present and MACs are learning but encap/decap is broken. Active probing would require a peer agent on each remote VTEP.
- **No EVPN route visibility** — `bgp_mgr` only supports IPv4/IPv6 unicast, not EVPN AFI/SAFI. BGP EVPN state is not directly correlated.
- **eAPI JSON format varies** — the agent uses flexible key fallbacks, but untested EOS versions may need parser updates.
