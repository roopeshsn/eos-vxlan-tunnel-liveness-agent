#!/usr/bin/env python3
"""VXLAN Tunnel Liveness Monitor for Arista EOS.

Passively monitors VXLAN tunnel health by correlating three signals:
  1. Vxlan1 interface oper status
  2. Real-time EVPN remote MAC events
  3. Periodic eAPI queries (show vxlan vtep, show vxlan address-table)

Install on EOS:
  configure
  daemon VxlanTunnelMonitor
     exec /usr/bin/python3 /mnt/flash/VxlanTunnelMonitor.py
     no shutdown

View status:
  show daemon VxlanTunnelMonitor
"""

import json
import sys
import time

import eossdk


AGENT_NAME = "VxlanTunnelMonitor"

EVPN_REMOTE_TYPES = frozenset([
    eossdk.MAC_ENTRY_EVPN_DYNAMIC_REMOTE,
    eossdk.MAC_ENTRY_EVPN_CONFIGURED_REMOTE,
    eossdk.MAC_ENTRY_PEER_EVPN_REMOTE,
])


class VtepHealth:
    UNKNOWN = "UNKNOWN"
    UP = "UP"
    DEGRADED = "DEGRADED"
    DOWN = "DOWN"


class VtepInfo:
    def __init__(self, vtep_ip, now):
        self.vtep_ip = vtep_ip
        self.health = VtepHealth.UNKNOWN
        self.mac_count = 0
        self.prev_mac_count = 0
        self.last_activity_time = now
        self.first_seen_time = now
        self.consecutive_absent = 0
        self.mac_addresses = set()


class AgentConfig:
    def __init__(self):
        self.poll_interval = 30.0
        self.down_threshold = 120.0
        self.degraded_threshold = 60.0
        self.min_mac_count = 1
        self.absent_cycles_down = 3


class VxlanTunnelMonitor(eossdk.AgentHandler, eossdk.IntfHandler,
                         eossdk.MacTableHandler, eossdk.TimeoutHandler):

    def __init__(self, sdk):
        self.agent_mgr = sdk.get_agent_mgr()
        self.intf_mgr = sdk.get_intf_mgr()
        self.mac_table_mgr = sdk.get_mac_table_mgr()
        self.timeout_mgr = sdk.get_timeout_mgr()
        self.eapi_mgr = sdk.get_eapi_mgr()
        self.tracer = eossdk.Tracer(AGENT_NAME)

        eossdk.AgentHandler.__init__(self, self.agent_mgr)
        eossdk.IntfHandler.__init__(self, self.intf_mgr)
        eossdk.MacTableHandler.__init__(self, self.mac_table_mgr)
        eossdk.TimeoutHandler.__init__(self, self.timeout_mgr)

        self.vxlan1 = eossdk.IntfId("Vxlan1")
        self.vxlan1_oper_up = False
        self.vteps = {}
        self.mac_to_vtep = {}
        self.config = AgentConfig()

    # -- AgentHandler callbacks --

    def on_initialized(self):
        self.tracer.trace0("%s initialized" % AGENT_NAME)
        self._load_config()

        if self.intf_mgr.exists(self.vxlan1):
            self.vxlan1_oper_up = (
                self.intf_mgr.oper_status(self.vxlan1) == eossdk.INTF_OPER_UP
            )
        self.watch_intf(self.vxlan1, True)
        self.watch_all_mac_entries(True)

        self._run_health_check()
        self._publish_status()

        self.timeout_time_is(eossdk.now() + self.config.poll_interval)
        self.agent_mgr.status_set("agent_status", "running")

    def on_agent_option(self, name, value):
        self.tracer.trace3("Option changed: %s=%s" % (name, value))
        self._load_config()

    def on_agent_enabled(self, enabled):
        if not enabled:
            self.tracer.trace0("Shutting down")
            self.watch_all_mac_entries(False)
            self.watch_intf(self.vxlan1, False)
            self.timeout_time_is(eossdk.never)
            self._clear_all_status()
            self.agent_mgr.agent_shutdown_complete_is(True)

    # -- IntfHandler callbacks --

    def on_oper_status(self, intf_id, oper_status):
        if intf_id != self.vxlan1:
            return

        was_up = self.vxlan1_oper_up
        self.vxlan1_oper_up = (oper_status == eossdk.INTF_OPER_UP)
        self.tracer.trace0("Vxlan1 oper status: %s" %
                           ("UP" if self.vxlan1_oper_up else "DOWN"))

        if was_up and not self.vxlan1_oper_up:
            now = time.monotonic()
            for vtep in self.vteps.values():
                self._transition_vtep(vtep, VtepHealth.DOWN,
                                      "Vxlan1 interface down", now)
            self._publish_status()
        elif not was_up and self.vxlan1_oper_up:
            self._run_health_check()
            self._publish_status()

    # -- MacTableHandler callbacks --

    def on_mac_entry_set(self, entry):
        mac_key = entry.mac_key()
        try:
            entry_type = self.mac_table_mgr.type(mac_key)
        except Exception:
            return
        if entry_type not in EVPN_REMOTE_TYPES:
            return

        vlan_id = mac_key.vlan_id()
        mac_addr = mac_key.eth_addr().to_string()
        lookup = (vlan_id, mac_addr)
        vtep_ip = self.mac_to_vtep.get(lookup)
        if vtep_ip and vtep_ip in self.vteps:
            self.vteps[vtep_ip].last_activity_time = time.monotonic()
            self.vteps[vtep_ip].mac_addresses.add(lookup)

    def on_mac_entry_del(self, mac_key):
        vlan_id = mac_key.vlan_id()
        mac_addr = mac_key.eth_addr().to_string()
        lookup = (vlan_id, mac_addr)
        vtep_ip = self.mac_to_vtep.get(lookup)
        if vtep_ip and vtep_ip in self.vteps:
            self.vteps[vtep_ip].last_activity_time = time.monotonic()
            self.vteps[vtep_ip].mac_addresses.discard(lookup)

    # -- TimeoutHandler callbacks --

    def on_timeout(self):
        try:
            self._run_health_check()
            self._publish_status()
        except Exception as e:
            self.tracer.trace0("Health check error: %s" % e)
        finally:
            self.timeout_time_is(eossdk.now() + self.config.poll_interval)

    # -- Internal: configuration --

    def _load_config(self):
        def _float(name, default):
            val = self.agent_mgr.agent_option(name)
            if val:
                try:
                    return float(val)
                except ValueError:
                    self.tracer.trace0("Invalid %s: %s" % (name, val))
            return default

        def _int(name, default):
            val = self.agent_mgr.agent_option(name)
            if val:
                try:
                    return int(val)
                except ValueError:
                    self.tracer.trace0("Invalid %s: %s" % (name, val))
            return default

        self.config.poll_interval = _float("poll_interval", 30.0)
        self.config.down_threshold = _float("down_threshold", 120.0)
        self.config.degraded_threshold = _float("degraded_threshold", 60.0)
        self.config.min_mac_count = _int("min_mac_count", 1)
        self.config.absent_cycles_down = _int("absent_cycles_down", 3)

        if self.config.degraded_threshold >= self.config.down_threshold:
            self.config.degraded_threshold = self.config.down_threshold * 0.5
            self.tracer.trace0(
                "degraded_threshold >= down_threshold, adjusted to %.1f" %
                self.config.degraded_threshold)

        self.tracer.trace3(
            "Config: poll=%.0fs degraded=%.0fs down=%.0fs min_mac=%d absent=%d"
            % (self.config.poll_interval, self.config.degraded_threshold,
               self.config.down_threshold, self.config.min_mac_count,
               self.config.absent_cycles_down))

    # -- Internal: eAPI queries --

    def _run_health_check(self):
        if not self.vxlan1_oper_up:
            return

        current_vteps = self._eapi_get_vtep_list()
        if current_vteps is None:
            return

        self._eapi_refresh_mac_vtep_mapping()
        self._evaluate_all_vtep_health(current_vteps)

    def _eapi_get_vtep_list(self):
        try:
            resp = self.eapi_mgr.run_show_cmd("show vxlan vtep")
        except Exception as e:
            self.tracer.trace0("eAPI call failed: %s" % e)
            return None

        if not resp.success():
            self.tracer.trace0("show vxlan vtep failed: %s" %
                               resp.error_message())
            return None

        try:
            output = resp.responses()
            if not output:
                return set()
            data = json.loads(output[0])
        except (json.JSONDecodeError, IndexError) as e:
            self.tracer.trace0("Error parsing vtep list: %s" % e)
            return None

        vtep_ips = set()
        if "vteps" in data:
            raw = data["vteps"]
            if isinstance(raw, list):
                vtep_ips = set(str(ip) for ip in raw)
            elif isinstance(raw, dict):
                vtep_ips = set(str(ip) for ip in raw.keys())
        elif "vtepPeers" in data:
            vtep_ips = set(str(ip) for ip in data["vtepPeers"])
        else:
            for key, val in data.items():
                if isinstance(val, dict):
                    for sub_key, sub_val in val.items():
                        if isinstance(sub_val, list):
                            for item in sub_val:
                                if isinstance(item, dict):
                                    ip = item.get("vtepIp", item.get("ip", ""))
                                    if ip:
                                        vtep_ips.add(str(ip))
                                elif isinstance(item, str):
                                    vtep_ips.add(item)

        self.tracer.trace5("Discovered %d VTEPs" % len(vtep_ips))
        return vtep_ips

    def _eapi_refresh_mac_vtep_mapping(self):
        try:
            resp = self.eapi_mgr.run_show_cmd("show vxlan address-table")
        except Exception as e:
            self.tracer.trace0("eAPI call failed: %s" % e)
            return

        if not resp.success():
            self.tracer.trace0("show vxlan address-table failed: %s" %
                               resp.error_message())
            return

        try:
            output = resp.responses()
            if not output:
                return
            data = json.loads(output[0])
        except (json.JSONDecodeError, IndexError) as e:
            self.tracer.trace0("Error parsing address table: %s" % e)
            return

        new_mapping = {}
        addresses = []
        if "addresses" in data:
            raw = data["addresses"]
            if isinstance(raw, list):
                addresses = raw
            elif isinstance(raw, dict):
                addresses = raw.get("addrList", raw.get("entries", []))
        elif "addrTable" in data:
            tbl = data["addrTable"]
            if isinstance(tbl, dict):
                addresses = tbl.get("addrList", tbl.get("entries", []))
            elif isinstance(tbl, list):
                addresses = tbl

        for entry in addresses:
            if not isinstance(entry, dict):
                continue
            mac = entry.get("macAddress", entry.get("mac", ""))
            vtep = entry.get("vtepAddr", entry.get("remoteVtep",
                             entry.get("vtep", "")))
            vlan = entry.get("vlanId", entry.get("vlan", 0))
            if mac and vtep and vlan:
                try:
                    new_mapping[(int(vlan), str(mac))] = str(vtep)
                except (ValueError, TypeError):
                    continue

        self.mac_to_vtep = new_mapping
        self.tracer.trace5("MAC-VTEP mapping: %d entries" % len(new_mapping))

    # -- Internal: health evaluation --

    def _evaluate_all_vtep_health(self, current_vteps):
        now = time.monotonic()
        known = set(self.vteps.keys())

        for vtep_ip in current_vteps - known:
            self.tracer.trace0("New VTEP discovered: %s" % vtep_ip)
            self.vteps[vtep_ip] = VtepInfo(vtep_ip, now)

        for vtep_ip, vtep in list(self.vteps.items()):
            present = vtep_ip in current_vteps

            vtep.prev_mac_count = vtep.mac_count
            vtep.mac_count = sum(
                1 for v in self.mac_to_vtep.values() if v == vtep_ip)
            vtep.mac_addresses = set(
                k for k, v in self.mac_to_vtep.items() if v == vtep_ip)

            if present:
                vtep.consecutive_absent = 0
            else:
                vtep.consecutive_absent += 1

            new_health = self._evaluate_single_vtep(vtep, present, now)
            if new_health != vtep.health:
                reason = self._health_reason(vtep, present, now)
                self._transition_vtep(vtep, new_health, reason, now)

            gc_limit = self.config.absent_cycles_down * 3
            if (vtep.health == VtepHealth.DOWN
                    and vtep.consecutive_absent > gc_limit):
                self.tracer.trace3("Removing stale VTEP: %s" % vtep_ip)
                self._delete_vtep_status(vtep_ip)
                del self.vteps[vtep_ip]

    def _evaluate_single_vtep(self, vtep, present, now):
        if not self.vxlan1_oper_up:
            return VtepHealth.DOWN

        if not present:
            if vtep.consecutive_absent >= self.config.absent_cycles_down:
                return VtepHealth.DOWN
            if vtep.health in (VtepHealth.UP, VtepHealth.UNKNOWN):
                return VtepHealth.DEGRADED
            return vtep.health

        inactive = now - vtep.last_activity_time

        if vtep.mac_count < self.config.min_mac_count:
            if inactive > self.config.down_threshold:
                return VtepHealth.DOWN
            if inactive > self.config.degraded_threshold:
                return VtepHealth.DEGRADED
            if vtep.health == VtepHealth.UNKNOWN:
                return VtepHealth.DEGRADED
            return vtep.health

        if inactive > self.config.down_threshold:
            return VtepHealth.DOWN
        if inactive > self.config.degraded_threshold:
            return VtepHealth.DEGRADED

        if (vtep.prev_mac_count > 0
                and vtep.mac_count < vtep.prev_mac_count * 0.5
                and vtep.health == VtepHealth.UP):
            return VtepHealth.DEGRADED

        return VtepHealth.UP

    def _health_reason(self, vtep, present, now):
        if not self.vxlan1_oper_up:
            return "Vxlan1 interface down"
        parts = []
        if not present:
            parts.append("absent from VTEP list (%d cycles)" %
                         vtep.consecutive_absent)
        if vtep.mac_count < self.config.min_mac_count:
            parts.append("mac_count=%d < min=%d" %
                         (vtep.mac_count, self.config.min_mac_count))
        inactive = now - vtep.last_activity_time
        if inactive > self.config.degraded_threshold:
            parts.append("inactive %.0fs" % inactive)
        if (vtep.prev_mac_count > 0
                and vtep.mac_count < vtep.prev_mac_count * 0.5):
            parts.append("mac_count dropped %d->%d" %
                         (vtep.prev_mac_count, vtep.mac_count))
        return "; ".join(parts) if parts else "healthy"

    # -- Internal: state transitions and status --

    def _transition_vtep(self, vtep, new_health, reason, now):
        old = vtep.health
        vtep.health = new_health
        self.tracer.trace0("VTEP %s: %s -> %s (%s)" %
                           (vtep.vtep_ip, old, new_health, reason))

        prefix = "vtep/%s" % vtep.vtep_ip
        self.agent_mgr.status_set("%s/health" % prefix, new_health)
        self.agent_mgr.status_set("%s/mac_count" % prefix,
                                  str(vtep.mac_count))
        self.agent_mgr.status_set("%s/reason" % prefix, reason)
        inactive = now - vtep.last_activity_time
        self.agent_mgr.status_set("%s/last_activity" % prefix,
                                  "%.1fs ago" % inactive)

    def _publish_status(self):
        self.agent_mgr.status_set(
            "vxlan1_status", "UP" if self.vxlan1_oper_up else "DOWN")
        self.agent_mgr.status_set("vtep_count", str(len(self.vteps)))

        up = sum(1 for v in self.vteps.values()
                 if v.health == VtepHealth.UP)
        degraded = sum(1 for v in self.vteps.values()
                       if v.health == VtepHealth.DEGRADED)
        down = sum(1 for v in self.vteps.values()
                   if v.health == VtepHealth.DOWN)
        self.agent_mgr.status_set(
            "summary", "vteps=%d up=%d degraded=%d down=%d" %
            (len(self.vteps), up, degraded, down))

    def _delete_vtep_status(self, vtep_ip):
        prefix = "vtep/%s" % vtep_ip
        for suffix in ("health", "mac_count", "reason", "last_activity"):
            self.agent_mgr.status_del("%s/%s" % (prefix, suffix))

    def _clear_all_status(self):
        for vtep_ip in self.vteps:
            self._delete_vtep_status(vtep_ip)
        for key in ("summary", "vtep_count", "vxlan1_status", "agent_status"):
            self.agent_mgr.status_del(key)


if __name__ == "__main__":
    sdk = eossdk.Sdk(AGENT_NAME)
    _ = VxlanTunnelMonitor(sdk)
    sdk.main_loop(sys.argv)
