"""Unit tests for VxlanTunnelMonitor with mocked eossdk."""

import json
import sys
import time
import types
import unittest
from unittest.mock import MagicMock, patch


# -- Build a mock eossdk module before importing the agent --

def _build_mock_eossdk():
    mod = types.ModuleType("eossdk")

    # Constants
    mod.INTF_OPER_UP = 1
    mod.INTF_OPER_DOWN = 2
    mod.MAC_ENTRY_LEARNED_DYNAMIC = 10
    mod.MAC_ENTRY_EVPN_DYNAMIC_REMOTE = 20
    mod.MAC_ENTRY_EVPN_CONFIGURED_REMOTE = 21
    mod.MAC_ENTRY_PEER_EVPN_REMOTE = 22
    mod.never = 0

    _now_value = [1000.0]

    def _now():
        return _now_value[0]

    def _advance(seconds):
        _now_value[0] += seconds

    mod.now = _now
    mod._advance = _advance

    # Handler base classes (no-op)
    class AgentHandler:
        def __init__(self, mgr):
            pass

    class IntfHandler:
        def __init__(self, mgr):
            pass
        def watch_intf(self, intf_id, watch):
            pass
        def watch_all_intfs(self, watch):
            pass

    class MacTableHandler:
        def __init__(self, mgr):
            pass
        def watch_all_mac_entries(self, watch):
            pass

    class TimeoutHandler:
        def __init__(self, mgr):
            pass
        def timeout_time_is(self, t):
            self._next_timeout = t

    mod.AgentHandler = AgentHandler
    mod.IntfHandler = IntfHandler
    mod.MacTableHandler = MacTableHandler
    mod.TimeoutHandler = TimeoutHandler

    # IntfId
    class IntfId:
        def __init__(self, name):
            self._name = name
        def __eq__(self, other):
            return isinstance(other, IntfId) and self._name == other._name
        def __hash__(self):
            return hash(self._name)
        def to_string(self):
            return self._name

    mod.IntfId = IntfId

    # EthAddr
    class EthAddr:
        def __init__(self, addr):
            self._addr = addr
        def to_string(self):
            return self._addr

    mod.EthAddr = EthAddr

    # MacKey
    class MacKey:
        def __init__(self, vlan_id, eth_addr):
            self._vlan_id = vlan_id
            self._eth_addr = eth_addr
        def vlan_id(self):
            return self._vlan_id
        def eth_addr(self):
            return self._eth_addr

    mod.MacKey = MacKey

    # MacEntry (simplified)
    class MacEntry:
        def __init__(self, mac_key):
            self._mac_key = mac_key
        def mac_key(self):
            return self._mac_key

    mod.MacEntry = MacEntry

    # Tracer
    class Tracer:
        def __init__(self, name):
            self.name = name
            self.messages = []
        def trace0(self, msg):
            self.messages.append(("trace0", msg))
        def trace1(self, msg):
            self.messages.append(("trace1", msg))
        def trace3(self, msg):
            self.messages.append(("trace3", msg))
        def trace5(self, msg):
            self.messages.append(("trace5", msg))
        def trace7(self, msg):
            self.messages.append(("trace7", msg))

    mod.Tracer = Tracer

    # Sdk
    class Sdk:
        def __init__(self, name=""):
            self._agent_mgr = MagicMock()
            self._intf_mgr = MagicMock()
            self._mac_table_mgr = MagicMock()
            self._timeout_mgr = MagicMock()
            self._eapi_mgr = MagicMock()
            self._agent_mgr.agent_option.return_value = ""

        def get_agent_mgr(self):
            return self._agent_mgr
        def get_intf_mgr(self):
            return self._intf_mgr
        def get_mac_table_mgr(self):
            return self._mac_table_mgr
        def get_timeout_mgr(self):
            return self._timeout_mgr
        def get_eapi_mgr(self):
            return self._eapi_mgr
        def main_loop(self, argv):
            pass

    mod.Sdk = Sdk

    return mod


mock_eossdk = _build_mock_eossdk()
sys.modules["eossdk"] = mock_eossdk

from VxlanTunnelMonitor import (
    VxlanTunnelMonitor, VtepHealth, VtepInfo, AgentConfig,
)


def _make_eapi_response(success, data=None, error_msg=""):
    resp = MagicMock()
    resp.success.return_value = success
    resp.error_message.return_value = error_msg
    if data is not None:
        resp.responses.return_value = [json.dumps(data)]
    else:
        resp.responses.return_value = []
    return resp


def _make_vtep_response(vtep_ips):
    return _make_eapi_response(True, {"vteps": vtep_ips})


def _make_addr_table_response(entries):
    """entries: list of (mac, vlan, vtep_ip) tuples."""
    addr_list = [
        {"macAddress": mac, "vlanId": vlan, "vtepAddr": vtep}
        for mac, vlan, vtep in entries
    ]
    return _make_eapi_response(True, {"addresses": addr_list})


class TestVxlanTunnelMonitor(unittest.TestCase):

    def _create_agent(self):
        sdk = mock_eossdk.Sdk(AGENT_NAME := "VxlanTunnelMonitor")
        sdk._intf_mgr.exists.return_value = True
        sdk._intf_mgr.oper_status.return_value = mock_eossdk.INTF_OPER_UP
        sdk._agent_mgr.agent_option.return_value = ""
        agent = VxlanTunnelMonitor(sdk)
        return agent, sdk

    def _init_agent_with_vteps(self, vtep_ips, addr_entries=None):
        agent, sdk = self._create_agent()
        if addr_entries is None:
            addr_entries = []

        def eapi_side_effect(cmd):
            if "vtep" in cmd:
                return _make_vtep_response(vtep_ips)
            if "address-table" in cmd:
                return _make_addr_table_response(addr_entries)
            return _make_eapi_response(False, error_msg="unknown cmd")

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_side_effect
        agent.on_initialized()
        return agent, sdk

    # -- Initialization tests --

    def test_init_discovers_vteps(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1", "10.0.0.2"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1"),
             ("aa:bb:cc:00:00:02", 100, "10.0.0.2")])

        self.assertIn("10.0.0.1", agent.vteps)
        self.assertIn("10.0.0.2", agent.vteps)
        self.assertEqual(len(agent.vteps), 2)

    def test_init_vxlan1_down(self):
        agent, sdk = self._create_agent()
        sdk._intf_mgr.oper_status.return_value = mock_eossdk.INTF_OPER_DOWN
        sdk._eapi_mgr.run_show_cmd.return_value = _make_vtep_response([])
        agent.on_initialized()
        self.assertFalse(agent.vxlan1_oper_up)

    def test_init_no_vxlan1(self):
        agent, sdk = self._create_agent()
        sdk._intf_mgr.exists.return_value = False
        sdk._eapi_mgr.run_show_cmd.return_value = _make_vtep_response([])
        agent.on_initialized()
        self.assertFalse(agent.vxlan1_oper_up)

    # -- VTEP discovery tests --

    def test_new_vtep_appears(self):
        agent, sdk = self._init_agent_with_vteps(["10.0.0.1"])
        self.assertEqual(len(agent.vteps), 1)

        def eapi_side_effect(cmd):
            if "vtep" in cmd:
                return _make_vtep_response(["10.0.0.1", "10.0.0.2"])
            if "address-table" in cmd:
                return _make_addr_table_response([])
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_side_effect
        agent.on_timeout()
        self.assertIn("10.0.0.2", agent.vteps)

    def test_vtep_disappears_degrades(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)

        def eapi_no_vteps(cmd):
            if "vtep" in cmd:
                return _make_vtep_response([])
            if "address-table" in cmd:
                return _make_addr_table_response([])
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_no_vteps
        agent.on_timeout()
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.DEGRADED)

    def test_vtep_absent_long_enough_goes_down(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        def eapi_no_vteps(cmd):
            if "vtep" in cmd:
                return _make_vtep_response([])
            if "address-table" in cmd:
                return _make_addr_table_response([])
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_no_vteps

        for _ in range(agent.config.absent_cycles_down):
            agent.on_timeout()

        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.DOWN)

    # -- Vxlan1 interface tests --

    def test_vxlan1_down_marks_all_down(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1", "10.0.0.2"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1"),
             ("aa:bb:cc:00:00:02", 100, "10.0.0.2")])

        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)
        self.assertEqual(agent.vteps["10.0.0.2"].health, VtepHealth.UP)

        agent.on_oper_status(
            mock_eossdk.IntfId("Vxlan1"), mock_eossdk.INTF_OPER_DOWN)

        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.DOWN)
        self.assertEqual(agent.vteps["10.0.0.2"].health, VtepHealth.DOWN)
        self.assertFalse(agent.vxlan1_oper_up)

    def test_vxlan1_up_triggers_recheck(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        agent.on_oper_status(
            mock_eossdk.IntfId("Vxlan1"), mock_eossdk.INTF_OPER_DOWN)
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.DOWN)

        def eapi_side_effect(cmd):
            if "vtep" in cmd:
                return _make_vtep_response(["10.0.0.1"])
            if "address-table" in cmd:
                return _make_addr_table_response(
                    [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_side_effect
        agent.on_oper_status(
            mock_eossdk.IntfId("Vxlan1"), mock_eossdk.INTF_OPER_UP)
        self.assertTrue(agent.vxlan1_oper_up)
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)

    def test_non_vxlan1_intf_ignored(self):
        agent, sdk = self._init_agent_with_vteps(["10.0.0.1"])
        agent.on_oper_status(
            mock_eossdk.IntfId("Ethernet1"), mock_eossdk.INTF_OPER_DOWN)
        self.assertTrue(agent.vxlan1_oper_up)

    # -- MAC event tests --

    def test_mac_event_updates_vtep_activity(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        initial_time = agent.vteps["10.0.0.1"].last_activity_time

        time.sleep(0.01)

        mac_key = mock_eossdk.MacKey(
            100, mock_eossdk.EthAddr("aa:bb:cc:00:00:01"))
        entry = mock_eossdk.MacEntry(mac_key)
        sdk._mac_table_mgr.type.return_value = (
            mock_eossdk.MAC_ENTRY_EVPN_DYNAMIC_REMOTE)

        agent.on_mac_entry_set(entry)
        self.assertGreater(
            agent.vteps["10.0.0.1"].last_activity_time, initial_time)

    def test_non_evpn_mac_ignored(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        initial_time = agent.vteps["10.0.0.1"].last_activity_time
        time.sleep(0.01)

        mac_key = mock_eossdk.MacKey(
            100, mock_eossdk.EthAddr("aa:bb:cc:00:00:01"))
        entry = mock_eossdk.MacEntry(mac_key)
        sdk._mac_table_mgr.type.return_value = (
            mock_eossdk.MAC_ENTRY_LEARNED_DYNAMIC)

        agent.on_mac_entry_set(entry)
        self.assertEqual(
            agent.vteps["10.0.0.1"].last_activity_time, initial_time)

    def test_mac_del_updates_activity(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        initial_time = agent.vteps["10.0.0.1"].last_activity_time
        time.sleep(0.01)

        mac_key = mock_eossdk.MacKey(
            100, mock_eossdk.EthAddr("aa:bb:cc:00:00:01"))
        agent.on_mac_entry_del(mac_key)
        self.assertGreater(
            agent.vteps["10.0.0.1"].last_activity_time, initial_time)

    def test_unknown_mac_ignored(self):
        agent, sdk = self._init_agent_with_vteps(["10.0.0.1"])

        mac_key = mock_eossdk.MacKey(
            999, mock_eossdk.EthAddr("ff:ff:ff:00:00:01"))
        entry = mock_eossdk.MacEntry(mac_key)
        sdk._mac_table_mgr.type.return_value = (
            mock_eossdk.MAC_ENTRY_EVPN_DYNAMIC_REMOTE)

        agent.on_mac_entry_set(entry)

    # -- Health evaluation tests --

    def test_vtep_with_macs_is_up(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)

    def test_vtep_no_macs_is_degraded(self):
        agent, sdk = self._init_agent_with_vteps(["10.0.0.1"], [])
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.DEGRADED)

    def test_inactivity_degrades_vtep(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)

        agent.vteps["10.0.0.1"].last_activity_time = (
            time.monotonic() - agent.config.degraded_threshold - 1)

        def eapi_side_effect(cmd):
            if "vtep" in cmd:
                return _make_vtep_response(["10.0.0.1"])
            if "address-table" in cmd:
                return _make_addr_table_response(
                    [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_side_effect
        agent.on_timeout()
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.DEGRADED)

    def test_long_inactivity_marks_down(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        agent.vteps["10.0.0.1"].last_activity_time = (
            time.monotonic() - agent.config.down_threshold - 1)

        def eapi_side_effect(cmd):
            if "vtep" in cmd:
                return _make_vtep_response(["10.0.0.1"])
            if "address-table" in cmd:
                return _make_addr_table_response(
                    [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_side_effect
        agent.on_timeout()
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.DOWN)

    def test_mac_count_drop_degrades(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:%02x" % i, 100, "10.0.0.1")
             for i in range(20)])
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)
        self.assertEqual(agent.vteps["10.0.0.1"].mac_count, 20)

        def eapi_fewer_macs(cmd):
            if "vtep" in cmd:
                return _make_vtep_response(["10.0.0.1"])
            if "address-table" in cmd:
                return _make_addr_table_response(
                    [("aa:bb:cc:00:00:00", 100, "10.0.0.1")])
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_fewer_macs
        agent.on_timeout()
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.DEGRADED)

    def test_vtep_recovers_to_up(self):
        agent, sdk = self._init_agent_with_vteps(["10.0.0.1"], [])
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.DEGRADED)

        def eapi_with_macs(cmd):
            if "vtep" in cmd:
                return _make_vtep_response(["10.0.0.1"])
            if "address-table" in cmd:
                return _make_addr_table_response(
                    [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_with_macs
        agent.on_timeout()
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)

    # -- eAPI failure tests --

    def test_eapi_failure_preserves_state(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)

        sdk._eapi_mgr.run_show_cmd.return_value = _make_eapi_response(
            False, error_msg="eAPI unavailable")

        agent.on_timeout()
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)

    def test_eapi_json_parse_error_preserves_state(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        resp = MagicMock()
        resp.success.return_value = True
        resp.responses.return_value = ["not valid json"]
        sdk._eapi_mgr.run_show_cmd.return_value = resp

        agent.on_timeout()
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)

    def test_eapi_exception_preserves_state_and_reschedules(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        sdk._eapi_mgr.run_show_cmd.side_effect = RuntimeError("boom")
        agent.on_timeout()
        self.assertEqual(agent.vteps["10.0.0.1"].health, VtepHealth.UP)

    # -- Config tests --

    def test_config_defaults(self):
        agent, sdk = self._create_agent()
        agent._load_config()
        self.assertEqual(agent.config.poll_interval, 30.0)
        self.assertEqual(agent.config.down_threshold, 120.0)
        self.assertEqual(agent.config.degraded_threshold, 60.0)
        self.assertEqual(agent.config.min_mac_count, 1)
        self.assertEqual(agent.config.absent_cycles_down, 3)

    def test_config_from_options(self):
        agent, sdk = self._create_agent()
        options = {
            "poll_interval": "15",
            "down_threshold": "90",
            "degraded_threshold": "30",
            "min_mac_count": "5",
            "absent_cycles_down": "2",
        }
        sdk._agent_mgr.agent_option.side_effect = lambda k: options.get(k, "")
        agent._load_config()
        self.assertEqual(agent.config.poll_interval, 15.0)
        self.assertEqual(agent.config.down_threshold, 90.0)
        self.assertEqual(agent.config.degraded_threshold, 30.0)
        self.assertEqual(agent.config.min_mac_count, 5)
        self.assertEqual(agent.config.absent_cycles_down, 2)

    def test_config_invalid_keeps_default(self):
        agent, sdk = self._create_agent()
        sdk._agent_mgr.agent_option.side_effect = (
            lambda k: "invalid" if k == "poll_interval" else "")
        agent._load_config()
        self.assertEqual(agent.config.poll_interval, 30.0)

    def test_config_degraded_ge_down_adjusted(self):
        agent, sdk = self._create_agent()
        options = {"degraded_threshold": "200", "down_threshold": "100"}
        sdk._agent_mgr.agent_option.side_effect = lambda k: options.get(k, "")
        agent._load_config()
        self.assertLess(
            agent.config.degraded_threshold, agent.config.down_threshold)

    # -- Status publishing tests --

    def test_status_published_on_init(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        calls = {c[0][0]: c[0][1]
                 for c in sdk._agent_mgr.status_set.call_args_list}
        self.assertEqual(calls.get("agent_status"), "running")
        self.assertEqual(calls.get("vxlan1_status"), "UP")
        self.assertIn("vtep/10.0.0.1/health", calls)

    def test_status_cleared_on_shutdown(self):
        agent, sdk = self._init_agent_with_vteps(["10.0.0.1"])
        agent.on_agent_enabled(False)
        sdk._agent_mgr.status_del.assert_called()

    # -- Garbage collection tests --

    def test_stale_vtep_garbage_collected(self):
        agent, sdk = self._init_agent_with_vteps(
            ["10.0.0.1"],
            [("aa:bb:cc:00:00:01", 100, "10.0.0.1")])

        def eapi_no_vteps(cmd):
            if "vtep" in cmd:
                return _make_vtep_response([])
            if "address-table" in cmd:
                return _make_addr_table_response([])
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_no_vteps

        gc_cycles = agent.config.absent_cycles_down * 3 + 1
        for _ in range(gc_cycles):
            agent.on_timeout()

        self.assertNotIn("10.0.0.1", agent.vteps)

    # -- Alternative JSON format tests --

    def test_vtep_list_dict_format(self):
        agent, sdk = self._create_agent()
        sdk._intf_mgr.exists.return_value = True
        sdk._intf_mgr.oper_status.return_value = mock_eossdk.INTF_OPER_UP

        def eapi_side_effect(cmd):
            if "vtep" in cmd:
                return _make_eapi_response(
                    True, {"vteps": {"10.0.0.1": {}, "10.0.0.2": {}}})
            if "address-table" in cmd:
                return _make_addr_table_response([])
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_side_effect
        agent.on_initialized()
        self.assertIn("10.0.0.1", agent.vteps)
        self.assertIn("10.0.0.2", agent.vteps)

    def test_addr_table_alt_keys(self):
        agent, sdk = self._create_agent()
        sdk._intf_mgr.exists.return_value = True
        sdk._intf_mgr.oper_status.return_value = mock_eossdk.INTF_OPER_UP

        def eapi_side_effect(cmd):
            if "vtep" in cmd:
                return _make_vtep_response(["10.0.0.1"])
            if "address-table" in cmd:
                return _make_eapi_response(True, {
                    "addrTable": {
                        "addrList": [
                            {"mac": "aa:bb:cc:00:00:01",
                             "vlan": 100,
                             "remoteVtep": "10.0.0.1"}
                        ]
                    }
                })
            return _make_eapi_response(False)

        sdk._eapi_mgr.run_show_cmd.side_effect = eapi_side_effect
        agent.on_initialized()
        self.assertEqual(agent.mac_to_vtep.get((100, "aa:bb:cc:00:00:01")),
                         "10.0.0.1")


if __name__ == "__main__":
    unittest.main()
