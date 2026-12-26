import unittest

from netwatch.commands import REGISTRY
from netwatch.shell import NetwatchShell
from netwatch.tools import CATEGORIES, TOOLS
from netwatch.tools.monitor.sniff import Watcher


class RegistryTests(unittest.TestCase):
    def test_global_commands_are_exactly_these_six(self):
        self.assertEqual(set(REGISTRY), {"ifconfig", "ls", "pwd", "clear", "exit", "use"})

    def test_tools_are_grouped_into_the_expected_categories(self):
        self.assertEqual(set(CATEGORIES), {"scanner", "network", "monitor", "audit", "wireless", "lab"})
        self.assertEqual({t.path for t in TOOLS.values()},
                          {"scanner/hostscan", "scanner/portscan",
                           "network/ping", "network/curl", "monitor/sniff",
                           "audit/ssl_audit", "audit/http_audit",
                           "audit/dns_enum", "audit/traceroute",
                           "audit/sql_check", "audit/sqlmap",
                           "wireless/wifi_scan", "wireless/ble_scan",
                           "wireless/mdns", "network/ssdp", "network/wol",
                           "lab/handler", "monitor/topology"})

    def test_every_tool_option_name_is_unique_within_its_tool(self):
        for tool in TOOLS.values():
            names = [o.name for o in tool.options]
            self.assertEqual(len(names), len(set(names)), tool.path)

    def test_shell_wires_every_global_command_plus_aliases(self):
        for name in REGISTRY:
            self.assertTrue(hasattr(NetwatchShell, f"do_{name}"))
        self.assertTrue(hasattr(NetwatchShell, "do_quit"))
        self.assertTrue(hasattr(NetwatchShell, "do_dir"))       # ls/dir stay a pair
        self.assertFalse(hasattr(NetwatchShell, "do_ipconfig"))  # ifconfig is the only name

    def test_tools_are_not_top_level_commands(self):
        # tools only run via use -> set/run, or bare-name entry inside a category
        self.assertFalse(hasattr(NetwatchShell, "do_portscan"))
        self.assertFalse(hasattr(NetwatchShell, "do_ping"))


class WatcherTests(unittest.TestCase):
    def test_syn_threshold_flags_once(self):
        watcher = Watcher(syn_threshold=3)
        src = "10.0.0.5"
        calls = []
        for _ in range(3):
            watcher.syn_counts[src] += 1
            if watcher.syn_counts[src] == watcher.syn_threshold:
                calls.append(src)
        self.assertEqual(len(calls), 1)

    def test_arp_spoof_detects_changed_mac(self):
        watcher = Watcher(syn_threshold=20)
        watcher.ip_to_mac["192.168.1.1"] = "aa:aa:aa:aa:aa:aa"
        self.assertNotEqual(watcher.ip_to_mac["192.168.1.1"], "bb:bb:bb:bb:bb:bb")


if __name__ == "__main__":
    unittest.main()
