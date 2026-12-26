import json
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

from netwatch.tools.monitor.topology import collector as collector_mod
from netwatch.tools.monitor.topology.collector import (
    Collector, parse_arp_table, parse_gateway)
from netwatch.tools.monitor.topology.model import Host, vendor_for
from netwatch.tools.monitor.topology.server import make_handler


class ModelTests(unittest.TestCase):
    def test_vendor_lookup(self):
        self.assertEqual(vendor_for("b8:27:eb:01:02:03"), "Raspberry Pi")
        self.assertEqual(vendor_for("00:11:22:33:44:55"), "")

    def test_host_dict_honest_bandwidth(self):
        data = Host(ip="192.168.1.5").to_dict()
        self.assertIsNone(data["download_mbps"])
        self.assertEqual(data["name"], "192.168.1.5")


class CollectorTests(unittest.TestCase):
    def test_parse_arp_linux_and_windows(self):
        linux = ("IP address HW type Flags HW address Mask Device\n"
                 "192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0\n")
        self.assertEqual(parse_arp_table(linux),
                         {"192.168.1.1": "aa:bb:cc:dd:ee:ff"})
        # Windows `arp -a` uses hyphen MACs and also lists broadcast /
        # multicast entries that must not become hosts on the map.
        windows = (
            "Interface: 192.168.1.10 --- 0x6\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\n"
            "  192.168.1.52          11-22-33-44-55-66     dynamic\n"
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
            "  224.0.0.22            01-00-5e-00-00-16     static\n"
            "  255.255.255.255       ff-ff-ff-ff-ff-ff     static\n")
        self.assertEqual(parse_arp_table(windows), {
            "192.168.1.1": "aa:bb:cc:dd:ee:ff",
            "192.168.1.52": "11:22:33:44:55:66",
        })

    def test_parse_gateway_windows_and_macos(self):
        windows = ("          0.0.0.0          0.0.0.0      192.168.100.1"
                   "     192.168.100.10     25\n")
        self.assertEqual(parse_gateway(windows, "Windows"), "192.168.100.1")
        macos = "   gateway: 192.168.0.1\n  interface: en0\n"
        self.assertEqual(parse_gateway(macos, "Darwin"), "192.168.0.1")
        self.assertEqual(parse_gateway("nothing here", "Windows"), "")

    def test_scapy_failure_falls_back_to_ping(self):
        # No Npcap/admin: srp raises (various types). The full scan must
        # fall back to ping instead of failing every collect cycle.
        col = Collector(subnet="192.168.1.0/30")
        col.gateway = "192.168.1.1"
        class FakePacket:
            def __truediv__(self, other):
                return self
        def boom(*args, **kwargs):
            raise RuntimeError("No libpcap provider available!")
        with unittest.mock.patch.object(collector_mod, "srp", boom), \
                unittest.mock.patch.object(
                    collector_mod, "Ether", lambda **kw: FakePacket()), \
                unittest.mock.patch.object(
                    collector_mod, "ARP", lambda **kw: FakePacket()), \
                unittest.mock.patch.object(
                    collector_mod, "_ping",
                    lambda ip, timeout=1.0: 1.0 if ip.endswith(".1") else None), \
                unittest.mock.patch.object(
                    collector_mod, "read_arp_table",
                    lambda: {"192.168.1.1": "aa:bb:cc:dd:ee:ff"}), \
                unittest.mock.patch.object(
                    collector_mod, "_reverse_name", lambda ip: ""):
            col._full_scan()
        hosts = list(col.hosts.values())
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0].ip, "192.168.1.1")
        self.assertEqual(hosts[0].mac, "aa:bb:cc:dd:ee:ff")

    def test_upsert_merges_and_marks_gateway(self):
        col = Collector(subnet="192.168.1.0/24")
        col.gateway = "192.168.1.1"
        col._upsert("192.168.1.1", "aa:bb:cc:dd:ee:ff", 1.2)
        col._upsert("192.168.1.1", "aa:bb:cc:dd:ee:ff", 1.5)
        snap = col.snapshot()
        self.assertEqual(len(snap["hosts"]), 1)
        self.assertTrue(snap["hosts"][0]["is_gateway"])
        self.assertEqual(snap["hosts"][0]["latency_ms"], 1.5)
        self.assertFalse(snap["traffic_measured"])


class ServerTests(unittest.TestCase):
    def test_api_and_static(self):
        col = Collector(subnet="192.168.1.0/24")
        col._upsert("192.168.1.1", "aa:bb:cc:dd:ee:ff", 1.0)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(col))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            with urllib.request.urlopen(base + "/api/topology") as resp:
                data = json.loads(resp.read())
            self.assertEqual(data["hosts"][0]["ip"], "192.168.1.1")
            with urllib.request.urlopen(base + "/") as resp:
                self.assertIn(b"Peta Topologi", resp.read())
            with urllib.request.urlopen(base + "/topology.js") as resp:
                self.assertIn(b"/api/topology", resp.read())
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()


class EnrichTests(unittest.TestCase):
    def test_enrich_ports_fills_open_ports(self):
        col = Collector(subnet="192.168.1.0/24")
        col._upsert("192.168.1.52", "aa:bb:cc:dd:ee:ff", 1.0)
        def fake_check(ip, port, timeout, banner):
            return (port, None) if port in (80, 554) else None
        # 554 is not in COMMON_PORTS; use 80 + 443 instead
        def fake_check2(ip, port, timeout, banner):
            return (port, None) if port in (80, 443) else None
        with unittest.mock.patch(
                "netwatch.tools.scanner.portscan._check", fake_check2):
            col._enrich_ports()
        host = list(col.hosts.values())[0]
        self.assertEqual([p["port"] for p in host.ports], [80, 443])
        self.assertEqual(host.ports[0]["service"], "http")


class AuthTests(unittest.TestCase):
    def test_token_required_when_set(self):
        col = Collector(subnet="192.168.1.0/24")
        server = ThreadingHTTPServer(("127.0.0.1", 0),
                                     make_handler(col, token="rahasia"))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(base + "/api/topology")
            self.assertEqual(ctx.exception.code, 401)
            with urllib.request.urlopen(
                    base + "/api/topology?token=rahasia") as resp:
                self.assertEqual(resp.status, 200)
        finally:
            server.shutdown()

    def test_js_escapes_network_data(self):
        from pathlib import Path
        js = (Path(__file__).parent.parent / "netwatch" / "tools" /
              "monitor" / "topology" / "static" / "topology.js").read_text()
        self.assertIn("const esc =", js)
        self.assertIn("esc(h.name)", js)
        self.assertNotIn("${h.name}</text>", js)
