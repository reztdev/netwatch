import unittest
from unittest.mock import MagicMock, patch

from netwatch.tools.network import curl, ping
from netwatch.tools.scanner import hostscan, portscan

OK_HOSTSCAN = {"RHOSTS": "192.168.1.0/24", "IFACE": "", "TIMEOUT": "3.0"}
OK_PING = {"RHOSTS": "127.0.0.1", "COUNT": "4", "PROTO": "icmp", "TTL": "64",
           "PAYLOAD": "", "VERBOSE": "false"}
OK_PORTSCAN = {"RHOSTS": "example.com", "PORTS": "22,80,443", "TIMEOUT": "0.75", "BANNER": "false"}
OK_CURL = {"URL": "example.com", "METHOD": "GET", "HEADERS": "", "DATA": "", "OUTPUT": "", "TIMEOUT": "10"}


class HostScanTests(unittest.TestCase):
    def test_expand_handles_cidr_and_plain_host(self):
        self.assertEqual(hostscan._expand("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"])
        self.assertEqual(hostscan._expand("example.com"), ["example.com"])

    def test_ping_sweep_rejects_oversized_range(self):
        with patch("builtins.print") as mock_print:
            result = hostscan._ping_sweep("10.0.0.0/23", timeout=1.0)
        self.assertEqual(result, [])
        self.assertIn("narrow the range", mock_print.call_args[0][0])

    def test_arp_scan_used_when_scapy_present(self):
        with patch.object(hostscan, "srp", MagicMock()), \
             patch.object(hostscan, "_arp_scan", return_value=[("192.168.1.5", "aa:bb:cc:dd:ee:ff")]) as arp, \
             patch.object(hostscan, "_ping_sweep") as sweep, \
             patch("builtins.print"):
            hostscan._run(OK_HOSTSCAN, None)
        arp.assert_called_once()
        sweep.assert_not_called()

    def test_falls_back_to_ping_sweep_without_privileges(self):
        with patch.object(hostscan, "srp", MagicMock()), \
             patch.object(hostscan, "_arp_scan", side_effect=PermissionError()), \
             patch.object(hostscan, "_ping_sweep", return_value=["192.168.1.9"]) as sweep, \
             patch("builtins.print"):
            hostscan._run(OK_HOSTSCAN, None)
        sweep.assert_called_once()

    def test_falls_back_to_ping_sweep_without_scapy_installed(self):
        with patch.object(hostscan, "srp", None), \
             patch.object(hostscan, "_ping_sweep", return_value=[]) as sweep, \
             patch("builtins.print"):
            hostscan._run(OK_HOSTSCAN, None)
        sweep.assert_called_once()


class PingTests(unittest.TestCase):
    def test_icmp_default_uses_system_ping_when_scapy_missing(self):
        with patch.object(ping, "sr1", None), \
             patch.object(ping, "run_system_command", return_value=(0, "ok")) as run_mock, \
             patch("builtins.print"):
            ping._run(OK_PING, None)
        run_mock.assert_called_once()

    def test_tcp_udp_without_scapy_refuses_instead_of_system_ping(self):
        values = {**OK_PING, "PROTO": "tcp"}
        with patch.object(ping, "sr1", None), \
             patch.object(ping, "run_system_command") as run_mock, \
             patch("builtins.print"):
            ping._run(values, None)
        run_mock.assert_not_called()

    def test_permission_error_on_icmp_falls_back(self):
        with patch.object(ping, "sr1", MagicMock()), \
             patch.object(ping, "_scapy_ping", side_effect=PermissionError()), \
             patch.object(ping, "run_system_command", return_value=(0, "ok")) as run_mock, \
             patch("builtins.print"):
            ping._run(OK_PING, None)
        run_mock.assert_called_once()

    def test_permission_error_on_udp_does_not_fall_back(self):
        values = {**OK_PING, "PROTO": "udp"}
        with patch.object(ping, "sr1", MagicMock()), \
             patch.object(ping, "_scapy_ping", side_effect=PermissionError()), \
             patch.object(ping, "run_system_command") as run_mock, \
             patch("builtins.print"):
            ping._run(values, None)
        run_mock.assert_not_called()

    def test_bad_proto_is_rejected(self):
        values = {**OK_PING, "PROTO": "carrier-pigeon"}
        with patch("builtins.print") as mock_print:
            ping._run(values, None)
        self.assertIn("PROTO must be one of", mock_print.call_args[0][0])

    def test_parse_payload_accepts_hex_escapes(self):
        self.assertEqual(ping._parse_payload(r"\x41\x00\x00"), b"\x41\x00\x00")
        self.assertEqual(ping._parse_payload("hello"), b"hello")
        self.assertEqual(ping._parse_payload(""), b"")

    def test_payload_or_verbose_with_no_scapy_warns_before_falling_back(self):
        values = {**OK_PING, "PAYLOAD": r"\x41", "VERBOSE": "true"}
        with patch.object(ping, "sr1", None), \
             patch.object(ping, "run_system_command", return_value=(0, "ok")), \
             patch("builtins.print") as mock_print:
            ping._run(values, None)
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("only apply on the scapy path", printed)

    def test_verbose_prints_ip_header_and_hexdump_on_reply(self):
        fake_reply = MagicMock()
        fake_reply.src = "127.0.0.1"
        fake_reply.ttl = 64
        fake_reply.__len__.return_value = 28
        values = {**OK_PING, "COUNT": "1", "VERBOSE": "true"}
        with patch.object(ping, "ICMP", MagicMock()), patch.object(ping, "IP", MagicMock()), \
             patch.object(ping, "TCP", MagicMock()), patch.object(ping, "UDP", MagicMock()), \
             patch.object(ping, "sr1", MagicMock(return_value=fake_reply)), \
             patch.object(ping, "hexdump") as hexdump_mock, \
             patch.object(ping, "_print_ip_header") as header_mock, \
             patch("builtins.print"):
            ping._run(values, None)
        hexdump_mock.assert_called_once_with(fake_reply)
        header_mock.assert_called_once()


class PortScanTests(unittest.TestCase):
    def test_parse_ports_handles_list_and_ranges(self):
        self.assertEqual(portscan._parse_ports("22,80,443"), [22, 80, 443])
        self.assertEqual(portscan._parse_ports("20-22"), [20, 21, 22])

    def test_truthy_parsing(self):
        for value in ("true", "Yes", "1", "on"):
            self.assertTrue(portscan._truthy(value))
        for value in ("false", "no", "0", ""):
            self.assertFalse(portscan._truthy(value))

    def test_bad_port_spec_is_rejected_cleanly(self):
        values = {**OK_PORTSCAN, "PORTS": "not-a-port"}
        with patch("builtins.print") as mock_print:
            portscan._run(values, None)
        self.assertIn("Couldn't parse", mock_print.call_args[0][0])

    def test_huge_port_range_is_rejected_before_scanning(self):
        values = {**OK_PORTSCAN, "PORTS": "1-5000"}
        with patch("builtins.print") as mock_print:
            portscan._run(values, None)
        self.assertIn("a lot", mock_print.call_args[0][0])

    def test_unresolvable_host_reported_cleanly(self):
        values = {**OK_PORTSCAN, "RHOSTS": "this-does-not-resolve.invalid"}
        with patch("builtins.print") as mock_print, patch(
                "netwatch.tools.scanner.portscan.socket.gethostbyname",
                side_effect=portscan.socket.gaierror):
            portscan._run(values, None)
        self.assertTrue(any("Could not resolve" in c.args[0] for c in mock_print.call_args_list))


class CurlTests(unittest.TestCase):
    def test_scheme_is_assumed_when_missing(self):
        with patch("builtins.print"):
            self.assertEqual(curl._ensure_scheme("example.com"), "http://example.com")
        self.assertEqual(curl._ensure_scheme("https://example.com"), "https://example.com")

    def test_malformed_header_is_skipped_not_fatal(self):
        with patch("builtins.print"):
            headers = curl._parse_headers("Accept: text/html; not-a-header")
        self.assertEqual(headers, {"Accept": "text/html"})

    def test_run_prints_status_and_body(self):
        fake_response = MagicMock(status_code=200, headers={"Content-Type": "text/plain"},
                                   text="hello", content=b"hello")
        with patch.object(curl.requests, "request", return_value=fake_response), \
             patch("builtins.print") as mock_print:
            curl._run(OK_CURL, None)
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("200", printed)
        self.assertIn("hello", printed)

    def test_connection_error_reported_cleanly(self):
        with patch.object(curl.requests, "request",
                           side_effect=curl.requests.exceptions.ConnectionError("down")), \
             patch("builtins.print") as mock_print:
            curl._run(OK_CURL, None)
        self.assertTrue(any("Could not connect" in c.args[0] for c in mock_print.call_args_list))


if __name__ == "__main__":
    unittest.main()
