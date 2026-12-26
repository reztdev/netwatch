import unittest
from unittest.mock import patch

from netwatch.tools.network import ssdp, wol
from netwatch.tools.wireless import ble_scan, wifi_scan


class WifiParseTests(unittest.TestCase):
    def test_nmcli_escaped_bssid(self):
        text = ("HomeNet:AA\\:BB\\:CC\\:DD\\:EE\\:FF:6:2437 MHz:82:WPA2\n"
                "Cafe:11\\:22\\:33\\:44\\:55\\:66:36:5180 MHz:45:--\n")
        aps = wifi_scan.parse_nmcli(text)
        self.assertEqual(len(aps), 2)
        self.assertEqual(aps[0]["bssid"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(aps[0]["band"], "2.4 GHz")
        self.assertEqual(aps[1]["band"], "5 GHz")
        self.assertIn("OPEN", wifi_scan._flag(aps[1]["security"]))

    def test_netsh(self):
        text = ("SSID 1 : HomeNet\n"
                "    Authentication          : WPA2-Personal\n"
                "    BSSID 1                 : aa:bb:cc:dd:ee:ff\n"
                "         Signal             : 78%\n"
                "         Channel            : 6\n")
        aps = wifi_scan.parse_netsh(text)
        self.assertEqual(aps[0]["ssid"], "HomeNet")
        self.assertEqual(aps[0]["signal"], 78)
        self.assertEqual(aps[0]["band"], "2.4 GHz")

    def test_netsh_multiple_bssids_one_ssid(self):
        # Dual-band router: one SSID, two BSSIDs -> two entries, not one.
        text = ("SSID 1 : HomeNet\n"
                "    Authentication          : WPA2-Personal\n"
                "    BSSID 1                 : aa:aa:aa:aa:aa:01\n"
                "         Signal             : 90%\n"
                "         Channel            : 6\n"
                "    BSSID 2                 : aa:aa:aa:aa:aa:02\n"
                "         Signal             : 60%\n"
                "         Channel            : 36\n")
        aps = wifi_scan.parse_netsh(text)
        self.assertEqual(len(aps), 2)
        self.assertEqual([a["band"] for a in aps], ["2.4 GHz", "5 GHz"])
        self.assertEqual([a["signal"] for a in aps], [90, 60])
        self.assertTrue(all(a["security"] == "WPA2-Personal" for a in aps))

    def test_airport(self):
        text = ("SSID BSSID RSSI CHANNEL HT CC SECURITY\n"
                "HomeNet aa:bb:cc:dd:ee:ff -50 36 Y ID WPA2(PSK/AES/AES)\n")
        aps = wifi_scan.parse_airport(text)
        self.assertEqual(aps[0]["signal"], 100)
        self.assertEqual(aps[0]["band"], "5 GHz")

    def test_bad_min_signal_rejected(self):
        with patch("builtins.print") as mock_print:
            wifi_scan._run({"SORT": "signal", "MIN_SIGNAL": "abc"}, None)
        self.assertIn("MIN_SIGNAL", mock_print.call_args[0][0])


class BleTests(unittest.TestCase):
    def test_format_device(self):
        line = ble_scan.format_device("Watch", "AA:BB", -60, ["180d"])
        self.assertIn("Watch", line)
        self.assertIn("180d", line)

    def test_bad_numbers_rejected(self):
        if ble_scan.BleakScanner is None:
            self.skipTest("bleak not installed")
        with patch("builtins.print") as mock_print:
            ble_scan._run({"TIMEOUT": "x", "NAME": "", "MIN_RSSI": "-100"}, None)
        self.assertIn("must be numbers", mock_print.call_args[0][0])


class SsdpWolTests(unittest.TestCase):
    def test_ssdp_parse(self):
        data = (b"HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0\r\n"
                b"LOCATION: http://192.168.1.1:1900/desc.xml\r\n"
                b"ST: upnp:rootdevice\r\nUSN: uuid:abc\r\n\r\n")
        dev = ssdp.parse_response(data, ("192.168.1.1", 1900))
        self.assertEqual(dev["ip"], "192.168.1.1")
        self.assertEqual(dev["st"], "upnp:rootdevice")

    def test_magic_packet(self):
        packet = wol.magic_packet("AA:BB:CC:DD:EE:FF")
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[:6], b"\xff" * 6)
        self.assertIsNone(wol.magic_packet("not-a-mac"))


if __name__ == "__main__":
    unittest.main()
