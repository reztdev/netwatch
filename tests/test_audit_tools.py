import socket
import ssl
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from netwatch.tools.audit import dns_enum, http_audit, ssl_audit, traceroute
from netwatch.utils.platform_utils import elevation_hint, is_admin

OK_SSL = {"RHOSTS": "example.com", "PORT": "443", "TIMEOUT": "5"}
OK_HTTP = {"URL": "example.com", "TIMEOUT": "10"}
OK_DNS = {"DOMAIN": "example.com", "RECORDS": "A,MX", "TIMEOUT": "5"}
OK_TRACE = {"RHOSTS": "example.com", "MAX_HOPS": "30", "TIMEOUT": "2"}


class PlatformUtilsTests(unittest.TestCase):
    def test_is_admin_returns_a_bool(self):
        self.assertIsInstance(is_admin(), bool)

    def test_elevation_hint_mentions_sudo_or_administrator(self):
        hint = elevation_hint("Something").lower()
        self.assertTrue("sudo" in hint or "administrator" in hint)


class SslAuditTests(unittest.TestCase):
    def _fake_cert(self, days_until_expiry: int, protocol: str = "TLSv1.3"):
        not_after = datetime.now(timezone.utc) + timedelta(days=days_until_expiry)
        not_before = not_after - timedelta(days=90)
        cert = MagicMock()
        cert.not_valid_before_utc = not_before
        cert.not_valid_after_utc = not_after
        cert.subject.rfc4514_string.return_value = "CN=example.com"
        cert.issuer.rfc4514_string.return_value = "CN=Some CA"
        return cert

    def test_bad_port_or_timeout_is_rejected(self):
        with patch("builtins.print") as mock_print:
            ssl_audit._run({**OK_SSL, "PORT": "nope"}, None)
        self.assertIn("must be", mock_print.call_args[0][0])

    def test_unresolvable_host_reported_cleanly(self):
        with patch("socket.create_connection", side_effect=socket.gaierror()), \
             patch("builtins.print") as mock_print:
            ssl_audit._run(OK_SSL, None)
        self.assertIn("Could not resolve", mock_print.call_args[0][0])

    def test_connection_refused_reported_cleanly(self):
        with patch("socket.create_connection", side_effect=ConnectionRefusedError()), \
             patch("builtins.print") as mock_print:
            ssl_audit._run(OK_SSL, None)
        self.assertIn("Connection refused", mock_print.call_args[0][0])

    def test_tls_error_reported_cleanly(self):
        with patch("socket.create_connection"), \
             patch.object(ssl.SSLContext, "wrap_socket", side_effect=ssl.SSLError("bad handshake")), \
             patch("builtins.print") as mock_print:
            ssl_audit._run(OK_SSL, None)
        self.assertIn("TLS handshake failed", mock_print.call_args[0][0])

    def test_expiring_soon_is_flagged(self):
        fake_tls = MagicMock()
        fake_tls.getpeercert.return_value = b"der-bytes"
        fake_tls.version.return_value = "TLSv1.3"
        fake_tls.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        fake_tls.__enter__.return_value = fake_tls
        with patch("socket.create_connection"), \
             patch.object(ssl.SSLContext, "wrap_socket", return_value=fake_tls), \
             patch.object(ssl_audit.x509, "load_der_x509_certificate",
                           return_value=self._fake_cert(days_until_expiry=5)), \
             patch("builtins.print") as mock_print:
            ssl_audit._run(OK_SSL, None)
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("EXPIRES IN", printed)

    def test_expired_cert_is_flagged(self):
        fake_tls = MagicMock()
        fake_tls.getpeercert.return_value = b"der-bytes"
        fake_tls.version.return_value = "TLSv1"
        fake_tls.cipher.return_value = ("OLD_CIPHER", "TLSv1", 128)
        fake_tls.__enter__.return_value = fake_tls
        with patch("socket.create_connection"), \
             patch.object(ssl.SSLContext, "wrap_socket", return_value=fake_tls), \
             patch.object(ssl_audit.x509, "load_der_x509_certificate",
                           return_value=self._fake_cert(days_until_expiry=-10)), \
             patch("builtins.print") as mock_print:
            ssl_audit._run(OK_SSL, None)
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("EXPIRED", printed)
        self.assertIn("OUTDATED", printed)  # TLSv1 is a weak protocol


class HttpAuditTests(unittest.TestCase):
    def test_scheme_defaults_to_https(self):
        with patch("builtins.print"):
            self.assertEqual(http_audit._ensure_scheme("example.com"), "https://example.com")

    def test_missing_security_headers_are_reported(self):
        fake_response = MagicMock(status_code=200, headers={}, url="https://example.com/")
        fake_options = MagicMock(headers={"Allow": "GET, HEAD, OPTIONS"})
        with patch.object(http_audit.requests, "get", return_value=fake_response), \
             patch.object(http_audit.requests, "options", return_value=fake_options), \
             patch("builtins.print") as mock_print:
            http_audit._run(OK_HTTP, None)
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("MISSING", printed)
        self.assertNotIn("risky", printed.lower())

    def test_risky_method_in_allow_header_is_flagged(self):
        fake_response = MagicMock(status_code=200,
                                   headers={"Strict-Transport-Security": "max-age=1"},
                                   url="https://example.com/")
        fake_options = MagicMock(headers={"Allow": "GET, PUT, DELETE"})
        with patch.object(http_audit.requests, "get", return_value=fake_response), \
             patch.object(http_audit.requests, "options", return_value=fake_options), \
             patch("builtins.print") as mock_print:
            http_audit._run(OK_HTTP, None)
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("PUT", printed)
        self.assertIn("DELETE", printed)
        self.assertIn("risky", printed.lower())

    def test_connection_error_reported_cleanly(self):
        with patch.object(http_audit.requests, "get",
                           side_effect=http_audit.requests.exceptions.ConnectionError("down")), \
             patch("builtins.print") as mock_print:
            http_audit._run(OK_HTTP, None)
        self.assertIn("Could not connect", mock_print.call_args[0][0])


class DnsEnumTests(unittest.TestCase):
    def test_bad_timeout_is_rejected(self):
        with patch("builtins.print") as mock_print:
            dns_enum._run({**OK_DNS, "TIMEOUT": "nope"}, None)
        self.assertIn("must be", mock_print.call_args[0][0])

    def test_records_are_printed_and_spf_dmarc_checked(self):
        # spec=[...] restricts which attributes exist, so hasattr(rdata, "strings")
        # correctly comes back False for these — a bare MagicMock() auto-creates
        # ANY attribute you ask for, which would make _record_text's hasattr
        # check always true and silently mask this test.
        a_record = MagicMock(spec=["to_text"])
        a_record.to_text.return_value = "93.184.216.34"
        mx_record = MagicMock(spec=["to_text"])
        mx_record.to_text.return_value = "10 mail.example.com."
        txt_record = MagicMock(strings=(b"v=spf1 include:_spf.example.com ~all",))
        dmarc_record = MagicMock(strings=(b"v=DMARC1; p=reject;",))

        def fake_resolve(name, rtype):
            if name == "example.com" and rtype == "A":
                return [a_record]
            if name == "example.com" and rtype == "MX":
                return [mx_record]
            if name == "example.com" and rtype == "TXT":
                return [txt_record]
            if name == "_dmarc.example.com" and rtype == "TXT":
                return [dmarc_record]
            raise dns_enum.dns.resolver.NoAnswer()

        with patch.object(dns_enum.dns.resolver.Resolver, "resolve", side_effect=fake_resolve), \
             patch("builtins.print") as mock_print:
            dns_enum._run(OK_DNS, None)
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("93.184.216.34", printed)
        self.assertIn("mail.example.com", printed)
        self.assertIn("v=spf1", printed)
        self.assertIn("v=DMARC1", printed)

    def test_nxdomain_reported_cleanly(self):
        with patch.object(dns_enum.dns.resolver.Resolver, "resolve",
                           side_effect=dns_enum.dns.resolver.NXDOMAIN()), \
             patch("builtins.print") as mock_print:
            dns_enum._run(OK_DNS, None)
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("does not exist", printed)


class TracerouteTests(unittest.TestCase):
    def test_bad_numbers_are_rejected(self):
        with patch("builtins.print") as mock_print:
            traceroute._run({**OK_TRACE, "MAX_HOPS": "nope"}, None)
        self.assertIn("must be", mock_print.call_args[0][0])

    def test_scapy_path_stops_at_echo_reply(self):
        destination_reply = MagicMock(src="93.184.216.34", type=0)
        with patch.object(traceroute, "sr1", MagicMock(return_value=destination_reply)), \
             patch.object(traceroute, "IP", MagicMock()), \
             patch.object(traceroute, "ICMP", MagicMock()), \
             patch("builtins.print") as mock_print:
            traceroute._run({**OK_TRACE, "MAX_HOPS": "5"}, None)
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("Reached destination", printed)

    def test_no_scapy_falls_back_to_system_command(self):
        with patch.object(traceroute, "sr1", None), \
             patch.object(traceroute, "which", return_value="/usr/bin/traceroute"), \
             patch.object(traceroute, "run_system_command", return_value=(0, "ok")) as run_mock, \
             patch("builtins.print"):
            traceroute._run(OK_TRACE, None)
        run_mock.assert_called_once()

    def test_no_scapy_and_no_system_binary_explains_itself(self):
        with patch.object(traceroute, "sr1", None), \
             patch.object(traceroute, "which", return_value=None), \
             patch("builtins.print") as mock_print:
            traceroute._run(OK_TRACE, None)
        printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list if c.args)
        self.assertIn("isn't available", printed)


if __name__ == "__main__":
    unittest.main()
