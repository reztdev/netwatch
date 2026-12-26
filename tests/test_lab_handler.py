import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netwatch.tools.lab import handler


class HandlerTests(unittest.TestCase):
    def test_client_source_compiles_and_has_target(self):
        source = handler.client_source("192.168.1.10", 4444)
        compile(source, "client.py", "exec")
        self.assertIn("192.168.1.10", source)
        self.assertIn("4444", source)
        self.assertIn("SYSINFO:", source)

    def test_write_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = handler.write_client(str(Path(tmp) / "sub" / "client.py"),
                                        "127.0.0.1", 4444)
            self.assertTrue(path.exists())

    def test_nc_command(self):
        with patch("netwatch.tools.lab.handler.shutil.which",
                   side_effect=lambda b: "/usr/bin/nc" if b == "nc" else None):
            self.assertEqual(handler.nc_command(4444), ["nc", "-lnvp", "4444"])
        with patch("netwatch.tools.lab.handler.shutil.which", return_value=None):
            self.assertIsNone(handler.nc_command(4444))

    def test_bad_port_and_listener_rejected(self):
        base = {"LHOST": "", "LPORT": "4444", "OUTPUT": "client.py",
                "LISTENER": "none"}
        with patch("builtins.print") as mock_print:
            handler._run({**base, "LPORT": "99999"}, None)
        self.assertIn("LPORT", mock_print.call_args[0][0])
        with patch("builtins.print") as mock_print:
            handler._run({**base, "LISTENER": "bogus"}, None)
        self.assertIn("LISTENER", mock_print.call_args[0][0])

    def test_generate_only_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = str(Path(tmp) / "client.py")
            with patch("builtins.print"):
                handler._run({"LHOST": "127.0.0.1", "LPORT": "4444",
                              "OUTPUT": out, "LISTENER": "none"}, None)
            self.assertTrue(Path(out).exists())

    def test_client_connects_and_runs_command(self):
        """End-to-end on localhost: generated client vs a dummy listener."""
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        with tempfile.TemporaryDirectory() as tmp:
            client = handler.write_client(str(Path(tmp) / "client.py"),
                                          "127.0.0.1", port)
            proc = subprocess.Popen([sys.executable, str(client)])
            try:
                conn, _ = server.accept()
                conn.settimeout(10)
                handshake = conn.recv(4096).decode()
                self.assertIn("SYSINFO:", handshake)
                conn.sendall(b"echo halo-netwatch\n")
                output = b""
                while b"halo-netwatch" not in output:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    output += chunk
                self.assertIn(b"halo-netwatch", output)
                conn.sendall(b"exit\n")
                conn.close()
            finally:
                proc.wait(timeout=10)
                server.close()


if __name__ == "__main__":
    unittest.main()
