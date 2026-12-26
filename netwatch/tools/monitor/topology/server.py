"""Tiny stdlib HTTP server for the topology map.

Serves the static page (index.html / topology.css / topology.js) and
one JSON endpoint, GET /api/topology, fed by a background collector
thread. No new dependencies; binds to the LAN only by default choice
of the user (BIND option).
"""
import hmac
import json
import threading
from urllib.parse import parse_qs, urlparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STATIC = Path(__file__).parent / "static"
CONTENT_TYPES = {".html": "text/html; charset=utf-8",
                 ".css": "text/css; charset=utf-8",
                 ".js": "text/javascript; charset=utf-8"}


def make_handler(collector, token: str = ""):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the shell quiet
            pass

        def _send(self, code, body: bytes, content_type: str):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            if not token:
                return True
            query = parse_qs(urlparse(self.path).query)
            supplied = (query.get("token", [""])[0]
                        or self.headers.get("X-Netwatch-Token", ""))
            return hmac.compare_digest(supplied, token)

        def do_GET(self):
            if not self._authorized():
                self._send(401, b"unauthorized: token required", "text/plain")
                return
            path = self.path.split("?", 1)[0]
            if path == "/api/topology":
                body = json.dumps(collector.snapshot()).encode()
                self._send(200, body, "application/json")
                return
            name = "index.html" if path in ("/", "") else path.lstrip("/")
            target = (STATIC / name).resolve()
            if target.parent != STATIC.resolve() or not target.is_file():
                self._send(404, b"not found", "text/plain")
                return
            self._send(200, target.read_bytes(),
                       CONTENT_TYPES.get(target.suffix, "text/plain"))

    return Handler


def serve(collector, bind: str, port: int, interval: float,
          token: str = "") -> None:
    stop = threading.Event()

    def collect_loop():
        while not stop.is_set():
            try:
                collector.collect_once()
            except Exception as exc:  # a bad cycle must not kill the map
                print(f"[!] Siklus koleksi gagal ({exc}); lanjut.")
            stop.wait(interval)

    thread = threading.Thread(target=collect_loop, daemon=True)
    thread.start()
    server = ThreadingHTTPServer((bind, port), make_handler(collector, token))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Peta topologi dihentikan.")
    finally:
        stop.set()
        server.server_close()
