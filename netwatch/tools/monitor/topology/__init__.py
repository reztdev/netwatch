"""Live topology map: HTML dashboard fed by the existing tools' data.

`run` starts a collector (ARP/ping discovery on RHOSTS, tiered refresh)
plus a tiny stdlib HTTP server. Open the printed URL in a browser:
router in the centre, hosts around it, click any node for details.
Bandwidth per host is only reported when traffic is actually visible
from this machine; otherwise the UI says so instead of inventing it.
"""
import secrets

from ... import Option, register
from .collector import Collector, default_subnet, local_ip
from .server import serve


def _run(values: dict, shell) -> None:
    try:
        port = int(values["PORT"])
        interval = float(values["INTERVAL"])
        if not 1 <= port <= 65535 or interval < 1:
            raise ValueError
    except ValueError:
        print("PORT must be 1-65535 and INTERVAL at least 1 second.")
        return
    subnet = values["RHOSTS"] or default_subnet()
    collector = Collector(subnet=subnet, enrich=values["ENRICH"].lower() in ("1", "true", "yes"))
    bind = values["BIND"]
    token = values["TOKEN"]
    loopback = bind in ("127.0.0.1", "localhost", "::1")
    if not loopback and not token:
        token = secrets.token_urlsafe(16)
    host_for_url = "127.0.0.1" if loopback else local_ip()
    url = f"http://{host_for_url}:{port}" + (f"/?token={token}" if token else "")
    print(f"[*] Memindai {subnet} dan menyajikan peta topologi...")
    print(f"[*] Buka di browser: {url}")
    if not loopback:
        print("[!] Dashboard dapat diakses dari LAN dan dilindungi token di URL di atas.")
    print("[*] Ctrl+C untuk berhenti.")
    serve(collector, bind, port, interval, token)


register(
    "monitor", "topology",
    "Live HTML topology map of your network (click hosts for details)",
    "Serves a live topology dashboard: gateway in the centre, hosts "
    "around it, click any node for IP/MAC/vendor/status/latency/ports/"
    "services/first-and-last-seen. Data merges ARP/ping discovery with "
    "the system ARP table on a tiered refresh; bandwidth is shown only "
    "when traffic is visible from this machine. RHOSTS blank = local /24.",
    [
        Option("RHOSTS", "Subnet to map, e.g. 192.168.1.0/24 (blank = local /24)",
               required=False, default=""),
        Option("PORT", "Web dashboard port", required=False, default="8765"),
        Option("BIND", "Bind address (default loopback only; 0.0.0.0 = LAN, token-protected)",
               required=False, default="127.0.0.1"),
        Option("TOKEN", "Dashboard token (blank = auto-generate on LAN bind)",
               required=False, default=""),
        Option("INTERVAL", "Collector refresh seconds", required=False,
               default="5"),
        Option("ENRICH", "Fill ports (portscan) and services (mDNS/SSDP)",
               required=False, default="true"),
    ],
    _run,
)
