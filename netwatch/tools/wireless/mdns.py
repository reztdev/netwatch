"""mDNS/Bonjour discovery: find services devices announce on the LAN.

Printers, Chromecasts, NAS boxes, cameras and smart TVs advertise
themselves over multicast DNS. Uses the `zeroconf` library; read-only.
"""
import time

from .. import Option, register

try:
    from zeroconf import ServiceBrowser, ServiceListener, Zeroconf
except ImportError:  # zeroconf not installed: degrade, don't crash the shell
    ServiceBrowser = Zeroconf = None
    ServiceListener = object

COMMON_TYPES = [
    "_http._tcp.local.", "_https._tcp.local.", "_printer._tcp.local.",
    "_ipp._tcp.local.", "_googlecast._tcp.local.", "_airplay._tcp.local.",
    "_raop._tcp.local.", "_smb._tcp.local.", "_ssh._tcp.local.",
    "_ftp._tcp.local.", "_workstation._tcp.local.", "_hap._tcp.local.",
    "_spotify-connect._tcp.local.", "_sonos._tcp.local.",
]


class _Collector(ServiceListener):
    def __init__(self):
        self.found: dict[str, dict] = {}

    def add_service(self, zc, type_, name):
        info = zc.get_service_info(type_, name, timeout=1500)
        if info is None:
            return
        addresses = []
        for addr in info.parsed_addresses():
            addresses.append(addr)
        self.found[name] = {
            "name": name.removesuffix("." + type_),
            "type": type_.removesuffix(".local."),
            "addresses": addresses,
            "port": info.port,
            "server": (info.server or "").removesuffix("."),
        }

    def update_service(self, zc, type_, name):
        self.add_service(zc, type_, name)

    def remove_service(self, zc, type_, name):
        self.found.pop(name, None)


def _run(values: dict, shell) -> None:
    if Zeroconf is None:
        print("The 'zeroconf' library isn't installed. Run: pip install zeroconf")
        return
    try:
        timeout = float(values["TIMEOUT"])
    except ValueError:
        print("TIMEOUT must be a number.")
        return
    types = [t.strip() for t in values["TYPES"].split(",") if t.strip()] or COMMON_TYPES
    types = [t if t.endswith(".local.") else t + "._tcp.local." if "._" not in t
             else t + ".local." for t in types]
    collector = _Collector()
    zc = Zeroconf()
    try:
        ServiceBrowser(zc, types, collector)
        print(f"Listening for mDNS services ({timeout:g}s)...")
        time.sleep(timeout)
    finally:
        zc.close()
    if not collector.found:
        print("No mDNS services found. Devices may not advertise, or this "
              "network blocks multicast between clients.")
        return
    print(f"{len(collector.found)} service(s):")
    for svc in sorted(collector.found.values(), key=lambda s: (s["type"], s["name"])):
        where = ", ".join(svc["addresses"]) or svc["server"] or "?"
        print(f"  {svc['name']}  [{svc['type']}]  {where}:{svc['port']}")


register(
    "wireless", "mdns",
    "Discover mDNS/Bonjour services on the LAN (printers, TVs, NAS, ...)",
    "Listens for multicast DNS announcements for TIMEOUT seconds and lists "
    "the services devices advertise: name, service type, address and port. "
    "TYPES optionally limits the service types, e.g. _printer,_googlecast.",
    [
        Option("TIMEOUT", "Listen duration in seconds", required=False, default="6"),
        Option("TYPES", "Comma-separated service types (blank = common set)",
               required=False, default=""),
    ],
    _run,
)
