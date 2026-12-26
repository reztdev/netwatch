"""Topology data collector: merge every source into Host records.

Cadence is tiered so the map feels alive without flooding the LAN:
each cycle reads the ARP table and pings known hosts; a full subnet
scan runs on the first cycle and then every `full_scan_every` cycles.
Bandwidth stays None unless traffic is actually visible from this
machine — the UI labels that honestly.
"""
import ipaddress
import platform
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from .model import Host, vendor_for

try:
    from scapy.all import ARP, Ether, srp
except ImportError:
    ARP = Ether = srp = None


def local_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def default_subnet() -> str:
    ip = ipaddress.ip_address(local_ip())
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))


def parse_arp_table(text: str) -> dict[str, str]:
    """Parse Linux /proc/net/arp and `arp -a` output into {ip: mac}.

    Windows `arp -a` writes MACs with hyphens (aa-bb-cc-dd-ee-ff);
    Linux/macOS use colons. Broadcast/multicast entries that Windows
    lists (255.255.255.255, 224.0.0.x, ff-ff-...) are not hosts and
    are dropped.
    """
    table = {}
    for line in text.splitlines():
        mac = re.search(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", line)
        ip = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
        if not (mac and ip):
            continue
        mac = mac.group(1).lower().replace("-", ":")
        ip = ip.group(1)
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        if mac.startswith("01:00:5e:"):  # IPv4 multicast MAC
            continue
        if int(ip.split(".")[0]) >= 224:  # multicast / reserved
            continue
        table[ip] = mac
    return table


def read_arp_table() -> dict[str, str]:
    if platform.system() == "Linux":
        try:
            with open("/proc/net/arp", encoding="utf-8") as fh:
                return parse_arp_table(fh.read())
        except OSError:
            pass
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             timeout=10)
        return parse_arp_table(out.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return {}


def parse_gateway(text: str, system: str) -> str:
    """Extract the default gateway from route output (Windows/macOS)."""
    if system == "Windows":
        # route print:  0.0.0.0   0.0.0.0   192.168.1.1   192.168.1.10   25
        for line in text.splitlines():
            fields = line.split()
            if len(fields) >= 4 and fields[0] == "0.0.0.0" \
                    and fields[1] == "0.0.0.0":
                return fields[2]
    elif system == "Darwin":
        # route -n get default:   gateway: 192.168.1.1
        match = re.search(r"gateway:\s*(\d{1,3}(?:\.\d{1,3}){3})", text)
        if match:
            return match.group(1)
    return ""


def gateway_ip() -> str:
    system = platform.system()
    if system in ("Windows", "Darwin"):
        cmd = (["route", "print", "0.0.0.0"] if system == "Windows"
               else ["route", "-n", "get", "default"])
        try:
            out = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=10)
            gateway = parse_gateway(out.stdout, system)
            if gateway:
                return gateway
        except (OSError, subprocess.TimeoutExpired):
            pass
    if system == "Linux":
        try:
            with open("/proc/net/route", encoding="utf-8") as fh:
                for line in fh.read().splitlines()[1:]:
                    fields = line.split()
                    if len(fields) > 2 and fields[1] == "00000000":
                        raw = int(fields[2], 16)
                        return socket.inet_ntoa(raw.to_bytes(4, "little"))
        except (OSError, ValueError):
            pass
    # Common fallback: first host of the local /24.
    ip = local_ip().rsplit(".", 1)[0]
    return ip + ".1"


def _ping(host: str, timeout: float = 1.0) -> float | None:
    """ICMP via the system ping; returns latency ms or None."""
    system = platform.system()
    if system == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    elif system == "Darwin":
        cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
    start = time.monotonic()
    try:
        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=timeout + 2)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    match = re.search(r"time[=<]([\d.]+)\s*ms", result.stdout)
    if match:
        return float(match.group(1))
    return round((time.monotonic() - start) * 1000, 1)


def _reverse_name(ip: str) -> str:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return name.removesuffix(".local").removesuffix(".lan")
    except OSError:
        return ""


class Collector:
    def __init__(self, subnet: str = "", full_scan_every: int = 12,
                 enrich: bool = True):
        self.subnet = subnet or default_subnet()
        self.full_scan_every = full_scan_every
        self.enrich = enrich
        self.hosts: dict[str, Host] = {}
        self.gateway = gateway_ip()
        self.cycle = 0
        self.started = datetime.now()
        self.lock = threading.Lock()

    def _upsert(self, ip: str, mac: str = "", latency=None) -> Host:
        now = datetime.now().isoformat(timespec="seconds")
        key = (mac or ip).lower()
        host = self.hosts.get(key)
        if host is None:
            # Same IP under a different key (MAC learned later): merge.
            for old_key, old in list(self.hosts.items()):
                if old.ip == ip and old_key != key:
                    host = old
                    del self.hosts[old_key]
                    break
        if host is None:
            host = Host(ip=ip, first_seen=now, is_new=True)
        host.ip = ip
        if mac:
            host.mac = mac.lower()
            host.vendor = host.vendor or vendor_for(mac)
        host.status = "online"
        host.last_seen = now
        host.is_gateway = ip == self.gateway
        if latency is not None:
            host.latency_ms = latency
            host.history.append({"t": now, "latency_ms": latency})
            host.history = host.history[-60:]
        if not host.name:
            host.name = _reverse_name(ip)
        self.hosts[host.id] = host
        return host

    def _full_scan(self) -> None:
        found: dict[str, str] = {}
        if srp is not None:
            try:
                packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=self.subnet)
                answered, _ = srp(packet, timeout=2, verbose=0)
                found = {r.psrc: r.hwsrc for _, r in answered}
            except Exception:
                # No Npcap/libpcap, no admin rights, no such interface:
                # scapy raises several exception types for these. Any of
                # them must fall back to the ping sweep below instead of
                # failing every collect cycle and leaving the map empty.
                found = {}
        if not found:
            targets = [str(ip) for ip in
                       ipaddress.ip_network(self.subnet, strict=False).hosts()]
            with ThreadPoolExecutor(max_workers=64) as pool:
                results = list(pool.map(_ping, targets))
            found = {ip: "" for ip, lat in zip(targets, results)
                     if lat is not None}
        arp = read_arp_table()
        for ip, mac in found.items():
            self._upsert(ip, mac or arp.get(ip, ""))

    def _enrich_ports(self) -> None:
        """Fill open ports via the existing portscan checks (cached cadence)."""
        from ...scanner.portscan import COMMON_PORTS, _check
        online = [h for h in self.hosts.values() if h.status == "online"]
        if not online:
            return
        jobs = [(h, port) for h in online for port in COMMON_PORTS]
        with ThreadPoolExecutor(max_workers=64) as pool:
            results = list(pool.map(
                lambda job: _check(job[0].ip, job[1], 0.4, False), jobs))
        found: dict[str, list] = {h.id: [] for h in online}
        for (host, port), result in zip(jobs, results):
            if result:
                found[host.id].append(
                    {"port": port, "service": COMMON_PORTS.get(port, "unknown")})
        for host in online:
            host.ports = sorted(found[host.id], key=lambda p: p["port"])

    def _enrich_services(self) -> None:
        """Fill mDNS/SSDP services + friendlier names, matched by IP."""
        by_ip = {h.ip: h for h in self.hosts.values()}
        # mDNS via the existing wireless/mdns collector
        try:
            from ...wireless.mdns import COMMON_TYPES, ServiceBrowser, Zeroconf, _Collector
            if Zeroconf is not None:
                collector = _Collector()
                zc = Zeroconf()
                try:
                    ServiceBrowser(zc, COMMON_TYPES, collector)
                    time.sleep(3)
                finally:
                    zc.close()
                for svc in collector.found.values():
                    for addr in svc["addresses"]:
                        host = by_ip.get(addr)
                        if host:
                            if svc["type"] not in host.services:
                                host.services.append(svc["type"])
                            if svc["name"] and (not host.name or host.name == host.ip):
                                host.name = svc["name"]
        except Exception:
            pass  # enrichment is best-effort; base data stays valid
        # SSDP via the existing network/ssdp parser
        try:
            from ...network.ssdp import MSEARCH, parse_response
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM,
                                 socket.IPPROTO_UDP)
            sock.settimeout(2)
            try:
                sock.sendto(MSEARCH, ("239.255.255.250", 1900))
                while True:
                    try:
                        data, addr = sock.recvfrom(65535)
                    except socket.timeout:
                        break
                    dev = parse_response(data, addr)
                    host = by_ip.get(dev["ip"])
                    if host and dev["st"] and dev["st"] not in host.services:
                        host.services.append(dev["st"])
            finally:
                sock.close()
        except OSError:
            pass

    def collect_once(self) -> dict:
        with self.lock:
            self.cycle += 1
            if self.cycle == 1 or self.cycle % self.full_scan_every == 0:
                self._full_scan()
            arp = read_arp_table()
            network = ipaddress.ip_network(self.subnet, strict=False)
            for ip, mac in arp.items():
                addr = ipaddress.ip_address(ip)
                if addr in network and addr not in (
                        network.network_address, network.broadcast_address):
                    self._upsert(ip, mac)
            # Refresh known hosts; mark stale ones offline.
            known = list(self.hosts.values())
            if known:
                with ThreadPoolExecutor(max_workers=32) as pool:
                    latencies = list(pool.map(lambda h: _ping(h.ip), known))
                cutoff = time.time() - 30
                for host, latency in zip(known, latencies):
                    if latency is not None:
                        self._upsert(host.ip, host.mac, latency)
                    elif datetime.fromisoformat(host.last_seen).timestamp() < cutoff:
                        host.status = "offline"
                        host.latency_ms = None
            if self.enrich and (self.cycle == 1 or
                                self.cycle % self.full_scan_every == 0):
                self._enrich_ports()
                self._enrich_services()
            if self.cycle > 2:
                for host in self.hosts.values():
                    host.is_new = False
            return self.snapshot()

    def snapshot(self) -> dict:
        # list() first: the collector thread may insert while we sort.
        hosts = sorted(list(self.hosts.values()),
                       key=lambda h: (not h.is_gateway, h.ip))
        return {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "subnet": self.subnet,
            "gateway": self.gateway,
            "traffic_measured": False,
            "hosts": [h.to_dict() for h in hosts],
        }
