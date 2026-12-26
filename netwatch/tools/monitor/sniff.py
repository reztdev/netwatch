"""Passive traffic analysis: ARP-spoof heuristic + simple per-source SYN-rate flag.

This is a lightweight heuristic, not a production IDS: it is meant to point you
at something worth investigating, not to replace a real IDS (e.g. Suricata/Zeek)
for anything business-critical.
"""
import time
from collections import defaultdict

from ...utils.platform_utils import elevation_hint
from .. import Option, register

try:
    from scapy.all import ARP, IP, TCP, sniff
except ImportError:  # scapy (and on Windows, Npcap) not installed yet
    ARP = IP = TCP = sniff = None


class Watcher:
    def __init__(self, syn_threshold: int) -> None:
        self.ip_to_mac: dict[str, str] = {}
        self.syn_counts: dict[str, int] = defaultdict(int)
        self.window_start = time.time()
        self.syn_threshold = syn_threshold

    def _roll_window(self) -> None:
        if time.time() - self.window_start > 10:
            self.syn_counts.clear()
            self.window_start = time.time()

    def handle(self, packet) -> None:
        if ARP in packet and packet[ARP].op == 2:  # is-at (ARP reply)
            ip, mac = packet[ARP].psrc, packet[ARP].hwsrc
            known = self.ip_to_mac.get(ip)
            if known and known != mac:
                print(f"[!] Possible ARP spoofing: {ip} was {known}, now claimed by {mac}")
            self.ip_to_mac[ip] = mac
        elif packet.haslayer(TCP) and packet[TCP].flags == "S":
            self._roll_window()
            src = packet[IP].src
            self.syn_counts[src] += 1
            if self.syn_counts[src] == self.syn_threshold:
                print(f"[!] {src} sent {self.syn_threshold}+ SYNs in ~10s — possible port scan")


def _run(values: dict, shell) -> None:
    if sniff is None:
        print("scapy isn't installed. Run: pip install scapy")
        print("On Windows you also need Npcap (https://npcap.com); on Linux you need libpcap and root.")
        return
    try:
        count = int(values["COUNT"])
        syn_threshold = int(values["SYN_THRESHOLD"])
    except ValueError:
        print("COUNT and SYN_THRESHOLD must be whole numbers.")
        return

    watcher = Watcher(syn_threshold)
    print("Watching for ARP spoofing and SYN-flood-style scanning. Ctrl+C to stop.")
    try:
        sniff(iface=values["IFACE"] or None, prn=watcher.handle, count=count, store=False)
    except PermissionError:
        print(elevation_hint("Packet capture"))
    except OSError as exc:
        print(f"Packet capture failed ({exc}).")
        print(elevation_hint("Packet capture") + " If you already are, check the capture driver is installed.")
    except KeyboardInterrupt:
        print("\nStopped.")


register(
    "monitor", "sniff",
    "Watch traffic for ARP spoofing / SYN scans",
    "Passively watches traffic and flags likely ARP spoofing (a claimed MAC "
    "changing for the same IP) and SYN bursts from one source (often a port "
    "scan). A lightweight heuristic, not a replacement for a real IDS.",
    [
        Option("IFACE", "Interface to listen on (default: system default)", required=False, default=""),
        Option("COUNT", "Stop after N packets (0 = until Ctrl+C)", required=False, default="0"),
        Option("SYN_THRESHOLD", "SYNs from one source in ~10s before flagging",
               required=False, default="20"),
    ],
    _run,
)
