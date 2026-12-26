"""Host Scan: discover live hosts on your network.

ARP discovery (fast, gets MAC addresses) when scapy + privileges are available;
falls back to a ping sweep otherwise, since that also works across routed subnets
where ARP can't reach.
"""
import ipaddress
from concurrent.futures import ThreadPoolExecutor

from ...utils.platform_utils import elevation_hint, ping_command
from ...utils.platform_utils import run as run_system_command
from .. import Option, register

try:
    from scapy.all import ARP, Ether, srp
except ImportError:  # scapy (and on Windows, Npcap) not installed
    ARP = Ether = srp = None


def _expand(target: str) -> list[str]:
    try:
        return [str(ip) for ip in ipaddress.ip_network(target, strict=False).hosts()]
    except ValueError:
        return [target]  # single hostname/IP


def _arp_scan(target: str, iface, timeout: float) -> list[tuple[str, str]]:
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target)
    answered, _ = srp(packet, timeout=timeout, iface=iface, verbose=0)
    return [(received.psrc, received.hwsrc) for _, received in answered]


def _ping_sweep(target: str, timeout: float) -> list[str]:
    hosts = _expand(target)
    if len(hosts) > 256:
        print(f"{len(hosts)} hosts is a lot for a ping sweep; narrow the range (e.g. /27 or smaller).")
        return []

    def check(host: str):
        code, _ = run_system_command(ping_command(host, 1), timeout=timeout)
        return host if code == 0 else None

    with ThreadPoolExecutor(max_workers=64) as pool:
        return [h for h in pool.map(check, hosts) if h]


def _run(values: dict, shell) -> None:
    target = values["RHOSTS"]
    iface = values["IFACE"] or None
    try:
        timeout = float(values["TIMEOUT"])
    except ValueError:
        print("TIMEOUT must be a number.")
        return

    if srp is not None:
        try:
            hosts = _arp_scan(target, iface, timeout)
            if hosts:
                print("Live hosts (ARP):")
                for ip, mac in sorted(hosts):
                    print(f"  {ip:<15} {mac}")
            else:
                print("No ARP replies. (ARP only sees hosts on your local network segment —"
                      " a remote/routed target won't answer this way.)")
            return
        except PermissionError:
            print(elevation_hint("ARP scan") + " Falling back to a ping sweep for now.")
        except Exception as exc:
            # Missing Npcap/libpcap raises non-OSError types on some
            # platforms; still fall back instead of crashing the shell.
            print(f"ARP scan failed ({exc}); falling back to a ping sweep.")
    else:
        print("scapy isn't installed (pip install scapy for faster ARP-based discovery)."
              " Falling back to a ping sweep.")

    alive = _ping_sweep(target, timeout)
    if alive:
        print("Live hosts (ping):")
        for host in sorted(alive):
            print(f"  {host}")
    else:
        print("No hosts responded to ping. (Some hosts/firewalls block ICMP, so this isn't definitive.)")


register(
    "scanner", "hostscan",
    "Discover live hosts on your network",
    "ARP discovery (fast, returns MAC addresses) when scapy and elevated "
    "privileges are available; otherwise falls back to a ping sweep, which "
    "also works across routed subnets where ARP can't reach.",
    [
        Option("RHOSTS", "CIDR like 192.168.1.0/24, or a single host"),
        Option("IFACE", "Interface for ARP discovery", required=False, default=""),
        Option("TIMEOUT", "Seconds to wait for replies", required=False, default="3.0"),
    ],
    _run,
)
