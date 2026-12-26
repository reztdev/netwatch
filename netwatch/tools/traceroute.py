"""Traceroute: hop-by-hop path and per-hop latency to a target."""
import time

from ...utils.platform_utils import IS_WINDOWS, elevation_hint, traceroute_command, which
from ...utils.platform_utils import run as run_system_command
from .. import Option, register

try:
    from scapy.all import ICMP, IP, sr1
except ImportError:  # scapy not installed
    ICMP = IP = sr1 = None


def _scapy_traceroute(host: str, max_hops: int, timeout: float) -> None:
    print(f"Tracing route to {host}, max {max_hops} hops:\n")
    for ttl in range(1, max_hops + 1):
        packet = IP(dst=host, ttl=ttl) / ICMP()
        start = time.time()
        reply = sr1(packet, timeout=timeout, verbose=0)
        elapsed_ms = (time.time() - start) * 1000
        if reply is None:
            print(f"{ttl:>3}  *  (no reply)")
            continue
        print(f"{ttl:>3}  {reply.src}  {elapsed_ms:.1f} ms")
        if reply.type == 0:  # echo-reply: the destination itself answered
            print("\nReached destination.")
            return
    print(f"\nGave up after {max_hops} hops without reaching the destination.")


def _run(values: dict, shell) -> None:
    host = values["RHOSTS"]
    try:
        max_hops = int(values["MAX_HOPS"])
        timeout = float(values["TIMEOUT"])
    except ValueError:
        print("MAX_HOPS must be a whole number and TIMEOUT a number.")
        return

    if sr1 is not None:
        try:
            _scapy_traceroute(host, max_hops, timeout)
            return
        except PermissionError:
            print(elevation_hint("Raw-socket traceroute") + " Falling back to the system traceroute for now.")
        except OSError as exc:
            print(f"scapy traceroute failed ({exc}); falling back to the system traceroute.")
    else:
        print("scapy isn't installed (pip install scapy for a built-in traceroute); "
              "falling back to the system traceroute/tracert.")

    binary = "tracert" if IS_WINDOWS else "traceroute"
    if which(binary) is None:
        print(f"'{binary}' isn't available on this system either. Install it, or install scapy.")
        return
    code, output = run_system_command(traceroute_command(host, max_hops),
                                       timeout=max_hops * (timeout + 1) + 5)
    print(output)
    if code != 0:
        print(f"(exit code {code})")


register(
    "audit", "traceroute",
    "Trace the hop-by-hop path to a target and measure per-hop latency",
    "Uses scapy for a built-in ICMP traceroute when available and permitted "
    "(root/Administrator); otherwise falls back to the system "
    "traceroute/tracert.",
    [
        Option("RHOSTS", "Target host"),
        Option("MAX_HOPS", "Maximum hops before giving up", required=False, default="30"),
        Option("TIMEOUT", "Seconds to wait per hop", required=False, default="2"),
    ],
    _run,
)
