"""Ping: ICMP by default; set PROTO to tcp/udp (needs scapy + root/Administrator)
for a raw probe with per-reply RTT/TTL detail instead of the system ping.
PAYLOAD and VERBOSE (IP header + hex dump) mirror a standalone pyping-style
ping script, but only apply on the scapy path — the system-ping fallback
can't attach a custom payload or dump packet internals."""
import time

from ...utils.platform_utils import elevation_hint, ping_command
from ...utils.platform_utils import run as run_system_command
from .. import Option, register

try:
    from scapy.all import ICMP, IP, TCP, UDP, Raw, hexdump, sr1
except ImportError:  # scapy not installed
    ICMP = IP = TCP = UDP = Raw = hexdump = sr1 = None

_PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}


def _parse_payload(text: str) -> bytes:
    """Accepts plain text or backslash-escaped bytes, e.g. \\x41\\x00\\x00."""
    if not text:
        return b""
    try:
        return text.encode("utf-8").decode("unicode_escape").encode("latin-1")
    except (UnicodeDecodeError, ValueError):
        return text.encode("utf-8")


def _truthy(text: str) -> bool:
    return text.strip().lower() in ("1", "true", "yes", "y", "on")


def _print_ip_header(ip_layer) -> None:
    proto = _PROTO_NAMES.get(ip_layer.proto, ip_layer.proto)
    print(f"IP Header: ihl={ip_layer.ihl}, tos={hex(ip_layer.tos)}, len={ip_layer.len}, "
          f"id={ip_layer.id}, flags={ip_layer.flags}, proto={proto}, chksum={hex(ip_layer.chksum)}")


def _scapy_ping(host: str, count: int, proto: str, ttl: int, payload: bytes, verbose: bool) -> None:
    layer = {"icmp": ICMP(), "tcp": TCP(dport=80), "udp": UDP(dport=33434)}[proto]
    sent = received = 0
    rtts: list[float] = []
    for seq in range(1, count + 1):
        packet = IP(dst=host, ttl=ttl) / layer
        if payload:
            packet = packet / Raw(load=payload)
        start = time.time()
        reply = sr1(packet, timeout=2, verbose=0)
        elapsed_ms = (time.time() - start) * 1000
        sent += 1
        if reply is not None:
            received += 1
            rtts.append(elapsed_ms)
            print(f"{len(reply)} bytes from {reply.src}: {proto}_seq={seq} ttl={reply.ttl} time={elapsed_ms:.1f} ms")
            if verbose:
                _print_ip_header(reply[IP])
                print("Hex Data:")
                hexdump(reply)
                print()
        else:
            print(f"{host}: {proto}_seq={seq} request timed out")
        time.sleep(0.2)
    loss = (sent - received) / sent * 100 if sent else 0
    print(f"\n--- {host} ping statistics ---")
    print(f"{sent} sent, {received} received, {loss:.0f}% loss")
    if rtts:
        print(f"rtt min/avg/max = {min(rtts):.1f}/{sum(rtts) / len(rtts):.1f}/{max(rtts):.1f} ms")


def _run(values: dict, shell) -> None:
    host = values["RHOSTS"]
    try:
        count = int(values["COUNT"])
    except ValueError:
        print("COUNT must be a whole number.")
        return
    proto = values["PROTO"].lower()
    if proto not in ("icmp", "tcp", "udp"):
        print("PROTO must be one of: icmp, tcp, udp")
        return
    try:
        ttl = int(values["TTL"])
    except ValueError:
        print("TTL must be a whole number.")
        return
    payload = _parse_payload(values["PAYLOAD"])
    verbose = _truthy(values["VERBOSE"])

    if sr1 is not None:
        try:
            _scapy_ping(host, count, proto, ttl, payload, verbose)
            return
        except PermissionError:
            if proto != "icmp":
                print(elevation_hint(f"{proto.upper()} ping") + " Or set PROTO icmp.")
                return
            print(elevation_hint("Raw-socket ping") + " Falling back to the system ping for now.")
        except OSError as exc:
            print(f"scapy ping failed ({exc})" +
                  ("; falling back to the system ping." if proto == "icmp" else "."))
            if proto != "icmp":
                return
    elif proto != "icmp":
        print("TCP/UDP ping needs scapy. Run: pip install scapy")
        return

    if payload or verbose:
        print("Note: PAYLOAD and VERBOSE only apply on the scapy path "
              "(no scapy here, or a privilege error above) — ignored for the system ping.")
    code, output = run_system_command(ping_command(host, count), timeout=count * 3 + 5)
    print(output)
    if code != 0:
        print(f"(exit code {code})")


register(
    "network", "ping",
    "Ping a host (ICMP by default; TCP/UDP via scapy)",
    "Sends ICMP echo requests by default. With scapy installed and elevated "
    "privileges, set PROTO to tcp or udp for a raw probe with per-reply "
    "RTT/TTL detail instead of the system ping. Set PAYLOAD to attach custom "
    "bytes to each probe (plain text, or backslash-escaped like \\x41\\x00\\x00), "
    "and VERBOSE true to print each reply's IP header and a hex dump.",
    [
        Option("RHOSTS", "Target host to ping"),
        Option("COUNT", "Number of requests to send", required=False, default="4"),
        Option("PROTO", "Probe type: icmp, tcp, udp", required=False, default="icmp"),
        Option("TTL", "Time to live", required=False, default="64"),
        Option("PAYLOAD", "Raw payload bytes, e.g. \\x41\\x00\\x00 (empty = none)",
               required=False, default=""),
        Option("VERBOSE", "Print each reply's IP header and a hex dump (true/false)",
               required=False, default="false"),
    ],
    _run,
)
