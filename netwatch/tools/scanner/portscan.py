"""Port Scan: identify open ports on one target (standard TCP connect scan,
plus an optional best-effort banner read). No exploit/CVE lookups here."""
import socket
from concurrent.futures import ThreadPoolExecutor

from .. import Option, register

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 139: "netbios", 143: "imap", 443: "https", 445: "smb",
    3306: "mysql", 3389: "rdp", 8080: "http-alt",
}
_DEFAULT_PORTS = ",".join(map(str, COMMON_PORTS))


def _parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def _truthy(text: str) -> bool:
    return text.strip().lower() in ("1", "true", "yes", "y", "on")


def _grab_banner(host: str, port: int, timeout: float) -> str | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                data = sock.recv(128)
                return data.decode(errors="replace").strip() or None
            except OSError:
                return None
    except OSError:
        return None


def _check(host: str, port: int, timeout: float, want_banner: bool):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError:
        return None
    return port, (_grab_banner(host, port, timeout) if want_banner else None)


def _run(values: dict, shell) -> None:
    try:
        ports = _parse_ports(values["PORTS"])
    except ValueError:
        print("Couldn't parse PORTS. Use e.g. 22,80,443 or 1-1024")
        return
    if len(ports) > 2000:
        print(f"{len(ports)} ports is a lot for one target; narrow the range.")
        return
    try:
        timeout = float(values["TIMEOUT"])
    except ValueError:
        print("TIMEOUT must be a number.")
        return
    want_banner = _truthy(values["BANNER"])

    try:
        target_ip = socket.gethostbyname(values["RHOSTS"])
    except socket.gaierror:
        print(f"Could not resolve hostname: {values['RHOSTS']}")
        return

    print(f"Scanning {target_ip} on {len(ports)} port(s)...")
    results = []
    with ThreadPoolExecutor(max_workers=200) as pool:
        futures = [pool.submit(_check, target_ip, port, timeout, want_banner) for port in ports]
        for future in futures:
            result = future.result()
            if result:
                results.append(result)

    if not results:
        print("No open ports found.")
        return
    for port, banner in sorted(results):
        line = f"  {port:<6} open   {COMMON_PORTS.get(port, 'unknown')}"
        if banner:
            line += f"   banner: {banner}"
        print(line)


register(
    "scanner", "portscan",
    "Identify open ports on one target",
    "A standard TCP connect scan (no raw-socket/stealth scanning, no CVE "
    "lookups). Set BANNER true to try reading a short service banner from "
    "each open port.",
    [
        Option("RHOSTS", "Target host"),
        Option("PORTS", "Comma-separated ports and/or ranges, e.g. 22,80,1000-1010",
               required=False, default=_DEFAULT_PORTS),
        Option("TIMEOUT", "Seconds per port before giving up", required=False, default="0.75"),
        Option("BANNER", "Try to read a service banner (true/false)", required=False, default="false"),
    ],
    _run,
)
