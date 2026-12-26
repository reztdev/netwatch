"""SSDP discovery: UPnP devices (routers, TVs, media servers) on the LAN.

Sends one M-SEARCH multicast and collects replies. Pure stdlib.
"""
import socket

from .. import Option, register

MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: ssdp:all\r\n"
    "\r\n"
).encode()


def parse_response(data: bytes, addr) -> dict:
    headers = {}
    for line in data.decode(errors="replace").splitlines()[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().upper()] = value.strip()
    return {
        "ip": addr[0],
        "server": headers.get("SERVER", ""),
        "location": headers.get("LOCATION", ""),
        "usn": headers.get("USN", ""),
        "st": headers.get("ST", ""),
    }


def _run(values: dict, shell) -> None:
    try:
        timeout = float(values["TIMEOUT"])
    except ValueError:
        print("TIMEOUT must be a number.")
        return
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        sock.sendto(MSEARCH, ("239.255.255.250", 1900))
        print(f"Listening for UPnP/SSDP replies ({timeout:g}s)...")
        found = {}
        while True:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                break
            dev = parse_response(data, addr)
            found.setdefault(dev["usn"] or dev["ip"] + dev["st"], dev)
    except OSError as exc:
        print(f"SSDP discovery failed ({exc}).")
        return
    finally:
        sock.close()
    if not found:
        print("No UPnP devices replied.")
        return
    print(f"{len(found)} device(s)/service(s):")
    for dev in sorted(found.values(), key=lambda d: d["ip"]):
        print(f"  {dev['ip']:<16} {dev['st']}")
        if dev["server"]:
            print(f"  {'':<16} {dev['server']}")
        if dev["location"]:
            print(f"  {'':<16} {dev['location']}")


register(
    "network", "ssdp",
    "Discover UPnP devices on the LAN via SSDP",
    "Multicasts an SSDP M-SEARCH and lists what replies: routers, smart "
    "TVs, media servers, cameras. Shows device type, server banner and the "
    "description URL. Pure stdlib, no privileges needed.",
    [Option("TIMEOUT", "Listen duration in seconds", required=False, default="4")],
    _run,
)
