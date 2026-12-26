"""ifconfig: detailed network interface info, cross-platform (no shell-out needed).

There is only one command, `ifconfig`, on every OS — it reports whatever
Windows calls `ipconfig /all` and Linux calls `ifconfig -a`/`ip addr`, just
under one name so there's nothing to remember per platform.
"""
import argparse
import ipaddress
import socket

import psutil

from . import Command, register

_FAMILY_LABEL = {socket.AF_INET: "inet", socket.AF_INET6: "inet6"}
if hasattr(psutil, "AF_LINK"):
    _FAMILY_LABEL[psutil.AF_LINK] = "ether"

_DUPLEX = {
    getattr(psutil, "NIC_DUPLEX_FULL", -1): "full",
    getattr(psutil, "NIC_DUPLEX_HALF", -2): "half",
}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ifconfig",
        description="Show detailed interface info: addresses, MAC, MTU, speed, I/O counters")
    parser.add_argument("iface", nargs="?", help="Only show this interface")
    return parser


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}PB"


def _broadcast(address: str, netmask: str) -> str | None:
    try:
        iface = ipaddress.ip_interface(f"{address}/{netmask}")
    except ValueError:
        return None
    return str(iface.network.broadcast_address) if iface.version == 4 else None


def _print_interface(name: str, addrs, stat, io) -> None:
    state = "UP" if stat and stat.isup else "DOWN" if stat else "?"
    print(f"{name}: <{state}>")
    if stat:
        duplex = _DUPLEX.get(stat.duplex, "unknown")
        speed = f"{stat.speed}Mb/s" if stat.speed > 0 else "unknown"
        print(f"    mtu {stat.mtu}  speed {speed}  duplex {duplex}")
    for addr in addrs:
        label = _FAMILY_LABEL.get(addr.family, str(addr.family))
        if label == "ether":
            print(f"    ether {addr.address}")
            continue
        line = f"    {label} {addr.address}"
        if addr.netmask:
            line += f"  netmask {addr.netmask}"
            if label == "inet":
                bcast = _broadcast(addr.address, addr.netmask)
                if bcast:
                    line += f"  broadcast {bcast}"
        print(line)
    if io:
        print(f"    RX  packets {io.packets_recv:<10} bytes {io.bytes_recv} ({_human(io.bytes_recv)})"
              f"  errors {io.errin}  dropped {io.dropin}")
        print(f"    TX  packets {io.packets_sent:<10} bytes {io.bytes_sent} ({_human(io.bytes_sent)})"
              f"  errors {io.errout}  dropped {io.dropout}")
    print()


def _run(args: argparse.Namespace, shell) -> None:
    stats = psutil.net_if_stats()
    io_counters = psutil.net_io_counters(pernic=True)
    addrs_by_iface = psutil.net_if_addrs()

    names = [args.iface] if args.iface else sorted(addrs_by_iface)
    for name in names:
        if name not in addrs_by_iface:
            print(f"No such interface: {name}")
            continue
        _print_interface(name, addrs_by_iface[name], stats.get(name), io_counters.get(name))


def _complete(text, line, begidx, endidx) -> list[str]:
    return [n for n in psutil.net_if_addrs() if n.startswith(text)]


register(Command("ifconfig", "Show detailed interface info (replaces ifconfig & ipconfig)",
                  _parser, _run, _complete))
