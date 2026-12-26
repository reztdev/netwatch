"""Wake-on-LAN: wake a sleeping computer by its MAC address."""
import re
import socket

from .. import Option, register


def magic_packet(mac: str) -> bytes | None:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(cleaned) != 12:
        return None
    return b"\xff" * 6 + bytes.fromhex(cleaned) * 16


def _run(values: dict, shell) -> None:
    packet = magic_packet(values["MAC"])
    if packet is None:
        print("MAC must look like AA:BB:CC:DD:EE:FF.")
        return
    try:
        port = int(values["PORT"])
    except ValueError:
        print("PORT must be a number.")
        return
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        sock.sendto(packet, (values["BROADCAST"], port))
    except OSError as exc:
        print(f"Could not send magic packet ({exc}).")
        return
    finally:
        sock.close()
    print(f"Magic packet sent to {values['MAC']} via {values['BROADCAST']}:{port}. "
          "The target must have Wake-on-LAN enabled in BIOS/OS settings.")


register(
    "network", "wol",
    "Wake a sleeping computer with a Wake-on-LAN magic packet",
    "Broadcasts a standard magic packet for the given MAC address. "
    "BROADCAST defaults to the limited broadcast; set it to your subnet "
    "broadcast (e.g. 192.168.1.255) if the target does not wake.",
    [
        Option("MAC", "Target MAC address, e.g. AA:BB:CC:DD:EE:FF"),
        Option("BROADCAST", "Broadcast address", required=False,
               default="255.255.255.255"),
        Option("PORT", "UDP port", required=False, default="9"),
    ],
    _run,
)
