"""BLE Scan: discover nearby Bluetooth Low Energy devices.

Uses the built-in Bluetooth radio via the cross-platform `bleak` library.
Read-only discovery: it lists what devices advertise, it never connects.
"""
import asyncio

from .. import Option, register

try:
    from bleak import BleakScanner
except ImportError:  # bleak not installed
    BleakScanner = None


def format_device(name: str | None, address: str, rssi, services) -> str:
    label = name or "(unnamed)"
    svc = f"  services: {', '.join(services)}" if services else ""
    return f"  {rssi:>4} dBm  {label}  [{address}]{svc}"


async def _discover(timeout: float):
    found = await BleakScanner.discover(timeout=timeout, return_adv=True)
    devices = []
    for device, adv in found.values():
        devices.append({
            "name": adv.local_name or device.name,
            "address": device.address,
            "rssi": adv.rssi if adv.rssi is not None else -127,
            "services": list(adv.service_uuids or []),
        })
    return sorted(devices, key=lambda d: -d["rssi"])


def _run(values: dict, shell) -> None:
    if BleakScanner is None:
        print("The 'bleak' library isn't installed. Run: pip install bleak")
        return
    try:
        timeout = float(values["TIMEOUT"])
        min_rssi = int(values["MIN_RSSI"])
    except ValueError:
        print("TIMEOUT and MIN_RSSI must be numbers.")
        return
    print(f"Scanning for Bluetooth LE devices ({timeout:g}s)...")
    try:
        devices = asyncio.run(_discover(timeout))
    except Exception as exc:  # no adapter, Bluetooth off, permission, ...
        print(f"BLE scan failed ({exc}). Is Bluetooth turned on?")
        return
    name_filter = values["NAME"].lower()
    devices = [d for d in devices
               if d["rssi"] >= min_rssi
               and (not name_filter or name_filter in (d["name"] or "").lower())]
    if not devices:
        print("No Bluetooth LE devices found nearby.")
        return
    print(f"{len(devices)} device(s), strongest first:")
    for d in devices:
        print(format_device(d["name"], d["address"], d["rssi"], d["services"]))


register(
    "wireless", "ble_scan",
    "Discover nearby Bluetooth Low Energy devices",
    "Passive BLE discovery with the built-in Bluetooth radio (via bleak): "
    "device name, address, signal strength (RSSI) and advertised service "
    "UUIDs. Never connects. NAME filters by substring; MIN_RSSI hides weak "
    "devices (e.g. -80).",
    [
        Option("TIMEOUT", "Scan duration in seconds", required=False, default="8"),
        Option("NAME", "Only show devices whose name contains this text",
               required=False, default=""),
        Option("MIN_RSSI", "Hide devices weaker than this RSSI (dBm)",
               required=False, default="-100"),
    ],
    _run,
)
