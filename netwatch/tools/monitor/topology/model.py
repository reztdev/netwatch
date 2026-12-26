"""Unified host model for the topology map.

Every data source (ARP, ping, mDNS, SSDP, Wi-Fi, port scan) merges into
one Host record keyed by MAC when known, else by IP. Fields a source
cannot measure stay None and the UI labels them honestly instead of
inventing numbers.
"""
from dataclasses import dataclass, field

# Small bundled OUI table for common vendors; unknown prefixes stay blank.
OUI_VENDORS = {
    "00:0c:29": "VMware", "00:50:56": "VMware", "08:00:27": "VirtualBox",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi", "00:1a:79": "Hikvision",
    "44:19:b6": "Hikvision", "00:40:8c": "Axis", "3c:ef:8c": "Dahua",
    "f4:03:2a": "Samsung", "5c:3c:27": "Samsung", "ac:5f:3e": "Apple",
    "f0:18:98": "Apple", "3c:22:fb": "Apple", "00:1b:63": "Apple",
    "64:cc:2e": "Xiaomi", "78:11:dc": "Xiaomi", "50:8f:4c": "Xiaomi",
    "00:17:88": "Philips Hue", "ec:fa:bc": "Espressif (IoT)",
    "24:0a:c4": "Espressif (IoT)", "30:ae:a4": "Espressif (IoT)",
    "00:04:4b": "NVIDIA", "00:e0:4c": "Realtek", "52:54:00": "QEMU/KVM",
    "00:15:5d": "Hyper-V", "00:1c:42": "Parallels",
}


def vendor_for(mac: str) -> str:
    if not mac:
        return ""
    return OUI_VENDORS.get(mac.lower()[:8], "")


@dataclass
class Host:
    ip: str
    mac: str = ""
    name: str = ""
    vendor: str = ""
    status: str = "online"          # online | offline
    is_gateway: bool = False
    is_new: bool = False
    connection: str = ""            # kabel | wifi | ""
    latency_ms: float | None = None
    download_mbps: float | None = None   # None = not measurable from here
    upload_mbps: float | None = None
    ports: list = field(default_factory=list)      # [{"port":80,"service":"http"}]
    services: list = field(default_factory=list)   # mDNS/SSDP service types
    first_seen: str = ""
    last_seen: str = ""
    history: list = field(default_factory=list)    # [{"t":..., "latency_ms":...}]

    @property
    def id(self) -> str:
        return (self.mac or self.ip).lower()

    def display_name(self) -> str:
        if self.name:
            return self.name
        if self.vendor and self.mac:
            return f"{self.vendor} {self.mac[-5:]}"
        return self.ip

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.display_name(), "ip": self.ip,
            "mac": self.mac.upper(), "vendor": self.vendor,
            "status": self.status, "is_gateway": self.is_gateway,
            "is_new": self.is_new, "connection": self.connection,
            "latency_ms": self.latency_ms,
            "download_mbps": self.download_mbps,
            "upload_mbps": self.upload_mbps,
            "ports": self.ports, "services": self.services,
            "first_seen": self.first_seen, "last_seen": self.last_seen,
            "history": self.history[-30:],
        }
