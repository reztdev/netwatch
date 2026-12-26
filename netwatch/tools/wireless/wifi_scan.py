"""Wi-Fi Scan: list nearby access points using the OS's own tools.

No extra hardware and no raw sockets: Linux uses NetworkManager's nmcli,
Windows uses `netsh wlan`, macOS uses the built-in `airport` utility.
Each platform's output is parsed by a small pure function so the parsers
can be unit-tested without a radio.
"""
import platform
import re
import shutil
import subprocess

from .. import Option, register


def _band(freq_mhz: int) -> str:
    if freq_mhz >= 5925:
        return "6 GHz"
    if freq_mhz >= 4900:
        return "5 GHz"
    return "2.4 GHz"


def _flag(security: str) -> str:
    sec = security.upper()
    if not sec or sec in ("--", "NONE", "OPEN"):
        return "  <-- OPEN network"
    if "WEP" in sec:
        return "  <-- WEP is broken, avoid"
    if "WPA1" in sec or sec == "WPA":
        return "  <-- old WPA, upgrade to WPA2/WPA3"
    return ""


def parse_nmcli(text: str) -> list[dict]:
    """Parse `nmcli -t -f SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY device wifi`.

    nmcli terse mode escapes ':' and '\\' inside values with a backslash,
    which matters because BSSIDs are colon-separated MAC addresses.
    """
    aps = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields, cur, i = [], "", 0
        while i < len(line):
            ch = line[i]
            if ch == "\\" and i + 1 < len(line):
                cur += line[i + 1]
                i += 2
            elif ch == ":":
                fields.append(cur)
                cur = ""
                i += 1
            else:
                cur += ch
                i += 1
        fields.append(cur)
        if len(fields) < 6:
            continue
        ssid, bssid, chan, freq, signal, security = fields[:6]
        freq_mhz = int(re.sub(r"\D", "", freq) or 0)
        aps.append({
            "ssid": ssid or "(hidden)", "bssid": bssid,
            "channel": chan, "band": _band(freq_mhz),
            "signal": int(signal) if signal.isdigit() else 0,
            "security": security or "open",
        })
    return aps


def parse_netsh(text: str) -> list[dict]:
    """Parse `netsh wlan show networks mode=bssid` (Windows).

    One SSID can list several BSSIDs (dual-band routers, mesh nodes);
    each BSSID is its own access point, so each gets its own entry
    inheriting the SSID and security of the block it sits in.
    """
    aps, current, ssid, security = [], None, "", ""
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"SSID \d+ : (.*)", line)
        if m:
            ssid, security, current = m.group(1) or "(hidden)", "", None
            continue
        if not ssid:
            continue
        if line.startswith("Authentication"):
            security = line.split(":", 1)[1].strip()
        elif line.startswith("BSSID"):
            current = {"ssid": ssid, "security": security,
                       "bssid": line.split(":", 1)[1].strip(),
                       "signal": 0, "channel": "", "band": ""}
            aps.append(current)
            continue
        if current is None:
            continue
        if line.startswith("Signal"):
            digits = re.sub(r"\D", "", line.split(":", 1)[1])
            current["signal"] = int(digits) if digits else 0
        elif line.startswith("Channel"):
            current["channel"] = line.split(":", 1)[1].strip()
            chan = int(current["channel"]) if current["channel"].isdigit() else 0
            current["band"] = "5 GHz" if chan > 14 else "2.4 GHz"
    return [a for a in aps if a["bssid"]]


def parse_airport(text: str) -> list[dict]:
    """Parse macOS `airport -s` output (fixed-ish columns)."""
    aps = []
    for line in text.splitlines()[1:]:
        m = re.match(
            r"\s*(.*?)\s+([0-9a-fA-F:]{17})\s+(-?\d+)\s+(\d+)(?:,\d+)?\s+\S+\s+\S+\s+(.*)",
            line)
        if not m:
            continue
        ssid, bssid, rssi, chan, security = m.groups()
        chan_i = int(chan)
        # RSSI dBm -> rough percentage, same scale nmcli reports.
        signal = max(0, min(100, 2 * (int(rssi) + 100)))
        aps.append({
            "ssid": ssid or "(hidden)", "bssid": bssid, "channel": chan,
            "band": "5 GHz" if chan_i > 14 else "2.4 GHz",
            "signal": signal, "security": security.strip() or "open",
        })
    return aps


def _scan() -> tuple[list[dict] | None, str]:
    system = platform.system()
    try:
        if system == "Linux":
            if not shutil.which("nmcli"):
                return None, ("nmcli not found. Install NetworkManager, or scan "
                              "with: iw dev <iface> scan")
            out = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY",
                 "device", "wifi", "list", "--rescan", "yes"],
                capture_output=True, text=True, timeout=30)
            return parse_nmcli(out.stdout), out.stderr.strip()
        if system == "Windows":
            out = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"],
                                 capture_output=True, text=True, timeout=30)
            return parse_netsh(out.stdout), out.stderr.strip()
        if system == "Darwin":
            airport = ("/System/Library/PrivateFrameworks/Apple80211.framework/"
                       "Versions/Current/Resources/airport")
            out = subprocess.run([airport, "-s"], capture_output=True,
                                 text=True, timeout=30)
            return parse_airport(out.stdout), out.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"scan failed ({exc})"
    return None, f"Wi-Fi scan is not supported on {system} yet."


def _run(values: dict, shell) -> None:
    try:
        min_signal = int(values["MIN_SIGNAL"])
    except ValueError:
        print("MIN_SIGNAL must be a number 0-100.")
        return
    aps, error = _scan()
    if aps is None:
        print(error)
        return
    if not aps:
        print("No Wi-Fi networks found. Is Wi-Fi turned on?"
              + (f" ({error})" if error else ""))
        return
    aps = [a for a in aps if a["signal"] >= min_signal]
    if values["SORT"].lower() == "ssid":
        aps.sort(key=lambda a: a["ssid"].lower())
    else:
        aps.sort(key=lambda a: -a["signal"])
    print(f"{len(aps)} network(s):")
    for a in aps:
        print(f"  {a['signal']:>3}%  ch {a['channel']:<4} {a['band']:<7} "
              f"{a['security']:<18} {a['ssid']}  [{a['bssid']}]{_flag(a['security'])}")


register(
    "wireless", "wifi_scan",
    "List nearby Wi-Fi networks (SSID, channel, signal, security)",
    "Scans with the operating system's own tools (nmcli on Linux, netsh on "
    "Windows, airport on macOS) — no extra hardware or privileges needed. "
    "Flags open and WEP networks. SORT is 'signal' (default) or 'ssid'; "
    "MIN_SIGNAL hides weak networks.",
    [
        Option("SORT", "Sort order: signal or ssid", required=False, default="signal"),
        Option("MIN_SIGNAL", "Hide networks below this signal % (0-100)",
               required=False, default="0"),
    ],
    _run,
)
