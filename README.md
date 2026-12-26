# netwatch

A Metasploit-style interactive shell for diagnosing and auditing a network
you own or administer. Use it only on networks and hosts you're authorized
to test.

## Install (Python 3.10+)
    python -m venv .venv
    source .venv/bin/activate      # Windows: .venv\Scripts\activate
    pip install .                   # Windows: pip install .[windows]
    netwatch

## Layout
```
netwatch/
  commands/       Global commands — always available: ifconfig, ls/dir, pwd,
                   clear, exit/quit, use. (help/back/show/set/unset/run are
                   built into shell.py itself, since they need shell state.)
  tools/
    scanner/       hostscan, portscan
    network/       ping, curl
    monitor/       sniff, topology (live HTML map)
    audit/         ssl_audit, http_audit, dns_enum, traceroute, sql_check, sqlmap
    wireless/      wifi_scan, ble_scan, mdns (built-in radios, no extra hardware)
    lab/           handler (+ bundled netcat listener engine)
  shell.py         The interactive loop, module navigation, help, completion
```

## The workflow, Metasploit-style
```
netwatch> use network/ping
netwatch (ping) > show options
netwatch (ping) > set RHOSTS 127.0.0.1
netwatch (ping) > set COUNT 2
netwatch (ping) > run
netwatch (ping) > back
netwatch>
```
- `use <category>` (e.g. `use scanner`) enters a category — type a tool's own
  name to load it (e.g. `portscan`, same as `use scanner/portscan`).
- `use <category>/<tool>` (e.g. `use network/ping`) loads one tool directly.
  The prompt becomes `netwatch (<tool>) >`.
- Once a tool is loaded: `show options` lists its settings, `set OPTION
  value` configures one, `unset OPTION` reverts it to default, and `run`
  executes it with whatever's currently set — no inline arguments, just like
  msf. Values you `set` stick around if you `use` the same tool again later
  in the session.
- `back` steps out one level (tool → its category → top).
- `show tools` lists categories (or, inside one, its tools).
  `show info [category/tool]` shows a tool's description + full options
  table, or a category's description + its tools.

## Help, Metasploit-style
`help` (or `-h`/`--help` at the bare prompt) prints **Global Commands**
(always available) and, once you're inside a category or tool, **Module
Commands** — `back`/`show`, plus `set`/`unset`/`run` once a specific tool is
loaded (or the category's own tool names, while you're just browsing it).
`help <name>` — a global command, a tool's full path (`scanner/hostscan`),
or a bare tool name while it's in scope — shows that command's usage, or
that tool's description and options.

Tab-completion: command/category/tool-path names complete on an empty
prompt (including tool names once you're inside their category, and after
`use `); `set <Tab>` / `unset <Tab>` complete the loaded tool's option
names. `ifconfig <Tab>` completes interface names. History persists in
`~/.netwatch_history`.

Non-interactive (scripting): `netwatch ifconfig lo`, or `netwatch
scanner/portscan RHOSTS=127.0.0.1 PORTS=22,80` (sets each `OPTION=value`,
then runs) — the `tools/` prefix is optional either way.

## Tools
| Tool | Options |
|---|---|
| `scanner/hostscan` | `RHOSTS` (required), `IFACE`, `TIMEOUT` — live hosts via ARP (needs scapy + root/Administrator), falls back to a ping sweep |
| `scanner/portscan` | `RHOSTS` (required), `PORTS`, `TIMEOUT`, `BANNER` — TCP connect scan, optional best-effort banner read |
| `network/ping` | `RHOSTS` (required), `COUNT`, `PROTO`, `TTL`, `PAYLOAD`, `VERBOSE` — ICMP by default; `PROTO tcp`/`udp`, `PAYLOAD` and `VERBOSE` (IP header + hex dump) need scapy + root/Administrator |
| `network/curl` | `URL` (required), `METHOD`, `HEADERS`, `DATA`, `OUTPUT`, `TIMEOUT` — fetch a URL, cURL-style |
| `monitor/sniff` | `IFACE`, `COUNT`, `SYN_THRESHOLD` — watches traffic; flags likely ARP spoofing and SYN-scan bursts |
| `audit/ssl_audit` | `RHOSTS` (required), `PORT`, `TIMEOUT` — certificate expiry/issuer, negotiated protocol/cipher, flags outdated TLS |
| `audit/http_audit` | `URL` (required), `TIMEOUT` — checks security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options) and advertised-but-never-invoked risky methods via OPTIONS |
| `audit/dns_enum` | `DOMAIN` (required), `RECORDS`, `TIMEOUT` — common record types plus an SPF/DMARC check |
| `audit/traceroute` | `RHOSTS` (required), `MAX_HOPS`, `TIMEOUT` — hop-by-hop path and per-hop latency; scapy when available, else the system traceroute/tracert |
| `audit/sql_check` | `URL` (required), `PARAM`, `TIME_BASED`, `TIMEOUT` — non-destructive SQL injection detection (error/boolean/time-based signs), never extracts data |
| `audit/sqlmap` | `URL` (required), `PARAM`, `LEVEL`, `RISK`, `TECHNIQUE`, `DBMS`, `DUMP` — wrapper for the external sqlmap (install separately: `pip install sqlmap`), detection only by default |
| `wireless/wifi_scan` | `SORT`, `MIN_SIGNAL` — nearby Wi-Fi networks via nmcli/netsh/airport; flags open & WEP networks |
| `wireless/ble_scan` | `TIMEOUT`, `NAME`, `MIN_RSSI` — Bluetooth LE discovery via bleak (never connects) |
| `wireless/mdns` | `TIMEOUT`, `TYPES` — mDNS/Bonjour services: printers, TVs, NAS, cameras |
| `network/ssdp` | `TIMEOUT` — UPnP device discovery via SSDP multicast |
| `network/wol` | `MAC` (required), `BROADCAST`, `PORT` — Wake-on-LAN magic packet |

Run `show options` once a tool is loaded for each option's exact description
and default.

`sniff`, `hostscan`'s ARP mode, `ping`'s `PROTO tcp`/`udp`, and `traceroute`'s
scapy path all need scapy's raw-socket access:
- Linux/macOS: run netwatch with `sudo` (uses libpcap, usually already present)
- Windows: install [Npcap](https://npcap.com) and run your terminal as Administrator

Without that, `hostscan` and `traceroute` still work via a ping sweep /
the system traceroute, and `ping` still works for plain ICMP.

`ssl_audit` needs `cryptography`, `dns_enum` needs `dnspython`, `ble_scan`
needs `bleak`, and `mdns` needs `zeroconf` (all in `requirements.txt`);
none of them need elevated privileges. `wifi_scan` uses the OS tools
(nmcli / netsh / airport) and the built-in Wi-Fi radio.

## Add your own tool
Create `netwatch/tools/<category>/my_tool.py` (new category: also add
`netwatch/tools/<category>/__init__.py` with a `DESCRIPTION = "..."` line):

    from .. import Option, register

    def _run(values, shell):
        print(f"checking {values['TARGET']}")

    register(
        "<category>", "mytool",
        "One-line summary for listings",
        "Longer description for 'show info'.",
        [Option("TARGET", "What to check")],
        _run,
    )

It's picked up automatically — nothing else to wire by hand. Option values
always arrive as strings (like msf's datastore); convert types yourself
(`int(values["COUNT"])`, etc.) and print a clear message if conversion
fails. Add a plain global command (not tied to a category) the same way
under `netwatch/commands/`, using `Command`/`register` from that package
instead — those still take argparse-style args, with a
`def _run(args, shell):` signature (return `True` to exit the shell, like
`exit` does).

## `sniff`'s heuristics, in plain terms
- **ARP spoofing**: if an IP's claimed MAC address suddenly changes, that's
  worth checking — it's how classic MITM/ARP-poisoning attacks work, but it
  can also just be a device rejoining with a new NIC, so verify before acting.
- **SYN bursts**: many TCP SYNs from one source in a short window often means
  someone (or some script) is sweeping your ports.

This is a lightweight heuristic for a home/small-business network, not a
replacement for a real IDS (Suricata, Zeek, etc.) if your network is
business-critical.

| `monitor/topology` | `RHOSTS`, `PORT`, `BIND`, `INTERVAL`, `ENRICH` — live HTML topology map; click hosts for details; bandwidth only when traffic is visible from this machine |
| `lab/handler` | `LHOST`, `LPORT`, `OUTPUT`, `LISTENER` — generate a Python lab client, then listen with `nc -lnvp <LPORT>` (or the bundled Python listener) |

## Lab handler

`lab/handler` is for an isolated lab you control. `run` writes a
standalone Python client (`OUTPUT`, default `client.py`) with `LHOST`
(blank = auto-detected LAN IP) and `LPORT` baked in; the client connects
back, sends a `SYSINFO:` handshake, and runs the commands it receives.
The handler then waits for it: `nc -lnvp <LPORT>` when netcat is
installed (`LISTENER auto`/`nc`), the bundled Python netcat listener
(`tools/lab/netcat.py`) otherwise (`LISTENER python`), or no listener at
all (`LISTENER none`, generate only).

## SQL injection tools

`audit/sql_check` is a built-in, non-destructive detector: it probes one
URL parameter for database error messages, boolean response differences,
and optionally a SLEEP delay. `audit/sqlmap` wraps the real sqlmap when
it is installed, with conservative defaults (batch, level 1, risk 1,
detection only; `--dbs` only when `DUMP true`). Use both only on systems
you own or are authorized to test.

## Topology map

`monitor/topology` serves a live HTML dashboard (default port 8765, loopback-only by default;
set BIND 0.0.0.0 for LAN access, which auto-generates a token URL):
gateway in the centre, hosts around it, click any node for IP, MAC,
vendor, status, latency, ports, services, and first/last seen. The
collector merges ARP/ping discovery with the system ARP table on a
tiered refresh, and enriches hosts with open ports (portscan) and
mDNS/SSDP services on the full-scan cadence (ENRICH false disables it) and the page polls `/api/topology` every 2 seconds.
Per-host bandwidth is reported only when traffic is actually visible
from this machine (gateway/mirror position); otherwise the UI labels
it as not measured instead of inventing numbers.
