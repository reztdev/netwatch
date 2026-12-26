"""HTTP Security Header Audit: checks for common security headers, and lists
which methods the server advertises via OPTIONS. Deliberately never sends a
live PUT/DELETE/TRACE — only reads the Allow header OPTIONS returns, so this
can't modify anything on the target."""
from .. import Option, register

try:
    import requests
except ImportError:  # shouldn't normally happen; it's a declared dependency
    requests = None

_SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
)
_RISKY_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}


def _ensure_scheme(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        print(f"No scheme given, assuming https:// for {url}")
        return "https://" + url
    return url


def _run(values: dict, shell) -> None:
    if requests is None:
        print("The 'requests' library isn't installed. Run: pip install requests")
        return
    url = _ensure_scheme(values["URL"])
    try:
        timeout = float(values["TIMEOUT"])
    except ValueError:
        print("TIMEOUT must be a number.")
        return

    try:
        response = requests.get(url, timeout=timeout)
    except requests.exceptions.SSLError as exc:
        print(f"TLS error: {exc}")
        return
    except requests.exceptions.ConnectionError as exc:
        print(f"Could not connect: {exc}")
        return
    except requests.exceptions.Timeout:
        print(f"Timed out after {timeout}s")
        return
    except requests.exceptions.RequestException as exc:
        print(f"Request failed: {exc}")
        return

    print(f"Final URL: {response.url}")
    print(f"Status:    {response.status_code}\n")

    print("Security headers:")
    for name in _SECURITY_HEADERS:
        value = response.headers.get(name)
        print(f"  {name:<28} " + (f"present  ({value})" if value else "MISSING"))

    print()
    try:
        options_response = requests.options(url, timeout=timeout)
        allow = options_response.headers.get("Allow", "")
    except requests.exceptions.RequestException as exc:
        print(f"OPTIONS probe failed: {exc}")
        return
    if not allow:
        print("No Allow header on OPTIONS — can't tell which methods it accepts this way.")
        return
    print(f"Methods allowed (via OPTIONS): {allow}")
    risky = {m.strip().upper() for m in allow.split(",") if m.strip()} & _RISKY_METHODS
    if risky:
        print(f"  [!] Potentially risky method(s) advertised: {', '.join(sorted(risky))}")


register(
    "audit", "http_audit",
    "Check for common HTTP security headers and advertised methods",
    "Fetches the URL once and reports whether Strict-Transport-Security, "
    "Content-Security-Policy, X-Frame-Options and X-Content-Type-Options are "
    "present. Also sends an OPTIONS request and flags if a risky method "
    "(PUT, DELETE, TRACE, CONNECT) is advertised in its Allow header — it "
    "never actually sends those methods, only reads what OPTIONS reports.",
    [
        Option("URL", "URL to check"),
        Option("TIMEOUT", "Seconds before giving up", required=False, default="10"),
    ],
    _run,
)
