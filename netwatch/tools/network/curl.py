"""cURL: retrieve web resources and perform basic HTTP requests."""
from .. import Option, register

try:
    import requests
except ImportError:  # shouldn't normally happen; it's a declared dependency
    requests = None


def _ensure_scheme(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        print(f"No scheme given, assuming http:// for {url}")
        return "http://" + url
    return url


def _parse_headers(text: str) -> dict:
    headers = {}
    for item in text.split(";"):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            print(f"Ignoring malformed header (expected 'Name: value'): {item!r}")
            continue
        name, _, value = item.partition(":")
        headers[name.strip()] = value.strip()
    return headers


def _run(values: dict, shell) -> None:
    if requests is None:
        print("The 'requests' library isn't installed. Run: pip install requests")
        return
    url = _ensure_scheme(values["URL"])
    headers = _parse_headers(values["HEADERS"])
    try:
        timeout = float(values["TIMEOUT"])
    except ValueError:
        print("TIMEOUT must be a number.")
        return

    try:
        response = requests.request(values["METHOD"], url, headers=headers,
                                     data=values["DATA"] or None, timeout=timeout)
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

    print(f"Status: {response.status_code}")
    for name, value in response.headers.items():
        print(f"{name}: {value}")
    print()
    if values["OUTPUT"]:
        with open(values["OUTPUT"], "wb") as fh:
            fh.write(response.content)
        print(f"Saved {len(response.content)} bytes to {values['OUTPUT']}")
    else:
        print(response.text)


register(
    "network", "curl",
    "Fetch a URL (cURL-style HTTP request)",
    "Retrieves a URL with an optional method, headers, and body. "
    "Set OUTPUT to save the response body to a file instead of printing it.",
    [
        Option("URL", "The URL to fetch"),
        Option("METHOD", "HTTP method", required=False, default="GET"),
        Option("HEADERS", "Headers as 'Name: value' pairs separated by ';'",
               required=False, default=""),
        Option("DATA", "Request body to send", required=False, default=""),
        Option("OUTPUT", "File path to save the response body to", required=False, default=""),
        Option("TIMEOUT", "Seconds before giving up", required=False, default="10"),
    ],
    _run,
)
