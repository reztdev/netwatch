"""SQL Injection check: non-destructive detection only.

Sends a small set of probe values to one URL parameter and looks for the
classic signs of SQL injection: database error messages, boolean-based
response differences, and (optionally) time delays. It never extracts
data, never writes, and never tries to bypass authentication — for deep
testing of a system you own or are authorized to test, use the sqlmap
tool next to this one.
"""
import time
from difflib import SequenceMatcher
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .. import Option, register

try:
    import requests
except ImportError:
    requests = None

ERROR_SIGNATURES = {
    "MySQL": ["you have an error in your sql syntax", "mysql_fetch",
              "warning: mysql", "mysqli_sql_exception"],
    "PostgreSQL": ["pg_query", "postgresql query failed", "psycopg2",
                   "unterminated quoted string"],
    "MSSQL": ["unclosed quotation mark", "microsoft ole db",
              "odbc sql server driver", "incorrect syntax near"],
    "Oracle": ["ora-01756", "ora-00933", "quoted string not properly terminated"],
    "SQLite": ["sqlite3.operationalerror", "sqlite_error",
               "unrecognized token"],
    "Generic": ["sql syntax", "syntax error near", "division by zero in sql"],
}


def find_error_signature(body: str) -> str | None:
    low = body.lower()
    for db, sigs in ERROR_SIGNATURES.items():
        if any(s in low for s in sigs):
            return db
    return None


def similarity(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def build_url(url: str, param: str, value: str) -> str:
    parts = urlparse(url)
    query = [(k, value if k == param else v)
             for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    if param not in dict(query):
        query.append((param, value))
    return urlunparse(parts._replace(query=urlencode(query)))


def _fetch(url: str, timeout: float):
    start = time.monotonic()
    resp = requests.get(url, timeout=timeout,
                        headers={"User-Agent": "netwatch-sql-check"})
    return resp.status_code, resp.text, time.monotonic() - start


def check(url: str, param: str, timeout: float, time_based: bool,
          fetch=_fetch) -> list[str]:
    """Return finding lines. `fetch` is injectable for tests."""
    findings = []
    parts = urlparse(url)
    original = dict(parse_qsl(parts.query, keep_blank_values=True)).get(param, "1")

    base_status, base_body, base_time = fetch(build_url(url, param, original), timeout)
    if find_error_signature(base_body):
        findings.append("Halaman asli sudah menampilkan error database — "
                        "perbaiki error handling-nya dulu.")

    # 1) Error-based: a lone quote should not produce a DB error page.
    for payload in (original + "'", original + '"'):
        _, body, _ = fetch(build_url(url, param, payload), timeout)
        db = find_error_signature(body)
        if db and not find_error_signature(base_body):
            findings.append(f"RENTAN (error-based): payload {payload!r} memicu "
                            f"error {db}. Input kemungkinan masuk ke query SQL "
                            "tanpa parameterisasi.")
            break

    # 2) Boolean-based: TRUE condition should look like baseline,
    #    FALSE condition should look different.
    true_payload = f"{original}' AND '1'='1"
    false_payload = f"{original}' AND '1'='2"
    _, true_body, _ = fetch(build_url(url, param, true_payload), timeout)
    _, false_body, _ = fetch(build_url(url, param, false_payload), timeout)
    sim_true = similarity(base_body, true_body)
    sim_false = similarity(base_body, false_body)
    if sim_true > 0.95 and sim_false < 0.90:
        findings.append("RENTAN (boolean-based): kondisi TRUE mirip halaman "
                        f"asli ({sim_true:.0%}), kondisi FALSE berbeda "
                        f"({sim_false:.0%}). Query bisa dimanipulasi lewat "
                        f"parameter {param}.")

    # 3) Time-based (opt-in): SLEEP should delay only if injected.
    if time_based:
        payload = f"{original}' AND SLEEP(3)-- -"
        _, _, elapsed = fetch(build_url(url, param, payload), timeout + 5)
        if elapsed >= base_time + 2.5:
            findings.append(f"RENTAN (time-based): SLEEP(3) membuat respons "
                            f"{elapsed:.1f}s vs baseline {base_time:.1f}s.")

    if not findings:
        findings.append("Tidak terdeteksi rentan dari probe dasar ini. Ini "
                        "bukan jaminan aman — untuk kepastian, uji dengan "
                        "sqlmap pada sistem yang lu punya izinnya, dan "
                        "pastikan semua query memakai parameterized query / "
                        "prepared statement.")
    return findings


def _run(values: dict, shell) -> None:
    if requests is None:
        print("The 'requests' library isn't installed. Run: pip install requests")
        return
    url = values["URL"]
    if "://" not in url:
        url = "http://" + url
    param = values["PARAM"]
    if not param:
        params = [k for k, _ in parse_qsl(urlparse(url).query)]
        if not params:
            print("URL tidak punya parameter query. Contoh: "
                  "http://localhost/produk.php?id=1 — atau set PARAM.")
            return
        param = params[0]
    try:
        timeout = float(values["TIMEOUT"])
    except ValueError:
        print("TIMEOUT must be a number.")
        return
    print("Pastikan target ini milik lu / lu punya izin mengujinya.")
    print(f"Memeriksa parameter {param!r} di {url} ...")
    try:
        for line in check(url, param, timeout,
                          values["TIME_BASED"].lower() in ("1", "true", "yes")):
            print("  " + line)
    except Exception as exc:
        print(f"Pemeriksaan gagal ({exc}).")


register(
    "audit", "sql_check",
    "Check a URL parameter for SQL injection signs (non-destructive)",
    "Detection only: sends a quote, boolean TRUE/FALSE pairs, and "
    "optionally a SLEEP probe to one query parameter, then reports error, "
    "boolean, or time-based signs of SQL injection. Never extracts data. "
    "Only test systems you own or are authorized to test.",
    [
        Option("URL", "URL with a query parameter, e.g. http://localhost/item?id=1"),
        Option("PARAM", "Parameter to test (blank = first parameter)",
               required=False, default=""),
        Option("TIME_BASED", "Also run the SLEEP time-based probe (true/false)",
               required=False, default="false"),
        Option("TIMEOUT", "Seconds per request", required=False, default="10"),
    ],
    _run,
)
