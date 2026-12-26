"""SSL/TLS Audit: certificate validity window, issuer, and negotiated
protocol/cipher. Deliberately skips chain validation (CERT_NONE) so it still
reports on an expired, self-signed, or wrong-host certificate — auditing a
broken cert is the point, not something to refuse over."""
import socket
import ssl
from datetime import datetime, timezone

from .. import Option, register

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
except ImportError:  # cryptography not installed
    x509 = default_backend = None

_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def _cert_bound(cert, utc_attr: str, naive_attr: str) -> datetime:
    value = getattr(cert, utc_attr, None)
    if value is not None:
        return value
    return getattr(cert, naive_attr).replace(tzinfo=timezone.utc)


def _run(values: dict, shell) -> None:
    if x509 is None:
        print("The 'cryptography' library isn't installed. Run: pip install cryptography")
        return
    host = values["RHOSTS"]
    try:
        port = int(values["PORT"])
        timeout = float(values["TIMEOUT"])
    except ValueError:
        print("PORT must be a whole number and TIMEOUT a number.")
        return

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                der_cert = tls.getpeercert(binary_form=True)
                protocol = tls.version()
                cipher_name, _, cipher_bits = tls.cipher()
    except socket.gaierror:
        print(f"Could not resolve hostname: {host}")
        return
    except (socket.timeout, TimeoutError):
        print(f"Timed out connecting to {host}:{port}")
        return
    except ConnectionRefusedError:
        print(f"Connection refused by {host}:{port} — is there a TLS service there?")
        return
    except ssl.SSLError as exc:
        print(f"TLS handshake failed: {exc}")
        return
    except OSError as exc:
        print(f"Could not connect: {exc}")
        return

    cert = x509.load_der_x509_certificate(der_cert, default_backend())
    not_before = _cert_bound(cert, "not_valid_before_utc", "not_valid_before")
    not_after = _cert_bound(cert, "not_valid_after_utc", "not_valid_after")
    days_left = (not_after - datetime.now(timezone.utc)).days

    print(f"Host:     {host}:{port}")
    print(f"Protocol: {protocol}" + ("  [OUTDATED]" if protocol in _WEAK_PROTOCOLS else ""))
    print(f"Cipher:   {cipher_name} ({cipher_bits}-bit)")
    print(f"Subject:  {cert.subject.rfc4514_string()}")
    print(f"Issuer:   {cert.issuer.rfc4514_string()}")
    status = (f"[EXPIRED {-days_left} day(s) ago]" if days_left < 0 else
              f"[EXPIRES IN {days_left} DAY(S)]" if days_left <= 14 else
              f"({days_left} days left)")
    print(f"Valid:    {not_before.date()} to {not_after.date()}  {status}")


register(
    "audit", "ssl_audit",
    "Check a TLS certificate's validity window, issuer, and negotiated protocol/cipher",
    "Connects without validating the certificate chain (so it still reports "
    "on expired or self-signed certs), then reports expiry, issuer/subject, "
    "and flags an outdated protocol (TLS 1.0/1.1 or older).",
    [
        Option("RHOSTS", "Target host"),
        Option("PORT", "TLS port", required=False, default="443"),
        Option("TIMEOUT", "Seconds before giving up", required=False, default="5"),
    ],
    _run,
)
