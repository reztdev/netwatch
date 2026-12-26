"""DNS Reconnaissance: common record types, plus a dedicated SPF/DMARC check."""
from .. import Option, register

try:
    import dns.exception
    import dns.resolver
except ImportError:  # dnspython not installed
    dns = None


def _record_text(rdata) -> str:
    if hasattr(rdata, "strings"):  # TXT records come as a tuple of byte-strings
        return b"".join(rdata.strings).decode(errors="replace")
    return rdata.to_text()


def _lookup(resolver, name: str, rtype: str):
    try:
        return list(resolver.resolve(name, rtype)), None
    except dns.resolver.NXDOMAIN:
        return None, "domain does not exist"
    except dns.resolver.NoAnswer:
        return None, "(no records)"
    except dns.exception.Timeout:
        return None, "timed out"
    except Exception as exc:
        return None, f"lookup failed ({exc})"


def _run(values: dict, shell) -> None:
    if dns is None:
        print("The 'dnspython' library isn't installed. Run: pip install dnspython")
        return
    domain = values["DOMAIN"]
    record_types = [r.strip().upper() for r in values["RECORDS"].split(",") if r.strip()]
    try:
        timeout = float(values["TIMEOUT"])
    except ValueError:
        print("TIMEOUT must be a number.")
        return

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    for rtype in record_types:
        answers, error = _lookup(resolver, domain, rtype)
        if error:
            print(f"{rtype}: {error}")
            continue
        print(f"{rtype}:")
        for rdata in answers:
            print(f"  {_record_text(rdata)}")

    print("\nEmail security:")
    txt_answers, _ = _lookup(resolver, domain, "TXT")
    spf_records = [_record_text(r) for r in (txt_answers or []) if "v=spf1" in _record_text(r)]
    if spf_records:
        for record in spf_records:
            print(f"  SPF:   {record}")
    else:
        print("  SPF:   not found")

    dmarc_answers, dmarc_error = _lookup(resolver, f"_dmarc.{domain}", "TXT")
    if dmarc_error:
        print("  DMARC: not found")
    else:
        for rdata in dmarc_answers:
            print(f"  DMARC: {_record_text(rdata)}")


register(
    "audit", "dns_enum",
    "Enumerate common DNS records and check SPF/DMARC email security",
    "Looks up A, AAAA, MX, TXT, NS and CNAME by default (set RECORDS to "
    "change the list), plus a dedicated check for an SPF TXT record and a "
    "DMARC record at _dmarc.<domain>.",
    [
        Option("DOMAIN", "Domain to look up"),
        Option("RECORDS", "Comma-separated record types", required=False,
               default="A,AAAA,MX,TXT,NS,CNAME"),
        Option("TIMEOUT", "Seconds before giving up", required=False, default="5"),
    ],
    _run,
)
