import mailparser  # type: ignore
import re
from urllib.parse import unquote
from bs4 import BeautifulSoup # type: ignore


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def is_public_ip(ip: str) -> bool:
    """Filtra redes privadas / loopback / IPs internas específicas."""
    return not (
        ip.startswith("192.") or
        ip.startswith("10.") or
        ip.startswith("127.") or
        ip.startswith("172.16.") or
        ip.startswith("10.10.10.97")
    )

_email_re = re.compile(r'[\w\.\-\+%]+@[\w\.\-\%]+\.\w+', re.I)
_domain_re = re.compile(r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,63})$', re.I)

def _extract_domain_from_email(addr: str) -> str | None:
    if not addr:
        return None
    addr = addr.strip().strip("<>").strip().replace('"', '').replace("'", '')
    m = _email_re.search(addr)
    if not m:
        return None
    email_norm = m.group(0).replace("%", "")
    parts = email_norm.rsplit("@", 1)
    if len(parts) != 2:
        return None
    dom = parts[1].lower().strip(".")
    if not _domain_re.search(dom):
        dom2 = re.sub(r'[^a-z0-9\.\-]', '', dom, flags=re.I)
        if _domain_re.search(dom2):
            dom = dom2.lower()
        else:
            return dom2 or dom
    return dom


def _parse_authentication_results(raw_values) -> dict:
    if not raw_values:
        return {
            "spf": {"result": None, "domain": None},
            "dkim": {"result": None, "domain": None},
            "dmarc": {"result": None, "domain": None},
            "raw": [],
        }

    if isinstance(raw_values, str):
        lines = [raw_values]
    else:
        lines = [v for v in raw_values if isinstance(v, str)]

    spf_res = spf_dom = dkim_res = dkim_dom = dmarc_res = dmarc_dom = None

    for ln in lines:
        low = ln.lower()

        m = re.search(r'spf=([^\s;]+)', low)
        if m and not spf_res:
            spf_res = m.group(1)

        m = re.search(r'smtp\.mailfrom=([^;\s]+)', low)
        if m and not spf_dom:
            spf_dom = _extract_domain_from_email(unquote(m.group(1)))

        m = re.search(r'dkim=([^\s;]+)', low)
        if m and not dkim_res:
            dkim_res = m.group(1)

        m = re.search(r'header\.d=([^;\s]+)', low)
        if m and not dkim_dom:
            dkim_dom = _extract_domain_from_email(unquote(m.group(1)))

        m = re.search(r'dmarc=([^\s;]+)', low)
        if m and not dmarc_res:
            dmarc_res = m.group(1)

        m = re.search(r'header\.from=([^;\s]+)', low)
        if m and not dmarc_dom:
            dmarc_dom = _extract_domain_from_email(unquote(m.group(1)))

    return {
        "spf": {"result": spf_res, "domain": spf_dom},
        "dkim": {"result": dkim_res, "domain": dkim_dom},
        "dmarc": {"result": dmarc_res, "domain": dmarc_dom},
        "raw": lines,
    }

# ---------------------------------------------------------------------------
# Principal
# ---------------------------------------------------------------------------

def extract_data_from_eml(file_path: str) -> dict:
    mail = mailparser.parse_from_file(file_path)
    body = mail.body or ""

    # IPs públicas desde Received headers
    received_headers = mail.headers.get("Received", "")
    if isinstance(received_headers, list):
        received_headers = "\n".join(received_headers)
    raw_ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', received_headers)
    ips = list(set(filter(is_public_ip, raw_ips)))

    # Correos y URLs desde el cuerpo
    emails = re.findall(r'[\w\.-]+@[\w\.-]+\.\w+', body)
    urls = re.findall(r'https?://[^\s"<]+', body)

    # SPF/DKIM/DMARC
    auth_raw = mail.headers.get("Authentication-Results")
    auth_parsed = _parse_authentication_results(auth_raw)

    mailfrom_domain = auth_parsed["spf"]["domain"]
    dkim_domain = auth_parsed["dkim"]["domain"]
    dmarc_domain = auth_parsed["dmarc"]["domain"]

    # Extraer encabezados antispam útiles
    spam_header_keys = [
        "X-BESS-Spam-Score",
        "X-BESS-Spam-Status",
        "X-Spam-Flag",
        "X-Spam-Level",
        "X-Spam-Status",
        "X-Originating-IP",
        "X-Mailer",
        "X-Priority"
    ]
    spam_headers = {}
    for key in spam_header_keys:
        if key in mail.headers:
            spam_headers[key] = mail.headers[key]

    # ---------------- Extraer cuerpos: texto y HTML ----------------
    text_body = mail.text_plain[0] if mail.text_plain else ""

    # Si el cuerpo en texto plano está vacío, limpiamos desde el HTML
    if not text_body:
        text_body = BeautifulSoup(mail.body or "", "html.parser").get_text(separator="\n", strip=True)

    html_body = mail.body or ""

    return {
        "subject": mail.subject,
        "from": mail.from_,
        "to": mail.to,
        "text_body": text_body,
        "html_body": html_body,
        "ips": ips,
        "emails": list(set(emails)),
        "urls": list(set(urls)),
        "auth": auth_parsed,
        "mailfrom_domain": mailfrom_domain,
        "dkim_domain": dkim_domain,
        "dmarc_domain": dmarc_domain,
        "spam_headers": spam_headers,
    }
