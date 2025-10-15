# analyzer/utils/url_tools.py
import socket
import urllib.parse
from typing import List, Optional

# ---------------------------------------------------------------------------
# Dominio directo
# ---------------------------------------------------------------------------

def extract_domain(url: str) -> Optional[str]:
    """
    Devuelve el dominio (netloc sin puerto) de una URL.
    Si falta esquema, asumimos http:// para parseo.
    """
    if not url:
        return None
    parsed = urllib.parse.urlparse(url if "://" in url else f"http://{url}")
    host = parsed.netloc.split("@")[-1]  # quita user:pass@
    host = host.split(":")[0]            # quita puerto
    return host.lower() if host else None


# ---------------------------------------------------------------------------
# Resolución DNS
# ---------------------------------------------------------------------------

def resolve_all_ips(domain: str) -> List[str]:
    """
    Intenta resolver A records (IPv4) para un dominio.
    Devuelve lista (puede estar vacía).
    """
    ips = set()
    if not domain:
        return []
    try:
        for af in (socket.AF_INET,):
            try:
                infos = socket.getaddrinfo(domain, None, af, socket.SOCK_STREAM)
            except socket.gaierror:
                continue
            for info in infos:
                ip = info[4][0]
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


# ---------------------------------------------------------------------------
# Unwrappers / Decodificadores de enlaces protegidos
# ---------------------------------------------------------------------------

def _multi_unquote(value: str, max_times: int = 3) -> str:
    """Aplica urllib.parse.unquote varias veces hasta que ya no cambie."""
    if value is None:
        return ""
    prev = value
    for _ in range(max_times):
        cur = urllib.parse.unquote(prev)
        if cur == prev:
            break
        prev = cur
    return prev

def unwrap_barracuda(url: str) -> Optional[str]:
    """
    Barracuda LinkProtect: https://linkprotect.cudasvc.com/url?a=<ENC>&c=...&typo=1
    El parámetro 'a' contiene la URL destino codificada (percent-encoded).
    """
    try:
        parsed = urllib.parse.urlparse(url)
        if not parsed.netloc.endswith("cudasvc.com"):
            return None
        # path suele ser /url o /analysis/... pero nos basta con leer query
        qs = urllib.parse.parse_qs(parsed.query)
        if "a" not in qs or not qs["a"]:
            return None
        raw = qs["a"][0]
        decoded = _multi_unquote(raw)
        # Barracuda a veces deja espacios o entidades HTML
        decoded = decoded.strip()
        # Si no trae esquema, agregamos http
        if decoded and "://" not in decoded:
            decoded = "http://" + decoded
        return decoded
    except Exception:
        return None

def unwrap_url(url: str) -> Optional[str]:
    """
    Detecta si la URL pasada corresponde a un wrapper conocido
    y devuelve la URL real si se puede extraer. Si no, None.
    """
    if not url:
        return None
    # Barracuda
    dest = unwrap_barracuda(url)
    if dest:
        return dest
    # Aquí en el futuro: Proofpoint, Mimecast, Microsoft ATP, etc.
    return None
