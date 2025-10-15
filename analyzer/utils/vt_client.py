import requests
import os

VT_API_KEY = os.getenv("VT_API_KEY")
VT_BASE = os.getenv("VT_BASE")

HEADERS = {"x-apikey": VT_API_KEY} if VT_API_KEY else {}

def _vt_get(url):
    headers = {"x-apikey": VT_API_KEY, "accept": "application/json"}
    r = requests.get(url, headers=headers, timeout=10)
    if r.status_code == 200:
        return r.json()
    return {"error": f"VT status {r.status_code}", "status_code": r.status_code}


def _safe_get(d, *path, default=None):
    for p in path:
        if not isinstance(d, dict):
            return default
        d = d.get(p)
    return d if d is not None else default

def vt_check_ip(ip: str) -> dict:
    """
    Consulta VirusTotal para una IP y devuelve un dict resumido + detalles.

    Estructura devuelta:
    {
      "malicious": int,
      "suspicious": int,
      "harmless": int,
      "undetected": int,
      "timeout": int,
      "as_owner": str|None,
      "asn": int|None,
      "network": str|None,
      "crowdsourced": [
         {"title": str, "severity": str|None, "source": str|None, "details": str|None},
         ...
      ],
      "flaggers": { vendor: result_string, ... }   # engines que marcaron malicious/suspicious
    }
    En caso de error HTTP: {"error": "..."}.
    """
    if not VT_API_KEY:
        return {"error": "VT_API_KEY no configurada"}

    url = f"{VT_BASE}/ip_addresses/{ip}"
    try:
        r = requests.get(url, headers=HEADERS, timeout=30)
    except Exception as e:
        return {"error": f"request error: {e}"}

    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code}: {r.text[:200]}"}

    try:
        data = r.json()
    except Exception as e:
        return {"error": f"JSON parse error: {e}"}

    attr = _safe_get(data, "data", "attributes", default={}) or {}

    stats = attr.get("last_analysis_stats", {}) or {}
    # normalizar conteos
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    timeout    = stats.get("timeout", 0)

    as_owner = attr.get("as_owner")
    asn      = attr.get("asn")
    network  = attr.get("network")

    # crowdsourced_context: lista
    crowd_raw = attr.get("crowdsourced_context") or []
    crowdsourced = []
    for ctx in crowd_raw[:5]:  # limitar
        crowdsourced.append({
            "title": ctx.get("title"),
            "severity": ctx.get("severity"),
            "source": ctx.get("source"),
            # cortar detalles largos; puedes ajustar
            "details": (ctx.get("details") or "")[:300]
        })

    # motores que marcaron malicious/suspicious
    flaggers = {}
    lar = attr.get("last_analysis_results") or {}
    for vendor, vinfo in lar.items():
        cat = (vinfo.get("category") or "").lower()
        if cat in ("malicious", "suspicious"):
            flaggers[vendor] = vinfo.get("result") or cat

    return {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "timeout": timeout,
        "as_owner": as_owner,
        "asn": asn,
        "network": network,
        "crowdsourced": crowdsourced,
        "flaggers": flaggers,
    }

def vt_check_domain(domain):
    """
    Devuelve un dict con claves:
      {
        'malicious': int,
        'suspicious': int,
        'harmless': int,
        'undetected': int,
        'timeout': int,
        'categories': { vendor: label, ... },
        'popularity_ranks': { vendor: {rank, timestamp}, ... }  # opcional
      }
    """
    if not domain:
        return {"error": "No domain provided"}
    data = _vt_get(f"https://www.virustotal.com/api/v3/domains/{domain}")
    if "error" in data:
        return data

    try:
        attrs = data["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
        cats = attrs.get("categories", {}) or {}
        ranks = attrs.get("popularity_ranks", {}) or {}
        # aplanamos stats al nivel superior + añadimos extras
        result = {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "timeout": stats.get("timeout", 0),
            "categories": cats,
            "popularity_ranks": ranks,
        }
        return result
    except Exception:
        return {"error": "Unexpected VT domain response"}