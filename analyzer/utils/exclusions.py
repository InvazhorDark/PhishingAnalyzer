from ipaddress import ip_address, ip_network
from ..models import Exclusion, IndicatorType

def _normalize(val: str) -> str:
    return (val or "").strip().lower()

def load_active_exclusions():
    """
    Devuelve tres estructuras:
    - ip_exact: { '1.2.3.4': Exclusion }
    - domain_exact: { 'example.com': Exclusion }
    - domain_wildcards: [ ('*.cudasvc.com', Exclusion) ]  # match por sufijo
    - cidr_networks: [ (ip_network('1.2.3.0/24'), Exclusion) ]
    """
    ip_exact = {}
    domain_exact = {}
    domain_wildcards = []
    cidr_networks = []

    for ex in Exclusion.objects.filter(active=True):
        v = _normalize(ex.value)
        if ex.indicator_type == IndicatorType.IP:
            ip_exact[v] = ex
        elif ex.indicator_type == IndicatorType.DOMAIN:
            if v.startswith("*."):
                domain_wildcards.append((v[2:], ex))  # store suffix sin '*.'
            else:
                domain_exact[v] = ex
        elif ex.indicator_type == IndicatorType.CIDR:
            try:
                cidr_networks.append((ip_network(v, strict=False), ex))
            except ValueError:
                continue

    return {
        "ip_exact": ip_exact,
        "domain_exact": domain_exact,
        "domain_wildcards": domain_wildcards,
        "cidr_networks": cidr_networks,
    }

def check_ip_excluded(ip_str: str, exclusions=None):
    if exclusions is None:
        exclusions = load_active_exclusions()
    norm = _normalize(ip_str)

    # exact match
    ex = exclusions["ip_exact"].get(norm)
    if ex:
        return True, ex

    # cidr match
    try:
        ip_obj = ip_address(norm)
        for net, ex in exclusions["cidr_networks"]:
            if ip_obj in net:
                return True, ex
    except ValueError:
        pass

    return False, None

def check_domain_excluded(domain: str, exclusions=None):
    if exclusions is None:
        exclusions = load_active_exclusions()
    norm = _normalize(domain)

    # exact match
    ex = exclusions["domain_exact"].get(norm)
    if ex:
        return True, ex

    # wildcard suffix
    for suffix, ex in exclusions["domain_wildcards"]:
        if norm.endswith(suffix):
            return True, ex

    return False, None
