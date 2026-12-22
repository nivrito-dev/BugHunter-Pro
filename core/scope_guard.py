"""Scope Guard: only allow authorized, public targets."""
import ipaddress, re, socket
from urllib.parse import urlparse

HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")

class ScopeError(Exception):
    pass

def parse_target(raw):
    raw = raw.strip()
    if "://" in raw:
        p = urlparse(raw)
        if p.scheme not in ("http", "https"):
            raise ScopeError("Only http/https allowed")
        if p.username or p.password:
            raise ScopeError("Credentials in URL are not allowed")
        host, port = p.hostname, p.port
        if port and port not in (80, 443):
            raise ScopeError("Only port 80/443 allowed in Safe Mode")
    else:
        host = raw.split("/")[0].split(":")[0]
    if not host:
        raise ScopeError("Empty target")
    host = host.lower().rstrip(".")
    # Block raw IPs in Safe Mode (prevents private-IP scanning)
    try:
        ipaddress.ip_address(host)
        raise ScopeError("Raw IP targets are blocked in Safe Mode")
    except ValueError:
        pass
    if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
        raise ScopeError("Local/internal host blocked")
    if not HOST_RE.match(host):
        raise ScopeError("Invalid hostname: " + host)
    return host

_DNS_CACHE={}
def check_public_ip(host):
    import time as _t
    _hit=_DNS_CACHE.get(host)
    if _hit and _t.time()-_hit[0]<180: return list(_hit[1])
    """Resolve and block private/loopback/reserved IPs."""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise ScopeError("DNS resolution failed: " + str(e))
    ips = sorted({i[4][0] for i in infos})
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        if not addr.is_global:  # private/loopback/CGNAT/reserved/mapped, all non-public
            raise ScopeError(f"Blocked non-public IP: {ip}")
    _DNS_CACHE[host]=(_t.time(),list(ips))
    return ips

def in_scope(host, allowed):
    """allowed: list like ['example.com', '*.example.com']"""
    for rule in allowed:
        rule = rule.lower().strip()
        if rule.startswith("*."):
            base = rule[2:]
            if host.endswith("." + base):
                return True
        elif host == rule:
            return True
    return False

def validate(raw, allowed=None, resolve=True):
    host = parse_target(raw)
    if allowed and not in_scope(host, allowed):
        raise ScopeError(f"Out of scope: {host}")
    ips = check_public_ip(host) if resolve else []
    return host, ips

def is_subdomain(name, domain):
    name, domain = name.lower().rstrip("."), domain.lower().rstrip(".")
    return name == domain or name.endswith("." + domain)
