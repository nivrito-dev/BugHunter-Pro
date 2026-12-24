import ssl, socket

def proto_issues(proto):
    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
        return [("Weak TLS protocol negotiated", "high", proto)]
    return []

def host_matches(cert, domain):
    sans = [v.lower() for k, v in cert.get("subjectAltName", []) if k == "DNS"]
    d = domain.lower()
    for s in sans:
        if s == d: return True
        if s.startswith("*.") and d.endswith(s[1:]) and d.count(".") == s.count("."):
            return True
    return False

def cert_issues(cert, domain):
    issues = []
    if not host_matches(cert, domain):
        issues.append(("TLS certificate hostname mismatch", "high", domain))
    subj = dict(x[0] for x in cert.get("subject", []))
    iss = dict(x[0] for x in cert.get("issuer", []))
    if subj and subj == iss:
        issues.append(("Self-signed TLS certificate", "medium", subj.get("commonName", "")))
    return issues

def probe_versions(domain, timeout=5, ip=None):
    if ip is None:
        from core.scope_guard import check_public_ip
        ip = check_public_ip(domain)[0]
    out = {}
    for name, ver in [("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                      ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]:
        try:
            from core.http_client import SafeClient; SafeClient.throttle(domain)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver; ctx.maximum_version = ver
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            with socket.create_connection((ip, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ss:
                    out[name] = ss.cipher()[0] if ss.version()==name else None
                    if out[name] is None: del out[name]
        except Exception:
            pass
    return out
