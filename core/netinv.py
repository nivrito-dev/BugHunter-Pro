"""Phase 7: network/cloud inventory (pure classification, no probing here)."""
PORTS={21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",993:"IMAPS",995:"POP3S",1433:"MSSQL",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",5900:"VNC",6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",27017:"MongoDB"}
RISKY={23:"Telnet plaintext",445:"SMB exposed",3389:"RDP exposed",3306:"MySQL exposed",5432:"PostgreSQL exposed",6379:"Redis exposed",27017:"MongoDB exposed",5900:"VNC exposed",21:"FTP plaintext",1433:"MSSQL exposed"}
CLOUD=[(".s3.amazonaws.com","AWS S3"),(".s3-website","AWS S3 website"),(".cloudfront.net","AWS CloudFront"),
 (".azurewebsites.net","Azure App Service"),(".cloudapp.net","Azure"),(".blob.core.windows.net","Azure Blob"),
 (".storage.googleapis.com","GCP Storage"),(".appspot.com","GCP App Engine"),(".firebaseapp.com","Firebase"),
 (".github.io","GitHub Pages"),(".herokuapp.com","Heroku"),(".netlify.app","Netlify"),(".vercel.app","Vercel")]
def port_issues(open_ports):
    out=[]
    for p in sorted(open_ports):
        if p in RISKY: out.append(("Risky port open: "+str(p)+" "+PORTS.get(p,""),"high",RISKY[p]))
        else: out.append(("Open port "+str(p)+" "+PORTS.get(p,""),"info",str(p)+"/tcp open, confirm intended"))
    return out
def cloud_issues(cnames, nxdomain=()):
    """cnames: {host: target}; nxdomain: hosts whose target does not resolve."""
    out=[]
    for host,target in (cnames or {}).items():
        t=str(target).lower().rstrip(".")
        for suffix,name in CLOUD:
            if t.endswith(suffix) or suffix.strip(".") in t:
                if host in nxdomain:
                    out.append(("Dangling cloud CNAME (takeover risk): "+host,"high",host+" -> "+t+" ("+name+"), target NXDOMAIN"))
                else:
                    out.append(("Cloud-hosted: "+host,"info",host+" -> "+t+" ("+name+")"))
                break
    return out
def tls_issues(versions):
    out=[]
    for v in ("TLSv1","TLSv1.1"):
        if v in (versions or {}): out.append(("Old TLS accepted: "+v,"medium",v+" cipher "+str(versions[v])))
    if versions and "TLSv1.3" not in versions:
        out.append(("TLS 1.3 not offered","low","accepted: "+", ".join(sorted(versions))))
    return out
def authorize_infra(ip,env=None):
    """Independent infra authorization: BH_INFRA=1 AND BH_INFRA_SCOPE
    (comma IP/CIDR list) containing the resolved IP. BH_ACTIVE/--yes
    never substitute. Domain ownership does not imply IP ownership."""
    import os,ipaddress
    env=os.environ if env is None else env
    if env.get("BH_INFRA")!="1": return False,"--net: explicit BH_INFRA=1 infrastructure authorization lagbe (BH_ACTIVE/--yes diye hobe na)"
    scope=(env.get("BH_INFRA_SCOPE") or "").strip()
    if not scope: return False,"--net: BH_INFRA_SCOPE=IP-or-CIDR lagbe (exact authorized infra scope; DNS IP auto-authorized na)"
    try: addr=ipaddress.ip_address(ip)
    except Exception: return False,"--net: resolved IP invalid (fail closed)"
    for part in scope.split(","):
        part=part.strip()
        if not part: continue
        try:
            if addr in ipaddress.ip_network(part,strict=False): return True,"infra authorized: "+ip+" in "+part
        except Exception: return False,"--net: BH_INFRA_SCOPE malformed: "+part+" (fail closed)"
    return False,"--net: resolved IP "+ip+" authorized infra scope-e nai (shared/CDN IP hote pare, scan hobe na)"
