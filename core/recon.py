"""Phase 3: DNS/ASN asset inventory via DoH (fetch injected, testable)."""
import ipaddress, json, os
TYPES = ["A","AAAA","CNAME","MX","NS","TXT","CAA"]
SRV_NAMES = ["_sip._tcp","_xmpp-client._tcp","_submission._tcp"]

def parse_doh(data, rtype):
    out=[]
    for a in (data or {}).get("Answer",[]):
        v=str(a.get("data","")).strip().strip('"')
        if v: out.append(v)
    return sorted(set(out))

def asn_query_name(ip):
    a=ipaddress.ip_address(ip)
    if a.version!=4: return None
    return ".".join(reversed(ip.split(".")))+".origin.asn.cymru.com"

def parse_asn(txt):
    # "13335 | 1.1.1.0/24 | US | arin | 2010-07-14"
    p=[x.strip() for x in txt.split("|")]
    if len(p)<3 or not p[0].isdigit(): return None
    return {"asn":"AS"+p[0],"prefix":p[1],"country":p[2]}

def inventory(domain, fetch):
    """fetch(name,rtype)->doh json dict or None"""
    inv={"domain":domain,"records":{},"srv":{},"asn":{}}
    from concurrent.futures import ThreadPoolExecutor
    def _job(job):
        name,t=job
        try: return job,parse_doh(fetch(name,t),t)
        except Exception: return job,[]
    jobs=[(domain,t) for t in TYPES]+[(s+"."+domain,"SRV") for s in SRV_NAMES]
    with ThreadPoolExecutor(max_workers=8) as ex:
        for (name,t),vals in ex.map(_job,jobs):
            if name==domain: inv["records"][t]=vals
            elif vals: inv["srv"][name[:-(len(domain)+1)]]=vals
    for ip in inv["records"].get("A",[]):
        q=asn_query_name(ip)
        if not q: continue
        try:
            for txt in parse_doh(fetch(q,"TXT"),"TXT"):
                a=parse_asn(txt)
                if a: inv["asn"][ip]=a
        except Exception: pass
    return inv

def assets(inv):
    s=set()
    for t,vals in inv.get("records",{}).items():
        for v in vals: s.add(t+" "+v)
    for k,vals in inv.get("srv",{}).items():
        for v in vals: s.add("SRV "+k+" "+v)
    for ip,a in inv.get("asn",{}).items(): s.add("ASN "+ip+" "+a["asn"])
    return s

def compare(old,new):
    o,n=assets(old or {}),assets(new or {})
    return {"added":sorted(n-o),"removed":sorted(o-n)}

def save_history(inv, folder="reports"):
    os.makedirs(folder,exist_ok=True)
    path=os.path.join(folder,"assets_"+inv["domain"]+".json")
    old=None
    if os.path.exists(path):
        try: old=json.load(open(path,encoding='utf-8'))
        except Exception: old=None
    diff=compare(old,inv) if old else {"added":[],"removed":[]}
    json.dump(inv,open(path,"w",encoding='utf-8'),indent=1)
    return path,diff
