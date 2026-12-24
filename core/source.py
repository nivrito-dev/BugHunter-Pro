"""Phase 6: source scan + dependency SBOM + CVE matching (pure)."""
import json, os, re
from core.parsers import secret_scan
SKIP={".git","node_modules","vendor","__pycache__",".venv","venv","dist","build","reports"}
EXT={".py",".js",".ts",".jsx",".tsx",".php",".rb",".java",".go",".cs",".env",".yml",".yaml",".json",".xml",".sh"}
PATTERNS=[
 ("SQL string concatenation","medium",r"(?i)(select|insert|update|delete)\b[^\"'\n]*[\"']\s*\+|execute\s*\([^)]*%|execute\s*\([^)]*\.format\(|f[\"'][^\"']*(select|insert|update|delete)\b"),
 ("Command execution sink","medium",r"os\.system\s*\(|subprocess\.[a-z]+\([^)]*shell\s*=\s*True|child_process\.exec\s*\(|Runtime\.getRuntime\(\)\.exec"),
 ("Dynamic code execution","medium",r"\beval\s*\(|\bexec\s*\(|new Function\s*\("),
 ("Unsafe deserialization","high",r"pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|unserialize\s*\(|ObjectInputStream"),
 ("Weak hash (MD5/SHA1)","low",r"hashlib\.(md5|sha1)\s*\(|createHash\(\s*['\"](md5|sha1)|MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\""),
 ("Weak cipher / ECB","medium",r"DES\.new|getInstance\(\s*\"DES|AES/ECB|createCipheriv\(\s*['\"][^'\"]*ecb|MODE_ECB"),
 ("Insecure randomness","low",r"Math\.random\s*\(|(?<!secrets\.)\brandom\.(random|randint|choice)\s*\("),
 ("DOM XSS sink","medium",r"\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML"),
 ("TLS verification disabled","high",r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)"),
 ("Debug mode enabled","low",r"(?i)\bDEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True"),
]
def scan_text(text, path=""):
    out=[]
    for i,line in enumerate(text.splitlines(),1):
        if line.strip().startswith('("'): continue  # pattern definition, not a sink
        code=re.sub(r'"[^"]*"|'+"'"+r"'[^']*'",'""',line)  # sink names inside strings are not sinks
        for title,sev,pat in PATTERNS:
            hay=line if title.startswith(("SQL","Weak","TLS","Debug","Insecure")) else code
            if re.search(pat,hay):
                out.append((title,sev,path+":"+str(i)+" "+line.strip()[:100]))
    for t,sev,ev in secret_scan(text):
        out.append((t.replace(" in JS"," in source"),sev,path+" "+ev))
    return out
def scan_dir(root, max_files=2000):
    issues=[]; scanned=0
    for dp,dirs,files in os.walk(root):
        dirs[:]=[d for d in dirs if d not in SKIP and not os.path.islink(os.path.join(dp,d))]
        for f in files:
            if os.path.splitext(f)[1].lower() not in EXT and f!=".env": continue
            p=os.path.join(dp,f)
            if os.path.islink(p): continue
            try:
                if os.path.getsize(p)>1_000_000: continue
                text=open(p,encoding="utf-8",errors="ignore").read()
            except Exception: continue
            scanned+=1
            seen={}
            for iss in scan_text(text,os.path.relpath(p,root)):
                seen[iss[0]]=seen.get(iss[0],0)+1
                if seen[iss[0]]<=3:
                    rel=os.path.relpath(p,root)
                    if rel.split(os.sep)[0] in ("tests","test"):
                        iss=(iss[0], "info", iss[2]+" [test file, fixture kina jachai koro]")
                    issues.append(iss)
            if scanned>=max_files: return issues,scanned
    return issues,scanned
def parse_deps(root):
    deps=[]
    rp=os.path.join(root,"requirements.txt")
    if os.path.exists(rp):
        for line in open(rp,errors="ignore"):
            m=re.match(r"\s*([A-Za-z0-9_.\-]+)\s*==\s*([^\s;#]+)",line)
            if m: deps.append({"name":m.group(1).lower(),"version":m.group(2),"ecosystem":"PyPI"})
            else:
                m=re.match(r"\s*([A-Za-z0-9_.\-]+)\s*(?:[<>=!~].*)?$",line)
                if m and line.strip() and not line.strip().startswith("#"):
                    deps.append({"name":m.group(1).lower(),"version":"","ecosystem":"PyPI"})
    pj=os.path.join(root,"package.json")
    if os.path.exists(pj):
        try: data=json.load(open(pj,encoding='utf-8'))
        except Exception: data={}
        for sec in ("dependencies","devDependencies"):
            for n,v in (data.get(sec) or {}).items():
                deps.append({"name":n,"version":str(v).lstrip("^~>=< "),"ecosystem":"npm"})
    gm=os.path.join(root,"go.mod")
    if os.path.exists(gm):
        for line in open(gm,errors="ignore"):
            m=re.match(r"\s*(?:require\s+)?([\w.\-/]+)\s+(v[\w.\-]+)",line)
            if m and "." in m.group(1):
                deps.append({"name":m.group(1),"version":m.group(2),"ecosystem":"Go"})
    seen=set(); out=[]
    for d in deps:
        k=(d["ecosystem"],d["name"],d["version"])
        if k not in seen: seen.add(k); out.append(d)
    return out
def sbom(deps):
    return {"bomFormat":"CycloneDX","specVersion":"1.5","components":[
        {"type":"library","name":d["name"],"version":d["version"],
         "purl":"pkg:"+d["ecosystem"].lower()+"/"+d["name"]+"@"+d["version"]} for d in deps]}
def osv_query(deps):
    return {"queries":[{"package":{"name":d["name"],"ecosystem":d["ecosystem"]},
                         "version":d["version"]} for d in deps if d["version"]]}
def enrich_osv(osv, fetch):
    """fetch(vuln_id)->detail dict; fills aliases/severity from OSV detail API."""
    for res in (osv or {}).get("results",[]):
        for v in (res or {}).get("vulns",[]) or []:
            try: d=fetch(v.get("id","")) or {}
            except Exception: d={}
            if d.get("aliases"): v["aliases"]=d["aliases"]
            if d.get("database_specific"): v["database_specific"]=d["database_specific"]
            if d.get("summary"): v["summary"]=d["summary"]
    return osv
def match_cves(deps, osv):
    """osv: querybatch response (enriched). Deduped by CVE alias, source noted."""
    out=[]; pinned=[d for d in deps if d["version"]]; seen=set()
    sevmap={"CRITICAL":"critical","HIGH":"high","MODERATE":"medium","MEDIUM":"medium","LOW":"low"}
    for d,res in zip(pinned,(osv or {}).get("results",[])):
        for v in (res or {}).get("vulns",[]) or []:
            aliases=v.get("aliases",[]) or []
            cve=[a for a in aliases if a.startswith("CVE-")]
            key=(d["name"],cve[0] if cve else v.get("id",""))
            if key in seen: continue
            seen.add(key)
            sev=sevmap.get(str((v.get("database_specific") or {}).get("severity","")).upper(),"medium")
            out.append(("Known CVE in "+d["name"]+" "+d["version"],sev,
                (cve[0]+" " if cve else "")+v.get("id","")+" "+str(v.get("summary",""))[:80]+" (source: OSV.dev)"))
    return out
