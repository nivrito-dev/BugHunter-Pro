from core.scope_guard import is_subdomain
import sys,requests,socket,dns.resolver,os,shutil,ssl,subprocess
from core.capture import install as _cap_install; _cap_install()
from datetime import datetime,timezone
dns.resolver.default_resolver=dns.resolver.Resolver(configure=False)
dns.resolver.default_resolver.nameservers=["8.8.8.8","1.1.1.1"]
R="\033[91m";G="\033[92m";Y="\033[93m";C="\033[96m";P="\033[95m";W="\033[97m";X="\033[0m"
def cen(t,col=""):
 t="".join(c for c in str(t) if c>=" " and c!="\x7f")
 w=shutil.get_terminal_size().columns
 print(col+t.center(w)+X)
def menu():
 items=[
  ("01","Network & IP",W),("02","DNSSEC Check",W),
  ("03","Subdomain Finder",W),("04","Security Headers",W),
  ("05","Server Sector",C),("06","Database Sector",C),
  ("07","Broken Sector",C),("08","App / API Sector",C),
  ("09","Basic Full Scan",G),("10","Report Dekho",W),
  ("11","About",W),("12","SSL Checker",W),("13","Robots/Sitemap",W),("14","Cookie Checker",W),("15","CORS Checker",W),("16","HTTP Methods",W),("17","Sensitive Files",W),("18","Email Security",W),("19","Host Header Inj.",W),("20","Cache Security",W),("21","Open Redirect",W),("22","HTTPS Redirect",W),("23","Directory Listing",W),("24","Robots Secrets",W),("25","Port Scan",W),("26","JS Secrets",W),("27","Takeover",W),("28","Recovery",W),("29","DeepProbe",W),("30","CMS",W),("31","Resume",Y),("32","Performance",C),("33","SQL Injection",W),("34","XSS Scanner",W),("35","CSRF Check",W),("36","SSRF Check",W),("37","IDOR/BOLA",W),("38","Auth Test",W),("39","Session Mgmt",W),("40","JWT/OAuth",W),("41","Reset & 2FA",W),("42","Rate Limiting",W),("43","File Upload",W),("44","CmdInj/SSTI",W),("45","XXE Check",W),("46","Traversal/LFI",W),("47","Clickjacking",W),("48","CRLF Inject",W),("49","Mass Assign",W),("50","GraphQL",W),("51","WebSocket",W),("52","CVE/Library",W),("53","WAF Detect",W),("54","Info Disclosure",W),("55","Business Logic",W),("56","Git/Backup Leak",W),("57","Param Discovery",W),("58","Cache Poison",W),("59","Deserialization",W),("60","Advanced Full Scan",G),("61","Premium Full Scan",G),("00","Exit",R)]
 w=shutil.get_terminal_size().columns
 bw=min(w-2,78); pad=" "*max(0,(w-bw)//2); inner=bw-2; half=inner//2
 print(pad+C+"╔"+"═"*(bw-2)+"╗"+X)
 print(pad+C+"║"+X+G+"  BugHunter-Pro v9.0.1 - SELECT SECTOR".center(inner)+X+C+"║"+X)
 print(pad+C+"╠"+"═"*(bw-2)+"╣"+X)
 def cell(item,width):
  if not item: return " "*width
  n,t,col=item
  return col+(" ["+n+"] "+t)[:width].ljust(width)+X
 for i in range(0,len(items),2):
  left=cell(items[i],half)
  right=cell(items[i+1] if i+1<len(items) else None,inner-half)
  print(pad+C+"║"+X+left+right+C+"║"+X)
 print(pad+C+"╚"+"═"*(bw-2)+"╝"+X)
def banner():
 print("\033[2J\033[H",end="")
 cen("██████╗ ██╗   ██╗ ██████╗",R)
 cen("██╔══██╗██║   ██║██╔════╝",R)
 cen("██████╔╝██║   ██║██║  ███╗",Y)
 cen("██╔══██╗██║   ██║██║   ██║",Y)
 cen("██████╔╝╚██████╔╝╚██████╔╝",G)
 cen("╚═════╝  ╚═════╝  ╚═════╝",G)
 cen("HUNTER-PRO v9.0.1",C)
 cen("--------------------------------",C)
 cen("Github: github.com/nivrito-dev",G)
 cen("Made For Bug Bounty",P)
 cen("--------------------------------",C)
 menu()
 cen("--------------------------------",C)
 try:
  from core.session import list_incomplete as _li
  for _x in _li(): cen("!! OSOMMPURNO scan: "+_x["target"]+" sector "+str(_x["sector"])+" ("+str(_x.get("started",""))[:16]+") - 31 Resume diye chalao",R)
 except Exception: pass
def sector(n,t): cen(f"==== [ {n} ] {t} ====",P)

def ask_mode():
 cen("1. Shudhu porikkhar report",W)
 cen("2. Porikkhar report o somadhan",G)
 cen("0. Back",W)
 try: a=input(Y+"[~] Mode (1/2/0, Enter=2): "+X).strip()
 except (EOFError,KeyboardInterrupt): return None
 if a=="0": return None
 from core.report import set_mode
 return set_mode("report" if a=="1" else "solution")
def run_wrapped(code,func,d,mode):
 import time as _t
 from core.session import start as _st, finish as _fi, record_perf as _rp
 _st(d,code,mode); _t0=_t.time()
 try:
  func(d)
 except KeyboardInterrupt:
  _rp(d,code,_t.time()-_t0,False)
  cen("Theme gelo! Osommpurno hishebe mark roilo. Menu 31 Resume diye abar chalao",R); return False
 except Exception as e:
  _rp(d,code,_t.time()-_t0,False); cen("Error: "+str(e)[:100]+" (osommpurno mark roilo, 31 Resume)",R); return False
 _fi(d,code); _rp(d,code,_t.time()-_t0,True)
 cen("Somoy laglo: "+str(round(_t.time()-_t0,1))+"s",C); return True
def resume_menu():
 from core.session import list_incomplete, cancel
 items=list_incomplete()
 if not items: cen("Osommpurno kono scan nai, sob complete",G); return
 for i,x in enumerate(items,1):
  cen(str(i)+". "+x["target"]+" sector "+str(x["sector"])+" mode="+x.get("mode","solution")+" shuru="+str(x.get("started",""))[:16]+((" done="+str(x["done"])) if x["kind"]=="full" else ""),Y)
 cen("0. Back",W)
 try: a=input(Y+"[~] Konta resume? Number dao, batill korte number er pore x (jemon 1x): "+X).strip().lower()
 except (EOFError,KeyboardInterrupt): return
 if not a or a=="0": return
 batill=a.endswith("x"); a=a.rstrip("x")
 if not a.isdigit() or not (1<=int(a)<=len(items)): cen("Bhull number",R); return
 x=items[int(a)-1]
 if not batill and input(Y+"[~] Resume target: "+str(x["target"])+" - authorized to? (y/n): "+X).strip().lower()!="y": cen("Batill",R); return
 if batill: cancel(x["path"]); cen("Batill hoise, osommpurno mark muche gese",Y); return
 from core.report import set_mode; mode=set_mode(x.get("mode","solution"))
 globals()["_YES"]=True
 if x["kind"]=="full":
  SECTORS[str(x["sector"]).zfill(2)](x["target"]) if str(x["sector"]).zfill(2) in ("60","61") else combined(x["target"],BASIC)
 else:
  code=str(x["sector"]).zfill(2)
  if code in SECTORS: run_wrapped(code,SECTORS[code],x["target"],mode)
  else: cen("Ei sector resume kora jay na: "+code,R)
def perf_menu():
 from core.session import perf_summary
 p=perf_summary()
 if not p: cen("Performance data nai, age scan chalao",Y); return
 cen("Mot run: "+str(p["total_runs"])+" | Success rate: "+str(p["success_rate"])+"%",C)
 cen("Sobcheye dhir sector: "+p["slowest"]["sector"]+" (gor "+str(p["slowest"]["avg"])+"s)",Y)
 for r in p["rows"]:
  trend=""
  if r["prev_avg"]:
   d=round(r["last"]-r["prev_avg"],2)
   trend=" | ager gor theke "+(("+"+str(d)+"s DHIR") if d>0 else (str(d)+"s druto"))
  cen("Sector "+r["sector"]+": run "+str(r["runs"])+", gor "+str(r["avg"])+"s, shesh "+str(r["last"])+"s, error "+str(r["errors"])+trend,W)
def dom(raw=None):
    from core.scope_guard import validate, ScopeError
    while True:
        raw = raw or input(Y+"Target Domain: "+X).strip()
        if not raw: continue
        try:
            host, ips = validate(raw)
        except ScopeError as e:
            cen("[-] BLOCKED: "+str(e), R); continue
        cen("[+] Scope OK: "+host+" -> "+",".join(ips), G)
        if not globals().get("_YES") and input(Y+"Authorized target? (y/n): "+X).strip().lower() != "y":
            cen("[-] Cancelled", R); continue
        try:
            from core.http_client import canonical_twin
            from core.http_client import SafeClient as _SC2; _r=_SC2(host,delay=0,timeout=8).head("https://"+host)
            _c=canonical_twin(host,_r.headers.get("Location",""))
            if _c!=host: cen("[*] Canonical host: "+host+" -> "+_c+" (scan ekhanei hobe)",Y); host=_c
        except Exception: pass
        return host
_HOME_CACHE={}
def req_get(url, **kw):
 # READ-ONLY GUARANTEE: only GET, never writes/changes target data
 assert url.startswith(("http://","https://")), "blocked non-http url"
 assert "data" not in kw and "json" not in kw and "files" not in kw, "blocked write payload"
 kw.setdefault("timeout", 8)
 kw.setdefault("headers", {"User-Agent":"BugHunter-Pro"})
 last = None
 from urllib.parse import urlparse as _up0
 _is_ext=(_up0(url).hostname or "") in ("dns.google","crt.sh","api.certspotter.com","api.hackertarget.com","cloudflare-dns.com")
 if _is_ext: kw["timeout"]=min(kw.get("timeout",8),12)
 for attempt in range(1 if _is_ext else 3):
  try:
   from urllib.parse import urlparse as _up
   _h=_up(url).hostname or ""
   from core.http_client import SafeClient as _SC
   _ext=_h in ("dns.google","crt.sh","api.certspotter.com","api.hackertarget.com","cloudflare-dns.com")
   import os as _os
   if _ext and _os.environ.get("BH_NO_EXTERNAL")=="1": raise RuntimeError("external blocked: "+_h)
   if _ext and not globals().get("_EXT_NOTED"):
    globals()["_EXT_NOTED"]=1; cen("[*] Note: client domain third-party site e jabe (crt.sh, dns.google, certspotter, hackertarget, cloudflare-dns). Bondho: BH_NO_EXTERNAL=1",Y)
   _hk=None
   import re as _re2, time as _tm
   if not _ext and _re2.fullmatch(r"https://[^/]+/?",url) and not any(k.lower() in ("cookie","authorization") for k in kw.get("headers",{})):
    _hk=url.rstrip("/")
    _hit=_HOME_CACHE.get(_hk)
    if _hit and _tm.time()-_hit[0]<90: return _hit[1]
   r = _SC(_h,delay=0 if _ext else 0.2,strict=_ext).get(url, **kw)
   if _hk and r.status_code==200: _HOME_CACHE[_hk]=(_tm.time(),r)
   delay=retry_delay(r.status_code,r.headers,attempt)
   if delay is not None:
    cen("[*] Server "+str(r.status_code)+", "+str(delay)+"s wait...", Y)
    import time; time.sleep(delay); continue
   return r
  except Exception as e:
   last = e
   if type(e).__name__ in ("ScopeError","AssertionError") or "external blocked" in str(e): raise
   import time; time.sleep(1*(attempt+1))
 raise last
def baseline_404(d):
 try:
  r=req_get("https://"+d+"/bh-pro-nonexistent-xyz123",timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
  return r.status_code, len(r.text), r.text[:6000]
 except Exception:
  return 0, 0, ""
def _norm(t):
 import re
 return re.sub(r"\s+", " ", re.sub(r"[0-9a-f]{8,}", "X", t.lower()))[:6000]
def is_soft404(status, body, base):
 if not (base[0]==200 and status==200):
  return False
 if isinstance(body, int):
  return abs(body-base[1])<200
 if len(base) > 2 and base[2]:
  import difflib
  return difflib.SequenceMatcher(None, _norm(body), _norm(base[2])).ratio() > 0.85
 return abs(len(body)-base[1])<200
def s1(d):
 sector("01","NETWORK")
 try:
  from core.scope_guard import check_public_ip; ip=check_public_ip(d)[0];cen("[+] IP: "+ip,G)
  try: cen("[+] Reverse: "+socket.gethostbyaddr(ip)[0],G)
  except: cen("[-] Reverse nai",Y)
 except: cen("[-] IP nai",R)
 try:
  r=req_get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
  waf=waf_fingerprint(r.headers,r.text)
  cen("[+] WAF/CDN: "+", ".join(n+" ("+e+")" for n,e in waf),G) if waf else cen("[*] WAF/CDN fingerprint pawa jay nai",Y)
 except Exception as e: cen("[-] WAF check fail: "+str(e)[:40],R)
def s2(d):
 sector("02","DNSSEC")
 rep=Report(d)
 try:
  r=req_get("https://dns.google/resolve",params={"name":d,"type":"DNSKEY"},timeout=8)
  data=r.json()
  if data.get("Answer"):
   cen("[+] DNSSEC ON (DNSKEY ache)",G)
   cen("[+] AD flag: "+str(data.get("AD")),G if data.get("AD") else Y)
  else:
   cen("[!] DNSSEC OFF (DNSKEY nai)",R)
   rep.add("DNSSEC not enabled","low","No DNSKEY record via DoH","Enable DNSSEC signing")
 except Exception as e: cen("[-] DNSSEC fail: "+str(e)[:50],R); mark_missing(d,"dnssec")
 j,m=rep.save(); cen("Report: "+m,G)
def s3(d):
 sector("03","SUBDOMAIN")
 rep=Report(d)
 subs=set()
 for attempt in range(2):
  try:
   r=req_get("https://crt.sh/?q=%25."+d+"&output=json",timeout=30,headers={"User-Agent":"Mozilla/5.0 BugHunter-Pro"})
   if r.status_code==200:
    for e in r.json():
     for name in e["name_value"].splitlines():
      name=name.strip().lower().lstrip("*.")
      if is_subdomain(name,d): subs.add(name)
    break
   cen("[*] crt.sh status "+str(r.status_code)+", abar try...",Y)
  except Exception as e:
   cen("[*] Try "+str(attempt+1)+" fail: "+str(e)[:40],Y)
 subs2=set()
 try:
  r2=req_get("https://api.certspotter.com/v1/issuances?domain="+d+"&include_subdomains=true&expand=dns_names",timeout=20,headers={"User-Agent":"BugHunter-Pro"})
  if r2.status_code==200:
   for e in r2.json():
    for name in e.get("dns_names",[]):
     name=name.strip().lower().lstrip("*.")
     if is_subdomain(name,d): subs2.add(name)
 except Exception: pass
 both=subs & subs2
 allsubs=subs | subs2
 brute,wild=brute_subdomains(d)
 cen("[*] Brute-force: wildcard DNS, bad dilam" if wild else "[*] Brute-force e paowa: "+str(len(brute))+" ta",Y)
 allsubs|=set(brute)
 cen("[*] crt.sh: "+str(len(subs))+", certspotter: "+str(len(subs2))+", duitay mileche: "+str(len(both)),Y)
 alive=0
 for s in sorted(allsubs)[:30]:
  try:
   __import__("socket").gethostbyname(s); alive+=1
  except Exception: pass
 cen("[*] DNS resolve hoy: "+str(alive)+"/"+str(min(30,len(allsubs))),Y)
 if allsubs:
  cen("[+] Paoya geche: "+str(len(allsubs))+" ta subdomain",G)
  for s in sorted(allsubs)[:20]: cen("- "+s,C)
  conf="high" if both or alive else "medium"
  rep.add("Subdomains discovered","info",", ".join(sorted(allsubs)[:50])+" | crt.sh="+str(len(subs))+" certspotter="+str(len(subs2))+" both="+str(len(both))+" dns_alive="+str(alive),"Review for takeover / staging exposure",confidence=conf)
 else:
  cen("[-] Subdomain pawa jay nai",R); mark_missing(d,"subdomains")
 try:
  from core.recon import inventory, save_history
  inv=inventory(d, lambda n,t: req_get("https://dns.google/resolve",params={"name":n,"type":t},timeout=8).json())
  path,diff=save_history(inv)
  summ="; ".join(t+"="+",".join(v[:5]) for t,v in inv["records"].items() if v)
  if inv["srv"]: summ+="; SRV="+str(inv["srv"])[:150]
  if inv["asn"]: summ+="; ASN="+", ".join(ip+" "+a["asn"]+" "+a["country"] for ip,a in inv["asn"].items())
  cen("[+] Asset inventory: "+path,G)
  rep.add("Asset inventory (DNS/ASN)","info",summ[:900],"Review unexpected records / new assets",confidence="high")
  if diff["added"] or diff["removed"]:
   cen("[!] Asset change: +"+str(len(diff["added"]))+" -"+str(len(diff["removed"])),Y)
   rep.add("Asset inventory changed","low","added: "+", ".join(diff["added"][:20])+" | removed: "+", ".join(diff["removed"][:20]),"Confirm change intentional",confidence="high")
 except Exception as e: cen("[-] Inventory fail: "+str(e)[:50],R); mark_missing(d,"asset_inventory")
 j,m=rep.save(); cen("Report: "+m,G)
from core.report import Report
from core.parsers import parse_cookie, spf_issues, dmarc_issues, csp_issues, hsts_issues, tls_issues, cors_issues, cookie_issues, dkim_issues, caa_issues, method_issues, secret_scan, takeover_check, fuzz_paths, retry_delay, graphql_issues, jwt_issues
from core.tls import proto_issues, cert_issues, probe_versions
from core.features import waf_fingerprint, brute_subdomains, load_diff, capture_screenshot
from core.http_client import SafeClient
def s4(d):
 sector("04","HEADERS")
 rep=Report(d)
 try:
  r=SafeClient(d).get("https://"+d)
  cen("Status: "+str(r.status_code),W)
  for h in ["Strict-Transport-Security","Content-Security-Policy","X-Frame-Options","X-Content-Type-Options","Referrer-Policy"]:
   cen(("OK " if h in r.headers else "X ")+h,G if h in r.headers else R)
   if h not in r.headers:
    if h=="Content-Security-Policy" and "Content-Security-Policy-Report-Only" in r.headers:
     rep.add("CSP report-only (not enforcing)","low","Content-Security-Policy-Report-Only present, enforcing CSP absent","Switch CSP to enforcing mode after monitoring reports")
    else: rep.add("Missing "+h,"medium","Header absent","Add "+h+" header")
  for t,sev,ev in csp_issues(r.headers.get("Content-Security-Policy","")):
   cen("[!] "+t,Y); rep.add(t,sev,ev,"Tighten CSP")
  for t,sev,ev in hsts_issues(r.headers.get("Strict-Transport-Security","")):
   cen("[!] "+t,Y); rep.add(t,sev,ev,"max-age=31536000; includeSubDomains")
  j,m=rep.save(); cen("Report: "+m,G)
 except Exception as e:
  cen("[-] Site khule na: "+str(e)[:50],R); mark_missing(d,"headers")
  rep.add("Headers check incomplete (network error)","info",str(e)[:120],"Re-run sector 04",confidence="low")
  j,m=rep.save(); cen("Report: "+m,G)
def s5(d):
 sector("05","SERVER")
 rep=Report(d)
 try:
  r=SafeClient(d).get("https://"+d)
  srv=r.headers.get("Server","Hidden")
  powr=r.headers.get("X-Powered-By","Hidden")
  cen("Server: "+srv,Y)
  cen("Powered: "+powr,Y)
  if any(c.isdigit() for c in srv):
   cen("[!] Server version fash hocche",R)
   rep.add("Server version disclosure","low",srv,"Hide server version header")
  if powr!="Hidden":
   cen("[!] X-Powered-By fash hocche",R)
   rep.add("X-Powered-By disclosure","low",powr,"Remove X-Powered-By header")
  if "Index of /" in r.text: cen("[!] Directory Listing ON",R)
  else: cen("[+] Directory Listing OFF",G)
 except Exception as e:
  cen("[-] Error: "+str(e)[:40],R); mark_missing(d,"server")
  rep.add("Server check incomplete (network error)","info",str(e)[:120],"Re-run sector 05",confidence="low")
 j,m=rep.save(); cen("Report: "+m,G)
def s6(d):
 sector("06","DATABASE EXPOSURE")
 rep=Report(d)
 base=baseline_404(d)
 if base[0]==200: cen('[*] Soft-404 site: sob path e 200 dey, sabdhane jachai hobe',Y)
 paths=["/phpmyadmin/","/pma/","/adminer.php","/adminer/","/db.sql","/database.sql","/dump.sql","/backup.sql","/mysql.sql","/.my.cnf","/mongoadmin/","/dbadmin/"]
 for p in paths:
  try:
   r=req_get("https://"+d+p,timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
   if r.status_code==200:
    body=r.text.lower()
    if (any(k in body for k in ("phpmyadmin","adminer","insert into","create table","-- mysql dump")) and not is_soft404(200,r.text,base)):
     cen("[!] "+p+" khola ache!",R)
     rep.add("Database exposure "+p,"critical","200, "+str(len(r.text))+" bytes, dump signature mileche","Remove/block "+p+" immediately")
    else:
     cen("[*] "+p+" -> 200 (soft-404, asol na)" if is_soft404(200,r.text,base) else "[*] "+p+" -> 200 (check koro)",Y)
   elif r.status_code in (401,403):
    cen("[+] "+p+" -> "+str(r.status_code)+" protected",G)
   else:
    cen("[-] "+p+" -> "+str(r.status_code),W)
  except Exception: cen("[-] "+p+" fail",Y)
 j,m=rep.save(); cen("Report: "+m,G)
def s7(d):
 sector("07","BROKEN ACCESS")
 rep=Report(d)
 base=baseline_404(d)
 if base[0]==200: cen('[*] Soft-404 site: sob path e 200 dey, sabdhane jachai hobe',Y)
 paths=["/admin","/admin/","/dashboard","/wp-admin/","/administrator/","/cpanel","/phpmyadmin/","/manager/html"]
 for p in paths:
  try:
   r=req_get("https://"+d+p,timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
   loc=r.headers.get("Location","")
   if r.status_code==200:
    body=r.text.lower()
    if any(k in body for k in ("logout","welcome, admin")) and "login" not in body[:2000] and not is_soft404(200,r.text,base):
     cen("[!] "+p+" login charai khule!",R)
     rep.add("Admin panel accessible without auth "+p,"high","200 with dashboard content","Require authentication")
    else:
     cen("[*] "+p+" -> 200 (soft-404, asol na)" if is_soft404(200,r.text,base) else "[*] "+p+" -> 200 (login page hote pare)",Y)
   elif r.status_code in (301,302,303,307,308):
    cen(("[+] "+p+" -> login redirect (protected): " if any(k in loc.lower() for k in ("login","signin","sign-in","auth")) else "[*] "+p+" -> redirect (jachai koro): ")+loc[:45],G if any(k in loc.lower() for k in ("login","signin","sign-in","auth")) else Y)
   elif r.status_code in (401,403):
    cen("[+] "+p+" -> "+str(r.status_code)+" protected",G)
   else:
    cen("[-] "+p+" -> "+str(r.status_code),W)
  except Exception as e: cen("[-] "+p+" fail",Y)
 j,m=rep.save(); cen("Report: "+m,G)
def s8(d):
 sector("08","APP / API")
 rep=Report(d)
 base=baseline_404(d)
 if base[0]==200: cen('[*] Soft-404 site: sob path e 200 dey, sabdhane jachai hobe',Y)
 paths=["/api","/api/","/api/v1","/api/users","/api/user","/graphql","/swagger.json","/openapi.json","/api/docs","/.well-known/openid-configuration"]
 for p in paths:
  try:
   r=req_get("https://"+d+p,timeout=8,headers={"User-Agent":"BugHunter-Pro","Accept":"application/json"},allow_redirects=False)
   ct=r.headers.get("Content-Type","")
   if r.status_code==200 and base[0]==200 and "json" not in ct and "html" in ct:
    cen("[*] "+p+" -> 200 HTML page (docs hote pare, API na)",Y)
   elif r.status_code==200 and is_soft404(200,r.text,base) and "json" not in ct:
    cen("[*] "+p+" -> 200 (soft-404, asol na)",Y)
   elif r.status_code==200:
    cen("[!] "+p+" -> 200 ("+ct[:30]+")",R if "json" in ct else Y)
    sev="info" if p.startswith("/.well-known") else ("medium" if "json" in ct and p not in ("/swagger.json","/openapi.json") else "low")
    rep.add("API endpoint exposed "+p,sev,"200 "+ct+" "+str(len(r.text))+" bytes","Require auth if data is private")
   elif r.status_code in (401,403):
    cen("[+] "+p+" -> "+str(r.status_code)+" auth lagbe",G)
   else:
    cen("[-] "+p+" -> "+str(r.status_code),W)
  except Exception: cen("[-] "+p+" fail",Y)
 try:
  from core.api import parse_openapi, openapi_issues, oidc_issues
  for sp in ("/openapi.json","/swagger.json","/v3/api-docs","/api/openapi.json","/api/swagger.json","/swagger/v1/swagger.json","/v2/swagger.json","/v2/api-docs"):
   try:
    r=req_get("https://"+d+sp,timeout=8,headers={"Accept":"application/json"},allow_redirects=False)
    inv=parse_openapi(r.json()) if r.status_code==200 else None
   except Exception: inv=None
   if inv:
    cen("[+] OpenAPI "+sp+": "+str(len(inv["endpoints"]))+" endpoint, "+inv["title"],G)
    rep.add("API endpoint inventory","info",sp+" "+inv["version"]+" "+str(len(inv["endpoints"]))+" ops: "+", ".join(e["method"]+" "+e["path"] for e in inv["endpoints"][:30]),"Confirm spec should be public; auth on sensitive ops",confidence="high")
    for t,sev,ev in openapi_issues(inv): cen("[!] "+t,Y); rep.add(t,sev,ev,"Review API auth/transport config")
    break
  r=req_get("https://"+d+"/.well-known/openid-configuration",timeout=8,headers={"Accept":"application/json"},allow_redirects=False)
  if r.status_code==200:
   for t,sev,ev in oidc_issues(r.json()): cen("[!] "+t,Y); rep.add(t,sev,ev,"Harden OIDC configuration")
 except Exception as e: cen("[-] OpenAPI/OIDC fail: "+str(e)[:40],Y)
 try:
  import urllib.parse,re
  q=urllib.parse.quote("{__schema{types{name}}}")
  for gp in ("/graphql","/api/graphql","/v1/graphql"):
   r=req_get("https://"+d+gp+"?query="+q,timeout=8,headers={"Accept":"application/json"})
   for t,sev,ev in graphql_issues(r.text):
    cen("[!] "+t+" "+gp,R); rep.add(t,sev,ev+" at "+gp,"Disable introspection in production")
  r=req_get("https://"+d,timeout=8)
  toks=set(re.findall(r"eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]*",r.text+" "+str(r.headers)+" "+str(r.cookies.get_dict())))
  for tok in toks:
   for t,sev,ev in jwt_issues(tok):
    cen("[!] "+t,Y); rep.add(t,sev,ev,"Fix JWT configuration")
  if not toks: cen("[+] JWT pawa jay nai",G)
 except Exception as e: cen("[-] GraphQL/JWT check fail: "+str(e)[:40],Y)
 j,m=rep.save(); cen("Report: "+m,G)
def s9(d):
 sector("12","SSL CHECKER")
 rep=Report(d)
 try:
  from core.scope_guard import check_public_ip; _ip=check_public_ip(d)[0]
  ctx=ssl.create_default_context()
  with socket.create_connection((_ip,443),timeout=5) as sock:
   with ctx.wrap_socket(sock,server_hostname=d) as ss:
    cert=ss.getpeercert(); proto=ss.version()
  exp=datetime.strptime(cert["notAfter"],"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
  days=(exp-datetime.now(timezone.utc)).days
  issuer=dict(x[0] for x in cert.get("issuer",[])).get("organizationName","?")
  cen("Protocol: "+str(proto),W)
  cen("Issuer: "+issuer,W)
  cen("Expires: "+exp.strftime("%Y-%m-%d")+" ("+str(days)+" din baki)",G if days>30 else R)
  if days<0: rep.add("SSL expired","high",str(days)+" days","Renew certificate now")
  elif days<30: rep.add("SSL expiring soon","medium",str(days)+" days left","Renew certificate")
  for t,sev,ev in proto_issues(proto)+cert_issues(cert,d):
   cen("[!] "+t,Y); rep.add(t,sev,ev,"Fix TLS configuration")
  vers=probe_versions(d,ip=_ip)
  cen("Supported: "+", ".join(vers),W)
  for v in ("TLSv1","TLSv1.1"):
   if v in vers: rep.add("Server supports "+v,"medium",vers[v],"Disable TLS below 1.2")
  j,m=rep.save(); cen("Report: "+m,G)
 except Exception as e: cen("[-] SSL check fail: "+str(e)[:60],R); mark_missing(d,"ssl")
def s13(d):
 sector("13","ROBOTS / SITEMAP CHECKER")
 rep=Report(d)
 for path in ["/robots.txt","/sitemap.xml","/.well-known/security.txt"]:
  try:
   r=req_get("https://"+d+path,timeout=5,headers={"User-Agent":"BugHunter-Pro"})
   if r.status_code==200:
    cen("[+] "+path+" paowa geche ("+str(len(r.text))+" bytes)",G)
    if path=="/robots.txt":
     _dis=[l.strip() for l in r.text.splitlines() if l.lower().startswith("disallow:") and len(l)>10]
     for line in _dis[:10]: cen("    "+line[:60],Y)
     if len(_dis)>10: cen("    ... aro "+str(len(_dis)-10)+" ta disallow path",Y)
     if _dis: rep.add("robots.txt disallow paths ("+str(len(_dis))+")","info","; ".join(_dis[:5]),"Check if sensitive paths are exposed in robots.txt")
   else:
    cen("[-] "+path+" nai ("+str(r.status_code)+")",R)
    if "security" in path:
     rep.add("Missing security.txt","low",path+" not found","Add /.well-known/security.txt")
  except Exception as e: cen("[-] "+path+" fail: "+str(e)[:40],R)
 j,m=rep.save(); cen("Report: "+m,G)
def s14(d):
 sector("14","COOKIE CHECKER")
 rep=Report(d)
 try:
  r=req_get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"})
  raw_list=r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers,"getlist") else []
  raw="\n".join(raw_list)
  if not raw:
   cen("[-] Kono cookie set kore nai",Y)
  else:
   cookies=raw_list
   cen(str(len(cookies))+" ta cookie paowa geche",W)
   for c in cookies:
    pc=parse_cookie(c); name=pc["name"]
    flags=[]
    for flag,sev in [("secure","medium"),("httponly","medium"),("samesite","low")]:
     if pc[flag]: flags.append(flag+"=YES")
     else:
      flags.append(flag+"=NO")
      rep.add("Cookie missing "+flag,sev,name,"Set "+flag+" flag on cookie "+name)
    if pc["samesite"]=="none" and not pc["secure"]:
     rep.add("Cookie SameSite=None without Secure","medium",name,"Add Secure or use Lax")
    for t,sev,ev in cookie_issues(c):
     cen("[!] "+t,Y); rep.add(t,sev,ev,"Fix cookie attributes")
    cen(name[:30]+" -> "+" ".join(flags),G if "NO" not in " ".join(flags) else R)
 except Exception as e: cen("[-] Cookie check fail: "+str(e)[:50],R); mark_missing(d,"cookie")
 j,m=rep.save(); cen("Report: "+m,G)
def s15(d):
 sector("15","CORS CHECKER")
 rep=Report(d)
 evil="https://evil.example.com"
 try:
  r=req_get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro","Origin":evil})
  acao=r.headers.get("Access-Control-Allow-Origin","")
  acac=r.headers.get("Access-Control-Allow-Credentials","")
  cen("Allow-Origin: "+(acao or "(nai)"),W)
  cen("Allow-Credentials: "+(acac or "(nai)"),W)
  if acao==evil:
   cen("[!] Origin reflect hocche!",R)
   sev="high" if acac.lower()=="true" else "medium"
   rep.add("CORS origin reflection",sev,acao+" credentials="+acac,"Whitelist trusted origins only")
  elif acao=="*" and acac.lower()=="true":
   cen("[!] Wildcard + credentials!",R)
   rep.add("CORS wildcard with credentials","high",acao,"Never combine * with credentials")
  elif acao=="*":
   cen("[*] Wildcard CORS (public data hole thik ache)",Y)
   rep.add("CORS wildcard","low",acao,"Restrict if data is sensitive")
  else:
   cen("[+] CORS thik ache",G)
  for origin in ["null","https://evil."+d,"https://"+d+".evil.example.com","http://"+d,"https://evil"+d]:
   try:
    rr=req_get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro","Origin":origin})
    for t,sev,ev in cors_issues(origin,rr.headers.get("Access-Control-Allow-Origin",""),rr.headers.get("Access-Control-Allow-Credentials","")):
     if t=="CORS wildcard": continue
     cen("[!] "+t+" <- "+origin,R); rep.add(t,sev,ev,"Whitelist trusted origins only")
   except Exception: pass
 except Exception as e: cen("[-] CORS check fail: "+str(e)[:50],R); mark_missing(d,"cors")
 j,m=rep.save(); cen("Report: "+m,G)
def s16(d):
 sector("16","HTTP METHODS CHECKER")
 rep=Report(d)
 try:
  r=SafeClient(d).request("OPTIONS","https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"})
  allow=r.headers.get("Allow","")
  cen("OPTIONS Allow: "+(allow or "(header nai)"),W)
  methods=[m.strip().upper() for m in allow.split(",") if m.strip()]
  for m in methods:
   if m in ("TRACE","TRACK"):
    cen("[!] "+m+" enabled!",R)
    rep.add(m+" method enabled","medium",allow,"Disable TRACE/TRACK on server")
   elif m in ("PUT","DELETE","PATCH"):
    cen("[*] "+m+" enabled, auth ache kina check koro",Y)
    rep.add(m+" method enabled","low",allow,"Ensure authentication required")
   else:
    cen("[+] "+m,G)
  if not methods:
   cen("[*] Allow header nai, method list jana gelo na",Y)
  acam=r.headers.get("Access-Control-Allow-Methods","")
  for t,sev,ev in method_issues("",acam):
   if ev not in methods: rep.add(t,sev,"ACAM: "+acam,"Restrict allowed methods")
  cen("[*] TRACE pathano hoy na (Safe Mode); Allow header diyei jachai",Y)
 except Exception as e: cen("[-] Methods check fail: "+str(e)[:50],R); mark_missing(d,"methods")
 j,m=rep.save(); cen("Report: "+m,G)
def s17(d):
 sector("17","SENSITIVE FILES CHECKER")
 rep=Report(d)
 paths=["/.env","/.git/config","/.DS_Store","/wp-config.php.bak","/config.php.bak","/backup.zip","/phpinfo.php","/adminer.php","/.git/HEAD","/.svn/entries","/composer.json","/package.json","/.aws/credentials","/id_rsa","/.env.bak","/database.sql","/dump.sql","/web.config","/.htpasswd","/server-status"]
 try:
  base=req_get("https://"+d+"/bughunter-nonexistent-xyz123",timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
  cen("Baseline (fake path): "+str(base.status_code),W)
  for p in paths:
   try:
    r=req_get("https://"+d+p,timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
    if r.status_code==200 and base.status_code!=200:
     sig={".env":(b"=",),"config":(b"[core]",),"DS_Store":(b"Bud1",),".bak":(b"<?php",b"DB_"),"backup.zip":(b"PK\x03\x04",),"phpinfo":(b"phpinfo()",b"PHP Version"),"adminer":(b"adminer",b"Adminer"),"HEAD":(b"ref:",),"entries":(b"dir",),"composer":(b"require",),"package":(b"dependencies",),"credentials":(b"aws_access",),"id_rsa":(b"PRIVATE KEY",),".sql":(b"CREATE TABLE",b"INSERT INTO"),"web.config":(b"<configuration",),"htpasswd":(b":$apr1$",b":$2y$"),"server-status":(b"Apache Server Status",)}
     key=[k for k in sig if k in p][0]
     body=req_get("https://"+d+p,timeout=8).content[:4000]
     if any(s in body for s in sig[key]) and b"<html" not in body[:200].lower() or key in ("phpinfo","adminer") and any(s in body for s in sig[key]):
      cen("[!] "+p+" KHOLA ACHE! (content verified)",R)
      rep.add("Sensitive file exposed","high",p+" returned 200 with matching content signature","Remove or block access to "+p)
     else:
      cen("[?] "+p+" 200 kintu content mile nai, confirm na, report e newa holo na",Y)
    elif r.status_code in (401,403):
     cen("[*] "+p+" ache kintu blocked ("+str(r.status_code)+")",Y)
    else:
     cen("[+] "+p+" nai ("+str(r.status_code)+")",G)
   except Exception as e: cen("[-] "+p+" fail",R)
 except Exception as e: cen("[-] Sensitive check fail: "+str(e)[:50],R); mark_missing(d,"sensitive")
 j,m=rep.save(); cen("Report: "+m,G)
def s18(d):
 sector("18","EMAIL SECURITY (SPF/DMARC)")
 rep=Report(d)
 def txt_lookup(name):
  r=req_get("https://dns.google/resolve",params={"name":name,"type":"TXT"},timeout=8)
  return [a["data"].strip('"').replace('" "','') for a in r.json().get("Answer",[])]
 try:
  txts=txt_lookup(d)
  if False:
   pass
  si=spf_issues(txts)
  for title,sev,ev in si:
   cen("[!] "+title,R); rep.add(title,sev,ev,"Fix SPF record")
  if not si: cen("[+] SPF thik ache",G)
  di=dmarc_issues(txt_lookup("_dmarc."+d))
  for title,sev,ev in di:
   cen("[!] "+title,Y); rep.add(title,sev,ev,"Fix DMARC record")
  if not di: cen("[+] DMARC thik ache",G)
  dk=[]
  for sel in ("default","google","selector1","selector2","k1","mail","dkim"):
   dk+=txt_lookup(sel+"._domainkey."+d)
  for t,sev,ev in dkim_issues(dk):
   cen("[!] "+t,Y); rep.add(t,sev,ev,"Publish DKIM 2048-bit key")
  if dk: cen("[+] DKIM paowa geche",G)
  r=req_get("https://dns.google/resolve",params={"name":d,"type":"CAA"},timeout=8)
  caa=[a["data"] for a in r.json().get("Answer",[])]
  for t,sev,ev in caa_issues(caa):
   cen("[!] "+t,Y); rep.add(t,sev,ev,"Add CAA issue record")
  if not txt_lookup("_mta-sts."+d):
   rep.add("Missing MTA-STS","info","No _mta-sts TXT","Publish MTA-STS policy")
 except Exception as e: cen("[-] Email check fail: "+str(e)[:50],R); mark_missing(d,"email")
 j,m=rep.save(); cen("Report: "+m,G)
def s19(d):
 sector("19","HOST HEADER INJECTION")
 rep=Report(d)
 evil="evil.example.com"
 try:
  import uuid as _u; r=req_get("https://"+d+"/?bh-host-"+_u.uuid4().hex[:8]+"=1",timeout=8,headers={"User-Agent":"BugHunter-Pro","Host":evil,"Cache-Control":"no-cache"},allow_redirects=False,allow_host=True)
  loc=r.headers.get("Location","")
  cen("[*] Status: "+str(r.status_code),W)
  if evil in loc:
   cen("[!] Redirect e evil host: "+loc[:60],R)
   rep.add("Host header injection in redirect","high","Location: "+loc,"Validate Host header against whitelist")
  elif evil in r.text and r.status_code<400:
   cen("[!] Page body te evil host reflect hoise",R)
   rep.add("Host header reflected in body","medium","evil host in response body","Validate Host header")
  else:
   cen("[+] Host header reflect hoy nai",G)
 except Exception as e: cen("[-] Host check fail: "+str(e)[:50],R); mark_missing(d,"host")
 j,m=rep.save(); cen("Report: "+m,G)
def s20(d):
 sector("20","CACHE SECURITY")
 rep=Report(d)
 try:
  r=req_get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"})
  cc=r.headers.get("Cache-Control","")
  cen("[*] Cache-Control: "+(cc or "header nai"),Y)
  cen("[*] Pragma: "+(r.headers.get("Pragma") or "nai"),Y)
  has_cookie="Set-Cookie" in r.headers
  if has_cookie and "no-store" not in cc.lower() and "private" not in cc.lower():
   cen("[!] Cookie ache kintu cache no-store/private nai",R)
   rep.add("Sensitive response may be cached","medium","Set-Cookie with Cache-Control: "+(cc or "none"),"Add Cache-Control: no-store, private")
  elif not cc:
   cen("[*] Cache-Control nai, browser guess korbe",Y)
   rep.add("Missing Cache-Control","low","No Cache-Control header","Set explicit Cache-Control")
  else:
   cen("[+] Cache setting thik ache",G)
 except Exception as e: cen("[-] Cache check fail: "+str(e)[:50],R); mark_missing(d,"cache")
 j,m=rep.save(); cen("Report: "+m,G)
def s21(d):
 sector("21","OPEN REDIRECT")
 rep=Report(d)
 params=["next","url","redirect","return","returnUrl","goto","dest","continue","target","redir"]
 evil="https://evil.example.com/"
 found=0
 for p in params:
  try:
   r=req_get("https://"+d+"/?"+p+"="+evil,headers={"User-Agent":"BugHunter-Pro"},timeout=8,allow_redirects=False)
   loc=r.headers.get("Location","")
   if __import__("urllib.parse",fromlist=["urlparse"]).urlparse(loc).netloc == "evil.example.com":
    cen("[!] ?"+p+"= diye redirect hoy!",R); found+=1
    rep.add("Open redirect via "+p,"medium","Location: "+loc,"Whitelist relative paths only")
  except Exception: pass
 if not found: cen("[+] Open redirect pawa jay nai",G)
 j,m=rep.save(); cen("Report: "+m,G)
def s22(d):
 sector("22","HTTPS REDIRECT")
 rep=Report(d)
 try:
  r=req_get("http://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
  loc=r.headers.get("Location","")
  cen("[*] HTTP status: "+str(r.status_code),W)
  if r.status_code in (301,302,303,307,308) and loc.startswith("https://"):
   cen("[+] HTTPS e redirect kore: "+loc[:50],G)
   if r.status_code in (302,303,307):
    cen("[*] Temporary redirect, 301/308 hole valo",Y)
    rep.add("HTTP redirect not permanent","low",str(r.status_code)+" to "+loc,"Use 301 or 308")
  elif r.status_code==200:
   cen("[!] HTTP tei page khule, HTTPS force kore na!",R)
   rep.add("No HTTPS redirect","medium","http:// returned 200","Redirect all HTTP to HTTPS")
  else:
   cen("[*] Onno response: "+str(r.status_code)+" "+loc[:40],Y)
 except Exception as e: cen("[-] Redirect check fail: "+str(e)[:50],R); mark_missing(d,"redirect")
 j,m=rep.save(); cen("Report: "+m,G)
def s23(d):
 sector("23","DIRECTORY LISTING")
 rep=Report(d)
 paths=fuzz_paths()
 base=baseline_404(d)
 found=0
 for p in paths:
  try:
   r=req_get("https://"+d+p,headers={"User-Agent":"BugHunter-Pro"},timeout=8)
   if r.status_code==200 and p.endswith((".zip",".tar.gz",".sql",".bak",".old")) and not is_soft404(200,r.text,base):
    cen("[!] Archive/backup khola: "+p,R); found+=1
    rep.add("Backup file exposed "+p,"high","200 at "+p,"Remove backup from web root")
   elif r.status_code==200 and ("Index of" in r.text or "Parent Directory" in r.text):
    cen("[!] Listing khola: "+p,R); found+=1
    rep.add("Directory listing enabled "+p,"medium","Index of page at "+p,"Disable autoindex")
  except Exception: pass
 if not found: cen("[+] Directory listing pawa jay nai",G)
 j,m=rep.save(); cen("Report: "+m,G)
def s24(d):
 sector("24","ROBOTS.TXT ANALYSIS")
 rep=Report(d)
 try:
  r=req_get("https://"+d+"/robots.txt",headers={"User-Agent":"BugHunter-Pro"},timeout=8)
  if r.status_code!=200 or "user-agent" not in r.text.lower():
   cen("[*] robots.txt nai ("+str(r.status_code)+")",Y)
  else:
   cen("[+] robots.txt ache",G)
   keys=["admin","backup","private","config",".git","dashboard","secret","staging","internal",".env"]
   for line in r.text.splitlines():
    low=line.lower()
    if low.startswith("disallow:") and any(k in low for k in keys):
     cen("[!] Sensitive path: "+line.strip()[:60],R)
     rep.add("Sensitive path in robots.txt","low",line.strip(),"Do not rely on robots.txt for secrecy")
    if low.startswith("sitemap:"):
     cen("[*] Sitemap: "+line.strip()[8:70],Y)
 except Exception as e: cen("[-] Robots fail: "+str(e)[:50],R); mark_missing(d,"robots")
 j,m=rep.save(); cen("Report: "+m,G)
def s25(d):
 sector("25","PORT SCAN")
 cen("[*] Note: port scan IP-te hoy, shared hosting hole eki server-er onno site-o eki IP share kore",Y)
 rep=Report(d)
 import socket
 from concurrent.futures import ThreadPoolExecutor
 ports={21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",993:"IMAPS",995:"POP3S",1433:"MSSQL",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",5900:"VNC",6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",27017:"MongoDB"}
 try:
  from core.scope_guard import check_public_ip; ip=check_public_ip(d)[0]
  cen("[*] Target IP: "+ip,W)
 except Exception as e:
  cen("[-] DNS fail: "+str(e)[:40],R); j,m=rep.save(); cen("Report: "+m,G); return
 def check(p):
  s=socket.socket(); s.settimeout(2)
  try:
   return p, s.connect_ex((ip,p))==0
  except Exception:
   return p, False
  finally:
   s.close()
 risky={23:"Telnet plaintext",445:"SMB exposed",3389:"RDP exposed",3306:"MySQL exposed",5432:"PostgreSQL exposed",6379:"Redis exposed",27017:"MongoDB exposed",5900:"VNC exposed"}
 import time as _t
 for p,open_ in [(p,(_t.sleep(0.2),check(p))[1]) for p in sorted(ports)]:
   if open_:
    cen("[+] "+str(p)+"/tcp OPEN ("+ports[p]+")",R if p in risky else G)
    if p in risky:
     rep.add("Risky port open: "+str(p)+" "+ports[p],"high",risky[p],"Firewall port "+str(p)+" or restrict by IP")
    else:
     rep.add("Open port "+str(p)+" "+ports[p],"info",str(p)+"/tcp open","Confirm this service is intended")
   else:
    cen("[-] "+str(p)+"/tcp closed ("+ports[p]+")",W)
 j,m=rep.save(); cen("Report: "+m,G)
def s26(d):
 sector("26","JS SECRET SCANNER")
 rep=Report(d)
 import re
 from urllib.parse import urljoin
 try:
  r=req_get("https://"+d)
  scripts=re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', r.text)
  links=re.findall(r'<link[^>]+href=["\']([^"\']+\.js[^"\']*)["\']', r.text)
  urls=[urljoin("https://"+d+"/", s) for s in scripts+links]
  from urllib.parse import urlparse as _up2
  _twin=d[4:] if d.startswith("www.") else "www."+d
  _all=list(dict.fromkeys(urls)); urls=[u for u in _all if _up2(u).hostname in (d,_twin)][:15]
  if len(_all)>len(urls): cen("[*] "+str(len(_all)-len(urls))+" ta bahirer JS skip (scope er baire)",Y)
  cen("[*] "+str(len(urls))+" ta JS file + inline scan hobe",W)
  found=0
  for u in urls+["inline"]:
   try:
    js=r.text if u=="inline" else req_get(u).text
    for title,sev,masked in secret_scan(js):
     cen("[!] "+title+": "+masked+" ("+u.split("/")[-1][:30]+")",R)
     rep.add(title,sev,masked+" in "+u,"Rotate the secret and move it server-side")
     found+=1
   except Exception:
    cen("[-] JS load fail: "+u.split("/")[-1][:30],Y)
  if not found:
   cen("[+] Kono secret pawa jay nai",G)
 except Exception as e:
  cen("[-] JS scan fail: "+str(e)[:50],R); mark_missing(d,"js")
 j,m=rep.save(); cen("Report: "+m,G)
def s27(d):
 sector("27","SUBDOMAIN TAKEOVER")
 rep=Report(d)
 subs=set()
 try:
  r=req_get("https://crt.sh/?q=%25."+d+"&output=json",timeout=30,headers={"User-Agent":"Mozilla/5.0 BugHunter-Pro"})
  if r.status_code==200:
   for e in r.json():
    for name in e["name_value"].splitlines():
     name=name.strip().lower().lstrip("*.")
     if is_subdomain(name,d) and name!=d: subs.add(name)
 except Exception as e:
  cen("[-] crt.sh fail: "+str(e)[:40],R)
 if not subs:
  cen("[!] crt.sh theke data ashe nai, common list diye check hobe",Y); mark_missing(d,"takeover")
  subs={p+"."+d for p in ["www","blog","dev","staging","api","mail","shop","app","cdn","docs","support","test","beta","admin","portal","help","status","assets","img","static"]}
 subs=sorted(subs)[:30]
 cen("[*] "+str(len(subs))+" ta subdomain check hobe",W)
 found=0
 for sub in subs:
  try:
   chain=[]; cur=sub
   for _ in range(5):
    q=req_get("https://dns.google/resolve?name="+cur+"&type=CNAME",timeout=10)
    ans=[a["data"].rstrip(".").lower() for a in q.json().get("Answer",[]) if a.get("type")==5]
    if not ans or ans[0] in chain: break
    chain.append(ans[0]); cur=ans[0]
   if chain:
    cen("[*] "+sub+" -> "+" -> ".join(chain),W)
    try: body=req_get("http://"+sub,timeout=8).text
    except Exception: body=""
    svc=takeover_check(chain,body)
    if svc:
     cen("[!] TAKEOVER somvob: "+sub+" ("+svc+")",R)
     rep.add("Subdomain takeover: "+sub,"critical","CNAME chain "+" -> ".join(chain)+" unclaimed "+svc,"Claim the service or remove DNS record")
     found+=1
    else:
     cen("[+] "+sub+" claimed ache",G)
  except Exception:
   pass
 if not found:
  cen("[+] Takeover pawa jay nai",G)
 j,m=rep.save(); cen("Report: "+m,G)
def mark_missing(d,kind):
 import json,os
 os.makedirs("reports",exist_ok=True)
 f="reports/missing_"+d+".json"
 cur=[]
 try: cur=json.load(open(f))
 except Exception: pass
 if kind not in cur: cur.append(kind)
 json.dump(cur,open(f,"w"))
def s28(d):
 import json,os
 sector("28","MISSING RECOVERY")
 rep=Report(d)
 f="reports/missing_"+d+".json"
 try: missing=json.load(open(f))
 except Exception: missing=[]
 if not missing:
  cen("[+] Kono missing nai, ager sector gula sob data peyeche",G)
  cen("[*] Age Full Scan chalale missing gula ekhane asbe",W)
  j,m=rep.save(); cen("Report: "+m,G); return
 cen("[*] "+str(len(missing))+" ta missing: "+", ".join(missing),W)
 recovered=[]
 for kind in missing:
  cen("[*] Recovery: "+kind+" (vinno pontha)",W)
  try:
   if kind in ("subdomains","takeover"):
    subs=set()
    r=req_get("https://api.certspotter.com/v1/issuances?domain="+d+"&include_subdomains=true&expand=dns_names",timeout=20)
    if r.status_code==200:
     for e in r.json():
      for n in e.get("dns_names",[]):
       n=n.strip().lower().lstrip("*.")
       if is_subdomain(n,d): subs.add(n)
    try:
     r=req_get("https://api.hackertarget.com/hostsearch/?q="+d,timeout=20)
     if r.status_code==200 and "," in r.text:
      subs|={l.split(",")[0] for l in r.text.splitlines() if is_subdomain(l.split(",")[0],d)}
    except Exception:
     pass
    if subs:
     cen("[+] "+str(len(subs))+" ta subdomain uddhar holo",G)
     rep.add("Recovered subdomains","info",", ".join(sorted(subs)[:50]),"Via certspotter/hackertarget, crt.sh failed earlier")
     recovered.append(kind)
   elif kind in ("dns","email","dnssec"):
    got=[]
    for name,rtype in [(d,"TXT"),("_dmarc."+d,"TXT"),(d,"MX"),(d,"DNSKEY")]:
     r=req_get("https://cloudflare-dns.com/dns-query?name="+name+"&type="+rtype,timeout=10,headers={"Accept":"application/dns-json"})
     ans=[a["data"] for a in r.json().get("Answer",[])]
     if ans: got.append(rtype+" "+name+": "+"; ".join(ans)[:120])
    if got:
     for g in got: cen("[+] "+g[:90],G)
     rep.add("Recovered DNS ("+kind+")","info"," | ".join(got)[:300],"Via Cloudflare DoH, Google DoH failed earlier")
     recovered.append(kind)
   elif kind=="ssl":
    r=req_get("https://crt.sh/?q="+d+"&output=json",timeout=30)
    if r.status_code==200 and r.json():
     import datetime
     now=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat()
     live=[e["not_after"] for e in r.json() if e["not_before"]<=now<=e["not_after"]]
     exp=max(live) if live else max(e["not_after"] for e in r.json())
     cen("[+] Cert expiry (crt.sh): "+exp,G)
     rep.add("Recovered SSL expiry","info",exp,"Via crt.sh, direct TLS failed earlier")
     recovered.append(kind)
   else:
    done=False
    for url in ["https://www."+d,"http://"+d]:
     try:
      r=req_get(url,timeout=10)
      cen("[+] "+url+" status "+str(r.status_code)+" ("+kind+" ekhon check kora jabe)",G)
      rep.add("Recovered access ("+kind+")","info",url+" -> "+str(r.status_code),"Apex HTTPS failed earlier, alternate host works")
      recovered.append(kind); done=True; break
     except Exception:
      pass
    if not done: cen("[-] "+kind+" ekhono uddhar holo na",R)
  except Exception as e:
   cen("[-] "+kind+" recovery fail: "+str(e)[:40],R)
 still=[k for k in missing if k not in recovered]
 json.dump(still,open(f,"w"))
 cen("[*] Uddhar: "+str(len(recovered))+"/"+str(len(missing))+", baki: "+(", ".join(still) or "nai"),W)
 j,m=rep.save(); cen("Report: "+m,G)
def s29(d):
 sector("29","DEEP PROBE (XSS/SQLi)")
 rep=Report(d)
 import re
 from urllib.parse import urljoin,urlparse,parse_qs,urlencode
 try:
  home=req_get("https://"+d)
  links=re.findall(r'href=["\']([^"\']+\?[^"\']+)["\']',home.text)
  urls=[]
  _twin=d[4:] if d.startswith("www.") else "www."+d
  _bad=("logout","signout","delete","remove","unsubscribe","destroy","deactivate","approve","reject","reset-password","verify","activate","action=","do=","cmd=")
  for l in links:
   u=urljoin("https://"+d+"/",l)
   if urlparse(u).hostname in (d,_twin) and not any(b in u.lower() for b in _bad) and u not in urls: urls.append(u)
  for cand in ["/?s=test","/?q=test","/?search=test","/?id=1","/?page=1","/search?q=test"]:
   u="https://"+d+cand
   if u not in urls: urls.append(u)
  urls=urls[:12]
  cen("[*] "+str(len(urls))+" ta parameter-wala URL pawa gelo",W)
  if not urls:
   cen("[!] Parameter pawa jay nai, deep probe kora gelo na",Y)
   mark_missing(d,"deepprobe")
  marker="bhx7k9"
  sqlerr=["sql syntax","mysql_fetch","ora-01756","postgresql query failed","sqlite3.operationalerror","unclosed quotation","syntax error at or near"]
  found=0
  for u in urls:
   p=urlparse(u); qs=parse_qs(p.query)
   for param in list(qs)[:3]:
    try:
     base_r=req_get(u,timeout=8)
     q2=dict(qs); q2[param]=[marker+'<>"']
     test=p._replace(query=urlencode(q2,doseq=True)).geturl()
     r=req_get(test,timeout=8)
     if marker+'<>"' in r.text:
      cen("[!] XSS reflection (unescaped): "+p.path+"?"+param,R)
      rep.add("Reflected XSS possible "+p.path,"high","Marker reflected unescaped in param "+param,"Escape output / encode HTML entities")
      found+=1
     elif marker in r.text:
      cen("[+] "+p.path+"?"+param+" reflection escaped, safe",G)
     q3=dict(qs); q3[param]=[qs[param][0]+"'"]
     test2=p._replace(query=urlencode(q3,doseq=True)).geturl()
     r2=req_get(test2,timeout=8)
     hit=[e for e in sqlerr if e in r2.text.lower() and e not in base_r.text.lower()]
     if hit:
      cen("[!] SQL error signature: "+p.path+"?"+param+" ("+hit[0]+")",R)
      rep.add("SQL injection possible "+p.path,"critical","DB error '"+hit[0]+"' on param "+param,"Use prepared statements")
      found+=1
    except Exception:
     pass
  for u in urls[:6]:
   p=urlparse(u); qs=parse_qs(p.query)
   for param in list(qs)[:2]:
    try:
     q=dict(qs); q[param]=["{{7*7}}bhx"]
     r=req_get(p._replace(query=urlencode(q,doseq=True)).geturl(),timeout=8)
     if "49bhx" in r.text and "{{7*7}}" not in r.text:
      cen("[!] SSTI somvob: "+p.path+"?"+param,R)
      rep.add("Template injection possible "+p.path,"critical","{{7*7}} evaluated to 49 in param "+param,"Never render user input as template")
      found+=1
     if param.lower() in ("file","page","path","template","include"):
      q=dict(qs); q[param]=["../../../../etc/passwd"]
      r=req_get(p._replace(query=urlencode(q,doseq=True)).geturl(),timeout=8)
      if "root:x:0:0" in r.text:
       cen("[!] LFI: "+p.path+"?"+param,R)
       rep.add("Local file inclusion "+p.path,"critical","/etc/passwd content in param "+param,"Whitelist allowed files")
       found+=1
    except Exception:
     pass
  sinks=[s for s in ("innerHTML","document.write","eval(","insertAdjacentHTML") if s in home.text]
  if sinks and ("location" in home.text or "document.URL" in home.text):
   cen("[?] DOM sink ache: "+", ".join(sinks)+" (manual check lagbe)",Y)
   rep.add("DOM XSS sinks present","low",", ".join(sinks)+" with location source","Use textContent, sanitize DOM input")
  if urls and not found: cen("[+] Deep probe e XSS/SQLi/SSTI/LFI signature pawa jay nai",G)
 except Exception as e:
  cen("[-] Deep probe fail: "+str(e)[:50],R); mark_missing(d,"deepprobe")
 j,m=rep.save(); cen("Report: "+m,G)
def s30(d):
 sector("30","CMS DETECTION")
 rep=Report(d)
 try:
  r=req_get("https://"+d); body=r.text.lower(); gen=""
  import re as _re
  m=_re.search(r'name=["\']generator["\'][^>]+content=["\']([^"\']+)',r.text,_re.I)
  if m: gen=m.group(1)
  cms=None
  if "wp-content" in body or "wordpress" in gen.lower(): cms="WordPress"
  elif "joomla" in body or "/media/system/js" in body: cms="Joomla"
  elif "drupal" in body or "sites/default/files" in body: cms="Drupal"
  elif "shopify" in body or "cdn.shopify" in body: cms="Shopify"
  elif "wix.com" in body: cms="Wix"
  if cms:
   cen("[+] CMS: "+cms+(" ("+gen+")" if gen else ""),G)
   rep.add("CMS detected: "+cms,"info",gen or "signature in page source","Keep CMS, themes and plugins updated")
   if gen and any(c.isdigit() for c in gen):
    cen("[!] Version prokash pacche: "+gen,Y)
    rep.add("CMS version disclosure","low",gen,"Remove generator meta tag")
   if cms=="WordPress":
    for p in ["/wp-json/wp/v2/users","/xmlrpc.php","/?author=1"]:
     try:
      rr=req_get("https://"+d+p,timeout=8,allow_redirects=False)
      if rr.status_code==200 and ("slug" in rr.text or "XML-RPC" in rr.text):
       cen("[!] "+p+" khola",R)
       rep.add("WordPress exposure "+p,"medium","200 with user/method data","Restrict REST user listing / disable xmlrpc if unused")
      else: cen("[+] "+p+" -> "+str(rr.status_code),G)
     except Exception: pass
  else:
   cen("[*] Porichito CMS signature pawa jay nai (custom site hote pare)",W)
 except Exception as e:
  cen("[-] CMS check fail: "+str(e)[:50],R); mark_missing(d,"cms")
 j,m=rep.save(); cen("Report: "+m,G)
def combined(d, funcs, kind="basic"):
 os.environ["BH_COMBINED"]="1"
 cen("[*] Full scan: pray 300+ request jabe, chhoto hosting-e WAF/limit trigger hote pare",Y)
 import glob as _g, json as _j, os as _o, sys as _sys
 from dataclasses import asdict as _asdict
 before=set(_g.glob("reports/my/"+d+"_*.json"))
 before_all=set(_g.glob("reports/*/*"))
 _prev=sorted(before,key=_o.path.getmtime)[-1] if before else None
 rep=Report(d)
 _lbl={"01":"Network & IP","02":"DNSSEC","03":"Subdomains","04":"Security Headers","05":"Server Fingerprint","06":"Database Exposure","07":"Broken Access Control","08":"API Security","12":"TLS/SSL","13":"Robots & Sitemap","14":"Cookies","15":"CORS","16":"HTTP Methods","17":"Sensitive Files","18":"Email Security (SPF/DKIM/DMARC)","19":"Host Header Injection","20":"Cache Security","21":"Open Redirect","22":"HTTPS Redirect","23":"Directory Listing & Fuzzing","24":"Robots Secrets","25":"Port Scan","26":"JS Secrets","27":"Subdomain Takeover","28":"Recovery Files","29":"Deep Probe","30":"CMS Fingerprint","33":"SQL Injection","34":"XSS","35":"CSRF","36":"SSRF","37":"IDOR/BOLA","38":"Authentication","39":"Session","40":"JWT/OAuth","41":"Reset/2FA","42":"Rate Limiting","43":"File Upload","44":"CmdInj/SSTI","45":"XXE","46":"Traversal/LFI","47":"Clickjacking","48":"CRLF","49":"Mass Assignment","50":"GraphQL","51":"WebSocket","52":"CVE/Library","53":"WAF","54":"Info Disclosure","55":"Business Logic","56":"Git/Backup Leak","57":"Param Discovery","58":"Cache Poisoning","59":"Deserialization"}
 _names={v:k+" "+_lbl.get(k,"") for k,v in SECTORS.items()}
 _ckpt="reports/.checkpoint_"+d+"_"+kind+".json"; _done=[]; _missed=[]
 if _o.path.exists(_ckpt):
  _ans="n" if _o.environ.get("BH_FRESH")=="1" else "y"
  if _ans=="y":
   try:
    _ck=_j.load(open(_ckpt)); _done=_ck.get("done",[])
    for x in _ck.get("findings",[]): rep.add(x["title"],x["severity"],x.get("evidence",""),x.get("recommendation",""),confidence=x.get("confidence","medium"))
    rep.checks=[c for c in _ck.get("checks",[]) if not (c.get("name","").startswith("Sector ") and c.get("status")=="UNKNOWN")]
    _todo=[_names.get(f,f.__name__) for f in funcs if _names.get(f,f.__name__) not in _done]
    cen("Resume: "+str(len(_done))+" ta sector agei shesh. Missing/baki: "+", ".join(_todo),G)
   except Exception: _done=[]
  else:
   _o.remove(_ckpt); cen("Checkpoint batill, notun kore shuru",Y)
 def _save_ckpt():
  _o.makedirs("reports",exist_ok=True)
  _j.dump({"target":d,"mode":__import__("core.report",fromlist=["MODE"]).MODE,"started":__import__("datetime").datetime.now().isoformat(timespec="seconds"),"done":_done,"findings":[_asdict(f) for f in rep.findings],"checks":rep.checks},open(_ckpt,"w"))
 for _round in range(3):
  _missed=[]
  if not _missed: break
  if _round<2:
   cen("Missing sector abar cholbe ("+str(_round+2)+"/3 round): "+", ".join(_missed),Y)
   __import__("time").sleep(10)
 j,m=rep.save(); cen("Report: "+m,G)
def s3(d):
 sector("03","SUBDOMAIN")
 rep=Report(d)
 subs=set()
 for attempt in range(2):
  try:
   r=req_get("https://crt.sh/?q=%25."+d+"&output=json",timeout=30,headers={"User-Agent":"Mozilla/5.0 BugHunter-Pro"})
   if r.status_code==200:
    for e in r.json():
     for name in e["name_value"].splitlines():
      name=name.strip().lower().lstrip("*.")
      if is_subdomain(name,d): subs.add(name)
    break
   cen("[*] crt.sh status "+str(r.status_code)+", abar try...",Y)
  except Exception as e:
   cen("[*] Try "+str(attempt+1)+" fail: "+str(e)[:40],Y)
 subs2=set()
 try:
  r2=req_get("https://api.certspotter.com/v1/issuances?domain="+d+"&include_subdomains=true&expand=dns_names",timeout=20,headers={"User-Agent":"BugHunter-Pro"})
  if r2.status_code==200:
   for e in r2.json():
    for name in e.get("dns_names",[]):
     name=name.strip().lower().lstrip("*.")
     if is_subdomain(name,d): subs2.add(name)
 except Exception: pass
 both=subs & subs2
 allsubs=subs | subs2
 brute,wild=brute_subdomains(d)
 cen("[*] Brute-force: wildcard DNS, bad dilam" if wild else "[*] Brute-force e paowa: "+str(len(brute))+" ta",Y)
 allsubs|=set(brute)
 cen("[*] crt.sh: "+str(len(subs))+", certspotter: "+str(len(subs2))+", duitay mileche: "+str(len(both)),Y)
 alive=0
 for s in sorted(allsubs)[:30]:
  try:
   __import__("socket").gethostbyname(s); alive+=1
  except Exception: pass
 cen("[*] DNS resolve hoy: "+str(alive)+"/"+str(min(30,len(allsubs))),Y)
 if allsubs:
  cen("[+] Paoya geche: "+str(len(allsubs))+" ta subdomain",G)
  for s in sorted(allsubs)[:20]: cen("- "+s,C)
  conf="high" if both or alive else "medium"
  rep.add("Subdomains discovered","info",", ".join(sorted(allsubs)[:50])+" | crt.sh="+str(len(subs))+" certspotter="+str(len(subs2))+" both="+str(len(both))+" dns_alive="+str(alive),"Review for takeover / staging exposure",confidence=conf)
 else:
  cen("[-] Subdomain pawa jay nai",R); mark_missing(d,"subdomains")
 try:
  from core.recon import inventory, save_history
  inv=inventory(d, lambda n,t: req_get("https://dns.google/resolve",params={"name":n,"type":t},timeout=8).json())
  path,diff=save_history(inv)
  summ="; ".join(t+"="+",".join(v[:5]) for t,v in inv["records"].items() if v)
  if inv["srv"]: summ+="; SRV="+str(inv["srv"])[:150]
  if inv["asn"]: summ+="; ASN="+", ".join(ip+" "+a["asn"]+" "+a["country"] for ip,a in inv["asn"].items())
  cen("[+] Asset inventory: "+path,G)
  rep.add("Asset inventory (DNS/ASN)","info",summ[:900],"Review unexpected records / new assets",confidence="high")
  if diff["added"] or diff["removed"]:
   cen("[!] Asset change: +"+str(len(diff["added"]))+" -"+str(len(diff["removed"])),Y)
   rep.add("Asset inventory changed","low","added: "+", ".join(diff["added"][:20])+" | removed: "+", ".join(diff["removed"][:20]),"Confirm change intentional",confidence="high")
 except Exception as e: cen("[-] Inventory fail: "+str(e)[:50],R); mark_missing(d,"asset_inventory")
 j,m=rep.save(); cen("Report: "+m,G)
from core.report import Report
from core.parsers import parse_cookie, spf_issues, dmarc_issues, csp_issues, hsts_issues, tls_issues, cors_issues, cookie_issues, dkim_issues, caa_issues, method_issues, secret_scan, takeover_check, fuzz_paths, retry_delay, graphql_issues, jwt_issues
from core.tls import proto_issues, cert_issues, probe_versions
from core.features import waf_fingerprint, brute_subdomains, load_diff, capture_screenshot
from core.http_client import SafeClient
def s4(d):
 sector("04","HEADERS")
 rep=Report(d)
 try:
  r=SafeClient(d).get("https://"+d)
  cen("Status: "+str(r.status_code),W)
  for h in ["Strict-Transport-Security","Content-Security-Policy","X-Frame-Options","X-Content-Type-Options","Referrer-Policy"]:
   cen(("OK " if h in r.headers else "X ")+h,G if h in r.headers else R)
   if h not in r.headers:
    if h=="Content-Security-Policy" and "Content-Security-Policy-Report-Only" in r.headers:
     rep.add("CSP report-only (not enforcing)","low","Content-Security-Policy-Report-Only present, enforcing CSP absent","Switch CSP to enforcing mode after monitoring reports")
    else: rep.add("Missing "+h,"medium","Header absent","Add "+h+" header")
  for t,sev,ev in csp_issues(r.headers.get("Content-Security-Policy","")):
   cen("[!] "+t,Y); rep.add(t,sev,ev,"Tighten CSP")
  for t,sev,ev in hsts_issues(r.headers.get("Strict-Transport-Security","")):
   cen("[!] "+t,Y); rep.add(t,sev,ev,"max-age=31536000; includeSubDomains")
  j,m=rep.save(); cen("Report: "+m,G)
 except Exception as e:
  cen("[-] Site khule na: "+str(e)[:50],R); mark_missing(d,"headers")
  rep.add("Headers check incomplete (network error)","info",str(e)[:120],"Re-run sector 04",confidence="low")
  j,m=rep.save(); cen("Report: "+m,G)
def s5(d):
 sector("05","SERVER")
 rep=Report(d)
 try:
  r=SafeClient(d).get("https://"+d)
  srv=r.headers.get("Server","Hidden")
  powr=r.headers.get("X-Powered-By","Hidden")
  cen("Server: "+srv,Y)
  cen("Powered: "+powr,Y)
  if any(c.isdigit() for c in srv):
   cen("[!] Server version fash hocche",R)
   rep.add("Server version disclosure","low",srv,"Hide server version header")
  if powr!="Hidden":
   cen("[!] X-Powered-By fash hocche",R)
   rep.add("X-Powered-By disclosure","low",powr,"Remove X-Powered-By header")
  if "Index of /" in r.text: cen("[!] Directory Listing ON",R)
  else: cen("[+] Directory Listing OFF",G)
 except Exception as e:
  cen("[-] Error: "+str(e)[:40],R); mark_missing(d,"server")
  rep.add("Server check incomplete (network error)","info",str(e)[:120],"Re-run sector 05",confidence="low")
 j,m=rep.save(); cen("Report: "+m,G)
def s6(d):
 sector("06","DATABASE EXPOSURE")
 rep=Report(d)
 base=baseline_404(d)
 if base[0]==200: cen('[*] Soft-404 site: sob path e 200 dey, sabdhane jachai hobe',Y)
 paths=["/phpmyadmin/","/pma/","/adminer.php","/adminer/","/db.sql","/database.sql","/dump.sql","/backup.sql","/mysql.sql","/.my.cnf","/mongoadmin/","/dbadmin/"]
 for p in paths:
  try:
   r=req_get("https://"+d+p,timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
   if r.status_code==200:
    body=r.text.lower()
    if (any(k in body for k in ("phpmyadmin","adminer","insert into","create table","-- mysql dump")) and not is_soft404(200,r.text,base)):
     cen("[!] "+p+" khola ache!",R)
     rep.add("Database exposure "+p,"critical","200, "+str(len(r.text))+" bytes, dump signature mileche","Remove/block "+p+" immediately")
    else:
     cen("[*] "+p+" -> 200 (soft-404, asol na)" if is_soft404(200,r.text,base) else "[*] "+p+" -> 200 (check koro)",Y)
   elif r.status_code in (401,403):
    cen("[+] "+p+" -> "+str(r.status_code)+" protected",G)
   else:
    cen("[-] "+p+" -> "+str(r.status_code),W)
  except Exception: cen("[-] "+p+" fail",Y)
 j,m=rep.save(); cen("Report: "+m,G)
def s7(d):
 sector("07","BROKEN ACCESS")
 rep=Report(d)
 base=baseline_404(d)
 if base[0]==200: cen('[*] Soft-404 site: sob path e 200 dey, sabdhane jachai hobe',Y)
 paths=["/admin","/admin/","/dashboard","/wp-admin/","/administrator/","/cpanel","/phpmyadmin/","/manager/html"]
 for p in paths:
  try:
   r=req_get("https://"+d+p,timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
   loc=r.headers.get("Location","")
   if r.status_code==200:
    body=r.text.lower()
    if any(k in body for k in ("logout","welcome, admin")) and "login" not in body[:2000] and not is_soft404(200,r.text,base):
     cen("[!] "+p+" login charai khule!",R)
     rep.add("Admin panel accessible without auth "+p,"high","200 with dashboard content","Require authentication")
    else:
     cen("[*] "+p+" -> 200 (soft-404, asol na)" if is_soft404(200,r.text,base) else "[*] "+p+" -> 200 (login page hote pare)",Y)
   elif r.status_code in (301,302,303,307,308):
    cen(("[+] "+p+" -> login redirect (protected): " if any(k in loc.lower() for k in ("login","signin","sign-in","auth")) else "[*] "+p+" -> redirect (jachai koro): ")+loc[:45],G if any(k in loc.lower() for k in ("login","signin","sign-in","auth")) else Y)
   elif r.status_code in (401,403):
    cen("[+] "+p+" -> "+str(r.status_code)+" protected",G)
   else:
    cen("[-] "+p+" -> "+str(r.status_code),W)
  except Exception as e: cen("[-] "+p+" fail",Y)
 j,m=rep.save(); cen("Report: "+m,G)
def s8(d):
 sector("08","APP / API")
 rep=Report(d)
 base=baseline_404(d)
 if base[0]==200: cen('[*] Soft-404 site: sob path e 200 dey, sabdhane jachai hobe',Y)
 paths=["/api","/api/","/api/v1","/api/users","/api/user","/graphql","/swagger.json","/openapi.json","/api/docs","/.well-known/openid-configuration"]
 for p in paths:
  try:
   r=req_get("https://"+d+p,timeout=8,headers={"User-Agent":"BugHunter-Pro","Accept":"application/json"},allow_redirects=False)
   ct=r.headers.get("Content-Type","")
   if r.status_code==200 and base[0]==200 and "json" not in ct and "html" in ct:
    cen("[*] "+p+" -> 200 HTML page (docs hote pare, API na)",Y)
   elif r.status_code==200 and is_soft404(200,r.text,base) and "json" not in ct:
    cen("[*] "+p+" -> 200 (soft-404, asol na)",Y)
   elif r.status_code==200:
    cen("[!] "+p+" -> 200 ("+ct[:30]+")",R if "json" in ct else Y)
    sev="info" if p.startswith("/.well-known") else ("medium" if "json" in ct and p not in ("/swagger.json","/openapi.json") else "low")
    rep.add("API endpoint exposed "+p,sev,"200 "+ct+" "+str(len(r.text))+" bytes","Require auth if data is private")
   elif r.status_code in (401,403):
    cen("[+] "+p+" -> "+str(r.status_code)+" auth lagbe",G)
   else:
    cen("[-] "+p+" -> "+str(r.status_code),W)
  except Exception: cen("[-] "+p+" fail",Y)
 try:
  from core.api import parse_openapi, openapi_issues, oidc_issues
  for sp in ("/openapi.json","/swagger.json","/v3/api-docs","/api/openapi.json","/api/swagger.json","/swagger/v1/swagger.json","/v2/swagger.json","/v2/api-docs"):
   try:
    r=req_get("https://"+d+sp,timeout=8,headers={"Accept":"application/json"},allow_redirects=False)
    inv=parse_openapi(r.json()) if r.status_code==200 else None
   except Exception: inv=None
   if inv:
    cen("[+] OpenAPI "+sp+": "+str(len(inv["endpoints"]))+" endpoint, "+inv["title"],G)
    rep.add("API endpoint inventory","info",sp+" "+inv["version"]+" "+str(len(inv["endpoints"]))+" ops: "+", ".join(e["method"]+" "+e["path"] for e in inv["endpoints"][:30]),"Confirm spec should be public; auth on sensitive ops",confidence="high")
    for t,sev,ev in openapi_issues(inv): cen("[!] "+t,Y); rep.add(t,sev,ev,"Review API auth/transport config")
    break
  r=req_get("https://"+d+"/.well-known/openid-configuration",timeout=8,headers={"Accept":"application/json"},allow_redirects=False)
  if r.status_code==200:
   for t,sev,ev in oidc_issues(r.json()): cen("[!] "+t,Y); rep.add(t,sev,ev,"Harden OIDC configuration")
 except Exception as e: cen("[-] OpenAPI/OIDC fail: "+str(e)[:40],Y)
 try:
  import urllib.parse,re
  q=urllib.parse.quote("{__schema{types{name}}}")
  for gp in ("/graphql","/api/graphql","/v1/graphql"):
   r=req_get("https://"+d+gp+"?query="+q,timeout=8,headers={"Accept":"application/json"})
   for t,sev,ev in graphql_issues(r.text):
    cen("[!] "+t+" "+gp,R); rep.add(t,sev,ev+" at "+gp,"Disable introspection in production")
  r=req_get("https://"+d,timeout=8)
  toks=set(re.findall(r"eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]*",r.text+" "+str(r.headers)+" "+str(r.cookies.get_dict())))
  for tok in toks:
   for t,sev,ev in jwt_issues(tok):
    cen("[!] "+t,Y); rep.add(t,sev,ev,"Fix JWT configuration")
  if not toks: cen("[+] JWT pawa jay nai",G)
 except Exception as e: cen("[-] GraphQL/JWT check fail: "+str(e)[:40],Y)
 j,m=rep.save(); cen("Report: "+m,G)
def s9(d):
 sector("12","SSL CHECKER")
 rep=Report(d)
 try:
  from core.scope_guard import check_public_ip; _ip=check_public_ip(d)[0]
  ctx=ssl.create_default_context()
  with socket.create_connection((_ip,443),timeout=5) as sock:
   with ctx.wrap_socket(sock,server_hostname=d) as ss:
    cert=ss.getpeercert(); proto=ss.version()
  exp=datetime.strptime(cert["notAfter"],"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
  days=(exp-datetime.now(timezone.utc)).days
  issuer=dict(x[0] for x in cert.get("issuer",[])).get("organizationName","?")
  cen("Protocol: "+str(proto),W)
  cen("Issuer: "+issuer,W)
  cen("Expires: "+exp.strftime("%Y-%m-%d")+" ("+str(days)+" din baki)",G if days>30 else R)
  if days<0: rep.add("SSL expired","high",str(days)+" days","Renew certificate now")
  elif days<30: rep.add("SSL expiring soon","medium",str(days)+" days left","Renew certificate")
  for t,sev,ev in proto_issues(proto)+cert_issues(cert,d):
   cen("[!] "+t,Y); rep.add(t,sev,ev,"Fix TLS configuration")
  vers=probe_versions(d,ip=_ip)
  cen("Supported: "+", ".join(vers),W)
  for v in ("TLSv1","TLSv1.1"):
   if v in vers: rep.add("Server supports "+v,"medium",vers[v],"Disable TLS below 1.2")
  j,m=rep.save(); cen("Report: "+m,G)
 except Exception as e: cen("[-] SSL check fail: "+str(e)[:60],R); mark_missing(d,"ssl")
def s13(d):
 sector("13","ROBOTS / SITEMAP CHECKER")
 rep=Report(d)
 for path in ["/robots.txt","/sitemap.xml","/.well-known/security.txt"]:
  try:
   r=req_get("https://"+d+path,timeout=5,headers={"User-Agent":"BugHunter-Pro"})
   if r.status_code==200:
    cen("[+] "+path+" paowa geche ("+str(len(r.text))+" bytes)",G)
    if path=="/robots.txt":
     _dis=[l.strip() for l in r.text.splitlines() if l.lower().startswith("disallow:") and len(l)>10]
     for line in _dis[:10]: cen("    "+line[:60],Y)
     if len(_dis)>10: cen("    ... aro "+str(len(_dis)-10)+" ta disallow path",Y)
     if _dis: rep.add("robots.txt disallow paths ("+str(len(_dis))+")","info","; ".join(_dis[:5]),"Check if sensitive paths are exposed in robots.txt")
   else:
    cen("[-] "+path+" nai ("+str(r.status_code)+")",R)
    if "security" in path:
     rep.add("Missing security.txt","low",path+" not found","Add /.well-known/security.txt")
  except Exception as e: cen("[-] "+path+" fail: "+str(e)[:40],R)
 j,m=rep.save(); cen("Report: "+m,G)
def s14(d):
 sector("14","COOKIE CHECKER")
 rep=Report(d)
 try:
  r=req_get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"})
  raw_list=r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers,"getlist") else []
  raw="\n".join(raw_list)
  if not raw:
   cen("[-] Kono cookie set kore nai",Y)
  else:
   cookies=raw_list
   cen(str(len(cookies))+" ta cookie paowa geche",W)
   for c in cookies:
    pc=parse_cookie(c); name=pc["name"]
    flags=[]
    for flag,sev in [("secure","medium"),("httponly","medium"),("samesite","low")]:
     if pc[flag]: flags.append(flag+"=YES")
     else:
      flags.append(flag+"=NO")
      rep.add("Cookie missing "+flag,sev,name,"Set "+flag+" flag on cookie "+name)
    if pc["samesite"]=="none" and not pc["secure"]:
     rep.add("Cookie SameSite=None without Secure","medium",name,"Add Secure or use Lax")
    for t,sev,ev in cookie_issues(c):
     cen("[!] "+t,Y); rep.add(t,sev,ev,"Fix cookie attributes")
    cen(name[:30]+" -> "+" ".join(flags),G if "NO" not in " ".join(flags) else R)
 except Exception as e: cen("[-] Cookie check fail: "+str(e)[:50],R); mark_missing(d,"cookie")
 j,m=rep.save(); cen("Report: "+m,G)
def s15(d):
 sector("15","CORS CHECKER")
 rep=Report(d)
 evil="https://evil.example.com"
 try:
  r=req_get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro","Origin":evil})
  acao=r.headers.get("Access-Control-Allow-Origin","")
  acac=r.headers.get("Access-Control-Allow-Credentials","")
  cen("Allow-Origin: "+(acao or "(nai)"),W)
  cen("Allow-Credentials: "+(acac or "(nai)"),W)
  if acao==evil:
   cen("[!] Origin reflect hocche!",R)
   sev="high" if acac.lower()=="true" else "medium"
   rep.add("CORS origin reflection",sev,acao+" credentials="+acac,"Whitelist trusted origins only")
  elif acao=="*" and acac.lower()=="true":
   cen("[!] Wildcard + credentials!",R)
   rep.add("CORS wildcard with credentials","high",acao,"Never combine * with credentials")
  elif acao=="*":
   cen("[*] Wildcard CORS (public data hole thik ache)",Y)
   rep.add("CORS wildcard","low",acao,"Restrict if data is sensitive")
  else:
   cen("[+] CORS thik ache",G)
  for origin in ["null","https://evil."+d,"https://"+d+".evil.example.com","http://"+d,"https://evil"+d]:
   try:
    rr=req_get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro","Origin":origin})
    for t,sev,ev in cors_issues(origin,rr.headers.get("Access-Control-Allow-Origin",""),rr.headers.get("Access-Control-Allow-Credentials","")):
     if t=="CORS wildcard": continue
     cen("[!] "+t+" <- "+origin,R); rep.add(t,sev,ev,"Whitelist trusted origins only")
   except Exception: pass
 except Exception as e: cen("[-] CORS check fail: "+str(e)[:50],R); mark_missing(d,"cors")
 j,m=rep.save(); cen("Report: "+m,G)
def s16(d):
 sector("16","HTTP METHODS CHECKER")
 rep=Report(d)
 try:
  r=SafeClient(d).request("OPTIONS","https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"})
  allow=r.headers.get("Allow","")
  cen("OPTIONS Allow: "+(allow or "(header nai)"),W)
  methods=[m.strip().upper() for m in allow.split(",") if m.strip()]
  for m in methods:
   if m in ("TRACE","TRACK"):
    cen("[!] "+m+" enabled!",R)
    rep.add(m+" method enabled","medium",allow,"Disable TRACE/TRACK on server")
   elif m in ("PUT","DELETE","PATCH"):
    cen("[*] "+m+" enabled, auth ache kina check koro",Y)
    rep.add(m+" method enabled","low",allow,"Ensure authentication required")
   else:
    cen("[+] "+m,G)
  if not methods:
   cen("[*] Allow header nai, method list jana gelo na",Y)
  acam=r.headers.get("Access-Control-Allow-Methods","")
  for t,sev,ev in method_issues("",acam):
   if ev not in methods: rep.add(t,sev,"ACAM: "+acam,"Restrict allowed methods")
  cen("[*] TRACE pathano hoy na (Safe Mode); Allow header diyei jachai",Y)
 except Exception as e: cen("[-] Methods check fail: "+str(e)[:50],R); mark_missing(d,"methods")
 j,m=rep.save(); cen("Report: "+m,G)
def s17(d):
 sector("17","SENSITIVE FILES CHECKER")
 rep=Report(d)
 paths=["/.env","/.git/config","/.DS_Store","/wp-config.php.bak","/config.php.bak","/backup.zip","/phpinfo.php","/adminer.php","/.git/HEAD","/.svn/entries","/composer.json","/package.json","/.aws/credentials","/id_rsa","/.env.bak","/database.sql","/dump.sql","/web.config","/.htpasswd","/server-status"]
 try:
  base=req_get("https://"+d+"/bughunter-nonexistent-xyz123",timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
  cen("Baseline (fake path): "+str(base.status_code),W)
  for p in paths:
   try:
    r=req_get("https://"+d+p,timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
    if r.status_code==200 and base.status_code!=200:
     sig={".env":(b"=",),"config":(b"[core]",),"DS_Store":(b"Bud1",),".bak":(b"<?php",b"DB_"),"backup.zip":(b"PK\x03\x04",),"phpinfo":(b"phpinfo()",b"PHP Version"),"adminer":(b"adminer",b"Adminer"),"HEAD":(b"ref:",),"entries":(b"dir",),"composer":(b"require",),"package":(b"dependencies",),"credentials":(b"aws_access",),"id_rsa":(b"PRIVATE KEY",),".sql":(b"CREATE TABLE",b"INSERT INTO"),"web.config":(b"<configuration",),"htpasswd":(b":$apr1$",b":$2y$"),"server-status":(b"Apache Server Status",)}
     key=[k for k in sig if k in p][0]
     body=req_get("https://"+d+p,timeout=8).content[:4000]
     if any(s in body for s in sig[key]) and b"<html" not in body[:200].lower() or key in ("phpinfo","adminer") and any(s in body for s in sig[key]):
      cen("[!] "+p+" KHOLA ACHE! (content verified)",R)
      rep.add("Sensitive file exposed","high",p+" returned 200 with matching content signature","Remove or block access to "+p)
     else:
      cen("[?] "+p+" 200 kintu content mile nai, confirm na, report e newa holo na",Y)
    elif r.status_code in (401,403):
     cen("[*] "+p+" ache kintu blocked ("+str(r.status_code)+")",Y)
    else:
     cen("[+] "+p+" nai ("+str(r.status_code)+")",G)
   except Exception as e: cen("[-] "+p+" fail",R)
 except Exception as e: cen("[-] Sensitive check fail: "+str(e)[:50],R); mark_missing(d,"sensitive")
 j,m=rep.save(); cen("Report: "+m,G)
def s18(d):
 sector("18","EMAIL SECURITY (SPF/DMARC)")
 rep=Report(d)
 def txt_lookup(name):
  r=req_get("https://dns.google/resolve",params={"name":name,"type":"TXT"},timeout=8)
  return [a["data"].strip('"').replace('" "','') for a in r.json().get("Answer",[])]
 try:
  txts=txt_lookup(d)
  if False:
   pass
  si=spf_issues(txts)
  for title,sev,ev in si:
   cen("[!] "+title,R); rep.add(title,sev,ev,"Fix SPF record")
  if not si: cen("[+] SPF thik ache",G)
  di=dmarc_issues(txt_lookup("_dmarc."+d))
  for title,sev,ev in di:
   cen("[!] "+title,Y); rep.add(title,sev,ev,"Fix DMARC record")
  if not di: cen("[+] DMARC thik ache",G)
  dk=[]
  for sel in ("default","google","selector1","selector2","k1","mail","dkim"):
   dk+=txt_lookup(sel+"._domainkey."+d)
  for t,sev,ev in dkim_issues(dk):
   cen("[!] "+t,Y); rep.add(t,sev,ev,"Publish DKIM 2048-bit key")
  if dk: cen("[+] DKIM paowa geche",G)
  r=req_get("https://dns.google/resolve",params={"name":d,"type":"CAA"},timeout=8)
  caa=[a["data"] for a in r.json().get("Answer",[])]
  for t,sev,ev in caa_issues(caa):
   cen("[!] "+t,Y); rep.add(t,sev,ev,"Add CAA issue record")
  if not txt_lookup("_mta-sts."+d):
   rep.add("Missing MTA-STS","info","No _mta-sts TXT","Publish MTA-STS policy")
 except Exception as e: cen("[-] Email check fail: "+str(e)[:50],R); mark_missing(d,"email")
 j,m=rep.save(); cen("Report: "+m,G)
def s19(d):
 sector("19","HOST HEADER INJECTION")
 rep=Report(d)
 evil="evil.example.com"
 try:
  import uuid as _u; r=req_get("https://"+d+"/?bh-host-"+_u.uuid4().hex[:8]+"=1",timeout=8,headers={"User-Agent":"BugHunter-Pro","Host":evil,"Cache-Control":"no-cache"},allow_redirects=False,allow_host=True)
  loc=r.headers.get("Location","")
  cen("[*] Status: "+str(r.status_code),W)
  if evil in loc:
   cen("[!] Redirect e evil host: "+loc[:60],R)
   rep.add("Host header injection in redirect","high","Location: "+loc,"Validate Host header against whitelist")
  elif evil in r.text and r.status_code<400:
   cen("[!] Page body te evil host reflect hoise",R)
   rep.add("Host header reflected in body","medium","evil host in response body","Validate Host header")
  else:
   cen("[+] Host header reflect hoy nai",G)
 except Exception as e: cen("[-] Host check fail: "+str(e)[:50],R); mark_missing(d,"host")
 j,m=rep.save(); cen("Report: "+m,G)
def s20(d):
 sector("20","CACHE SECURITY")
 rep=Report(d)
 try:
  r=req_get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"})
  cc=r.headers.get("Cache-Control","")
  cen("[*] Cache-Control: "+(cc or "header nai"),Y)
  cen("[*] Pragma: "+(r.headers.get("Pragma") or "nai"),Y)
  has_cookie="Set-Cookie" in r.headers
  if has_cookie and "no-store" not in cc.lower() and "private" not in cc.lower():
   cen("[!] Cookie ache kintu cache no-store/private nai",R)
   rep.add("Sensitive response may be cached","medium","Set-Cookie with Cache-Control: "+(cc or "none"),"Add Cache-Control: no-store, private")
  elif not cc:
   cen("[*] Cache-Control nai, browser guess korbe",Y)
   rep.add("Missing Cache-Control","low","No Cache-Control header","Set explicit Cache-Control")
  else:
   cen("[+] Cache setting thik ache",G)
 except Exception as e: cen("[-] Cache check fail: "+str(e)[:50],R); mark_missing(d,"cache")
 j,m=rep.save(); cen("Report: "+m,G)
def s21(d):
 sector("21","OPEN REDIRECT")
 rep=Report(d)
 params=["next","url","redirect","return","returnUrl","goto","dest","continue","target","redir"]
 evil="https://evil.example.com/"
 found=0
 for p in params:
  try:
   r=req_get("https://"+d+"/?"+p+"="+evil,headers={"User-Agent":"BugHunter-Pro"},timeout=8,allow_redirects=False)
   loc=r.headers.get("Location","")
   if __import__("urllib.parse",fromlist=["urlparse"]).urlparse(loc).netloc == "evil.example.com":
    cen("[!] ?"+p+"= diye redirect hoy!",R); found+=1
    rep.add("Open redirect via "+p,"medium","Location: "+loc,"Whitelist relative paths only")
  except Exception: pass
 if not found: cen("[+] Open redirect pawa jay nai",G)
 j,m=rep.save(); cen("Report: "+m,G)
def s22(d):
 sector("22","HTTPS REDIRECT")
 rep=Report(d)
 try:
  r=req_get("http://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
  loc=r.headers.get("Location","")
  cen("[*] HTTP status: "+str(r.status_code),W)
  if r.status_code in (301,302,303,307,308) and loc.startswith("https://"):
   cen("[+] HTTPS e redirect kore: "+loc[:50],G)
   if r.status_code in (302,303,307):
    cen("[*] Temporary redirect, 301/308 hole valo",Y)
    rep.add("HTTP redirect not permanent","low",str(r.status_code)+" to "+loc,"Use 301 or 308")
  elif r.status_code==200:
   cen("[!] HTTP tei page khule, HTTPS force kore na!",R)
   rep.add("No HTTPS redirect","medium","http:// returned 200","Redirect all HTTP to HTTPS")
  else:
   cen("[*] Onno response: "+str(r.status_code)+" "+loc[:40],Y)
 except Exception as e: cen("[-] Redirect check fail: "+str(e)[:50],R); mark_missing(d,"redirect")
 j,m=rep.save(); cen("Report: "+m,G)
def s23(d):
 sector("23","DIRECTORY LISTING")
 rep=Report(d)
 paths=fuzz_paths()
 base=baseline_404(d)
 found=0
 for p in paths:
  try:
   r=req_get("https://"+d+p,headers={"User-Agent":"BugHunter-Pro"},timeout=8)
   if r.status_code==200 and p.endswith((".zip",".tar.gz",".sql",".bak",".old")) and not is_soft404(200,r.text,base):
    cen("[!] Archive/backup khola: "+p,R); found+=1
    rep.add("Backup file exposed "+p,"high","200 at "+p,"Remove backup from web root")
   elif r.status_code==200 and ("Index of" in r.text or "Parent Directory" in r.text):
    cen("[!] Listing khola: "+p,R); found+=1
    rep.add("Directory listing enabled "+p,"medium","Index of page at "+p,"Disable autoindex")
  except Exception: pass
 if not found: cen("[+] Directory listing pawa jay nai",G)
 j,m=rep.save(); cen("Report: "+m,G)
def s24(d):
 sector("24","ROBOTS.TXT ANALYSIS")
 rep=Report(d)
 try:
  r=req_get("https://"+d+"/robots.txt",headers={"User-Agent":"BugHunter-Pro"},timeout=8)
  if r.status_code!=200 or "user-agent" not in r.text.lower():
   cen("[*] robots.txt nai ("+str(r.status_code)+")",Y)
  else:
   cen("[+] robots.txt ache",G)
   keys=["admin","backup","private","config",".git","dashboard","secret","staging","internal",".env"]
   for line in r.text.splitlines():
    low=line.lower()
    if low.startswith("disallow:") and any(k in low for k in keys):
     cen("[!] Sensitive path: "+line.strip()[:60],R)
     rep.add("Sensitive path in robots.txt","low",line.strip(),"Do not rely on robots.txt for secrecy")
    if low.startswith("sitemap:"):
     cen("[*] Sitemap: "+line.strip()[8:70],Y)
 except Exception as e: cen("[-] Robots fail: "+str(e)[:50],R); mark_missing(d,"robots")
 j,m=rep.save(); cen("Report: "+m,G)
def s25(d):
 sector("25","PORT SCAN")
 cen("[*] Note: port scan IP-te hoy, shared hosting hole eki server-er onno site-o eki IP share kore",Y)
 rep=Report(d)
 import socket
 from concurrent.futures import ThreadPoolExecutor
 ports={21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",993:"IMAPS",995:"POP3S",1433:"MSSQL",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",5900:"VNC",6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",27017:"MongoDB"}
 try:
  from core.scope_guard import check_public_ip; ip=check_public_ip(d)[0]
  cen("[*] Target IP: "+ip,W)
 except Exception as e:
  cen("[-] DNS fail: "+str(e)[:40],R); j,m=rep.save(); cen("Report: "+m,G); return
 def check(p):
  s=socket.socket(); s.settimeout(2)
  try:
   return p, s.connect_ex((ip,p))==0
  except Exception:
   return p, False
  finally:
   s.close()
 risky={23:"Telnet plaintext",445:"SMB exposed",3389:"RDP exposed",3306:"MySQL exposed",5432:"PostgreSQL exposed",6379:"Redis exposed",27017:"MongoDB exposed",5900:"VNC exposed"}
 import time as _t
 for p,open_ in [(p,(_t.sleep(0.2),check(p))[1]) for p in sorted(ports)]:
   if open_:
    cen("[+] "+str(p)+"/tcp OPEN ("+ports[p]+")",R if p in risky else G)
    if p in risky:
     rep.add("Risky port open: "+str(p)+" "+ports[p],"high",risky[p],"Firewall port "+str(p)+" or restrict by IP")
    else:
     rep.add("Open port "+str(p)+" "+ports[p],"info",str(p)+"/tcp open","Confirm this service is intended")
   else:
    cen("[-] "+str(p)+"/tcp closed ("+ports[p]+")",W)
 j,m=rep.save(); cen("Report: "+m,G)
def s26(d):
 sector("26","JS SECRET SCANNER")
 rep=Report(d)
 import re
 from urllib.parse import urljoin
 try:
  r=req_get("https://"+d)
  scripts=re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', r.text)
  links=re.findall(r'<link[^>]+href=["\']([^"\']+\.js[^"\']*)["\']', r.text)
  urls=[urljoin("https://"+d+"/", s) for s in scripts+links]
  from urllib.parse import urlparse as _up2
  _twin=d[4:] if d.startswith("www.") else "www."+d
  _all=list(dict.fromkeys(urls)); urls=[u for u in _all if _up2(u).hostname in (d,_twin)][:15]
  if len(_all)>len(urls): cen("[*] "+str(len(_all)-len(urls))+" ta bahirer JS skip (scope er baire)",Y)
  cen("[*] "+str(len(urls))+" ta JS file + inline scan hobe",W)
  found=0
  for u in urls+["inline"]:
   try:
    js=r.text if u=="inline" else req_get(u).text
    for title,sev,masked in secret_scan(js):
     cen("[!] "+title+": "+masked+" ("+u.split("/")[-1][:30]+")",R)
     rep.add(title,sev,masked+" in "+u,"Rotate the secret and move it server-side")
     found+=1
   except Exception:
    cen("[-] JS load fail: "+u.split("/")[-1][:30],Y)
  if not found:
   cen("[+] Kono secret pawa jay nai",G)
 except Exception as e:
  cen("[-] JS scan fail: "+str(e)[:50],R); mark_missing(d,"js")
 j,m=rep.save(); cen("Report: "+m,G)
def s27(d):
 sector("27","SUBDOMAIN TAKEOVER")
 rep=Report(d)
 subs=set()
 try:
  r=req_get("https://crt.sh/?q=%25."+d+"&output=json",timeout=30,headers={"User-Agent":"Mozilla/5.0 BugHunter-Pro"})
  if r.status_code==200:
   for e in r.json():
    for name in e["name_value"].splitlines():
     name=name.strip().lower().lstrip("*.")
     if is_subdomain(name,d) and name!=d: subs.add(name)
 except Exception as e:
  cen("[-] crt.sh fail: "+str(e)[:40],R)
 if not subs:
  cen("[!] crt.sh theke data ashe nai, common list diye check hobe",Y); mark_missing(d,"takeover")
  subs={p+"."+d for p in ["www","blog","dev","staging","api","mail","shop","app","cdn","docs","support","test","beta","admin","portal","help","status","assets","img","static"]}
 subs=sorted(subs)[:30]
 cen("[*] "+str(len(subs))+" ta subdomain check hobe",W)
 found=0
 for sub in subs:
  try:
   chain=[]; cur=sub
   for _ in range(5):
    q=req_get("https://dns.google/resolve?name="+cur+"&type=CNAME",timeout=10)
    ans=[a["data"].rstrip(".").lower() for a in q.json().get("Answer",[]) if a.get("type")==5]
    if not ans or ans[0] in chain: break
    chain.append(ans[0]); cur=ans[0]
   if chain:
    cen("[*] "+sub+" -> "+" -> ".join(chain),W)
    try: body=req_get("http://"+sub,timeout=8).text
    except Exception: body=""
    svc=takeover_check(chain,body)
    if svc:
     cen("[!] TAKEOVER somvob: "+sub+" ("+svc+")",R)
     rep.add("Subdomain takeover: "+sub,"critical","CNAME chain "+" -> ".join(chain)+" unclaimed "+svc,"Claim the service or remove DNS record")
     found+=1
    else:
     cen("[+] "+sub+" claimed ache",G)
  except Exception:
   pass
 if not found:
  cen("[+] Takeover pawa jay nai",G)
 j,m=rep.save(); cen("Report: "+m,G)
def mark_missing(d,kind):
 import json,os
 os.makedirs("reports",exist_ok=True)
 f="reports/missing_"+d+".json"
 cur=[]
 try: cur=json.load(open(f))
 except Exception: pass
 if kind not in cur: cur.append(kind)
 json.dump(cur,open(f,"w"))
def s28(d):
 import json,os
 sector("28","MISSING RECOVERY")
 rep=Report(d)
 f="reports/missing_"+d+".json"
 try: missing=json.load(open(f))
 except Exception: missing=[]
 if not missing:
  cen("[+] Kono missing nai, ager sector gula sob data peyeche",G)
  cen("[*] Age Full Scan chalale missing gula ekhane asbe",W)
  j,m=rep.save(); cen("Report: "+m,G); return
 cen("[*] "+str(len(missing))+" ta missing: "+", ".join(missing),W)
 recovered=[]
 for kind in missing:
  cen("[*] Recovery: "+kind+" (vinno pontha)",W)
  try:
   if kind in ("subdomains","takeover"):
    subs=set()
    r=req_get("https://api.certspotter.com/v1/issuances?domain="+d+"&include_subdomains=true&expand=dns_names",timeout=20)
    if r.status_code==200:
     for e in r.json():
      for n in e.get("dns_names",[]):
       n=n.strip().lower().lstrip("*.")
       if is_subdomain(n,d): subs.add(n)
    try:
     r=req_get("https://api.hackertarget.com/hostsearch/?q="+d,timeout=20)
     if r.status_code==200 and "," in r.text:
      subs|={l.split(",")[0] for l in r.text.splitlines() if is_subdomain(l.split(",")[0],d)}
    except Exception:
     pass
    if subs:
     cen("[+] "+str(len(subs))+" ta subdomain uddhar holo",G)
     rep.add("Recovered subdomains","info",", ".join(sorted(subs)[:50]),"Via certspotter/hackertarget, crt.sh failed earlier")
     recovered.append(kind)
   elif kind in ("dns","email","dnssec"):
    got=[]
    for name,rtype in [(d,"TXT"),("_dmarc."+d,"TXT"),(d,"MX"),(d,"DNSKEY")]:
     r=req_get("https://cloudflare-dns.com/dns-query?name="+name+"&type="+rtype,timeout=10,headers={"Accept":"application/dns-json"})
     ans=[a["data"] for a in r.json().get("Answer",[])]
     if ans: got.append(rtype+" "+name+": "+"; ".join(ans)[:120])
    if got:
     for g in got: cen("[+] "+g[:90],G)
     rep.add("Recovered DNS ("+kind+")","info"," | ".join(got)[:300],"Via Cloudflare DoH, Google DoH failed earlier")
     recovered.append(kind)
   elif kind=="ssl":
    r=req_get("https://crt.sh/?q="+d+"&output=json",timeout=30)
    if r.status_code==200 and r.json():
     import datetime
     now=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat()
     live=[e["not_after"] for e in r.json() if e["not_before"]<=now<=e["not_after"]]
     exp=max(live) if live else max(e["not_after"] for e in r.json())
     cen("[+] Cert expiry (crt.sh): "+exp,G)
     rep.add("Recovered SSL expiry","info",exp,"Via crt.sh, direct TLS failed earlier")
     recovered.append(kind)
   else:
    done=False
    for url in ["https://www."+d,"http://"+d]:
     try:
      r=req_get(url,timeout=10)
      cen("[+] "+url+" status "+str(r.status_code)+" ("+kind+" ekhon check kora jabe)",G)
      rep.add("Recovered access ("+kind+")","info",url+" -> "+str(r.status_code),"Apex HTTPS failed earlier, alternate host works")
      recovered.append(kind); done=True; break
     except Exception:
      pass
    if not done: cen("[-] "+kind+" ekhono uddhar holo na",R)
  except Exception as e:
   cen("[-] "+kind+" recovery fail: "+str(e)[:40],R)
 still=[k for k in missing if k not in recovered]
 json.dump(still,open(f,"w"))
 cen("[*] Uddhar: "+str(len(recovered))+"/"+str(len(missing))+", baki: "+(", ".join(still) or "nai"),W)
 j,m=rep.save(); cen("Report: "+m,G)
def s29(d):
 sector("29","DEEP PROBE (XSS/SQLi)")
 rep=Report(d)
 import re
 from urllib.parse import urljoin,urlparse,parse_qs,urlencode
 try:
  home=req_get("https://"+d)
  links=re.findall(r'href=["\']([^"\']+\?[^"\']+)["\']',home.text)
  urls=[]
  _twin=d[4:] if d.startswith("www.") else "www."+d
  _bad=("logout","signout","delete","remove","unsubscribe","destroy","deactivate","approve","reject","reset-password","verify","activate","action=","do=","cmd=")
  for l in links:
   u=urljoin("https://"+d+"/",l)
   if urlparse(u).hostname in (d,_twin) and not any(b in u.lower() for b in _bad) and u not in urls: urls.append(u)
  for cand in ["/?s=test","/?q=test","/?search=test","/?id=1","/?page=1","/search?q=test"]:
   u="https://"+d+cand
   if u not in urls: urls.append(u)
  urls=urls[:12]
  cen("[*] "+str(len(urls))+" ta parameter-wala URL pawa gelo",W)
  if not urls:
   cen("[!] Parameter pawa jay nai, deep probe kora gelo na",Y)
   mark_missing(d,"deepprobe")
  marker="bhx7k9"
  sqlerr=["sql syntax","mysql_fetch","ora-01756","postgresql query failed","sqlite3.operationalerror","unclosed quotation","syntax error at or near"]
  found=0
  for u in urls:
   p=urlparse(u); qs=parse_qs(p.query)
   for param in list(qs)[:3]:
    try:
     base_r=req_get(u,timeout=8)
     q2=dict(qs); q2[param]=[marker+'<>"']
     test=p._replace(query=urlencode(q2,doseq=True)).geturl()
     r=req_get(test,timeout=8)
     if marker+'<>"' in r.text:
      cen("[!] XSS reflection (unescaped): "+p.path+"?"+param,R)
      rep.add("Reflected XSS possible "+p.path,"high","Marker reflected unescaped in param "+param,"Escape output / encode HTML entities")
      found+=1
     elif marker in r.text:
      cen("[+] "+p.path+"?"+param+" reflection escaped, safe",G)
     q3=dict(qs); q3[param]=[qs[param][0]+"'"]
     test2=p._replace(query=urlencode(q3,doseq=True)).geturl()
     r2=req_get(test2,timeout=8)
     hit=[e for e in sqlerr if e in r2.text.lower() and e not in base_r.text.lower()]
     if hit:
      cen("[!] SQL error signature: "+p.path+"?"+param+" ("+hit[0]+")",R)
      rep.add("SQL injection possible "+p.path,"critical","DB error '"+hit[0]+"' on param "+param,"Use prepared statements")
      found+=1
    except Exception:
     pass
  for u in urls[:6]:
   p=urlparse(u); qs=parse_qs(p.query)
   for param in list(qs)[:2]:
    try:
     q=dict(qs); q[param]=["{{7*7}}bhx"]
     r=req_get(p._replace(query=urlencode(q,doseq=True)).geturl(),timeout=8)
     if "49bhx" in r.text and "{{7*7}}" not in r.text:
      cen("[!] SSTI somvob: "+p.path+"?"+param,R)
      rep.add("Template injection possible "+p.path,"critical","{{7*7}} evaluated to 49 in param "+param,"Never render user input as template")
      found+=1
     if param.lower() in ("file","page","path","template","include"):
      q=dict(qs); q[param]=["../../../../etc/passwd"]
      r=req_get(p._replace(query=urlencode(q,doseq=True)).geturl(),timeout=8)
      if "root:x:0:0" in r.text:
       cen("[!] LFI: "+p.path+"?"+param,R)
       rep.add("Local file inclusion "+p.path,"critical","/etc/passwd content in param "+param,"Whitelist allowed files")
       found+=1
    except Exception:
     pass
  sinks=[s for s in ("innerHTML","document.write","eval(","insertAdjacentHTML") if s in home.text]
  if sinks and ("location" in home.text or "document.URL" in home.text):
   cen("[?] DOM sink ache: "+", ".join(sinks)+" (manual check lagbe)",Y)
   rep.add("DOM XSS sinks present","low",", ".join(sinks)+" with location source","Use textContent, sanitize DOM input")
  if urls and not found: cen("[+] Deep probe e XSS/SQLi/SSTI/LFI signature pawa jay nai",G)
 except Exception as e:
  cen("[-] Deep probe fail: "+str(e)[:50],R); mark_missing(d,"deepprobe")
 j,m=rep.save(); cen("Report: "+m,G)
def s30(d):
 sector("30","CMS DETECTION")
 rep=Report(d)
 try:
  r=req_get("https://"+d); body=r.text.lower(); gen=""
  import re as _re
  m=_re.search(r'name=["\']generator["\'][^>]+content=["\']([^"\']+)',r.text,_re.I)
  if m: gen=m.group(1)
  cms=None
  if "wp-content" in body or "wordpress" in gen.lower(): cms="WordPress"
  elif "joomla" in body or "/media/system/js" in body: cms="Joomla"
  elif "drupal" in body or "sites/default/files" in body: cms="Drupal"
  elif "shopify" in body or "cdn.shopify" in body: cms="Shopify"
  elif "wix.com" in body: cms="Wix"
  if cms:
   cen("[+] CMS: "+cms+(" ("+gen+")" if gen else ""),G)
   rep.add("CMS detected: "+cms,"info",gen or "signature in page source","Keep CMS, themes and plugins updated")
   if gen and any(c.isdigit() for c in gen):
    cen("[!] Version prokash pacche: "+gen,Y)
    rep.add("CMS version disclosure","low",gen,"Remove generator meta tag")
   if cms=="WordPress":
    for p in ["/wp-json/wp/v2/users","/xmlrpc.php","/?author=1"]:
     try:
      rr=req_get("https://"+d+p,timeout=8,allow_redirects=False)
      if rr.status_code==200 and ("slug" in rr.text or "XML-RPC" in rr.text):
       cen("[!] "+p+" khola",R)
       rep.add("WordPress exposure "+p,"medium","200 with user/method data","Restrict REST user listing / disable xmlrpc if unused")
      else: cen("[+] "+p+" -> "+str(rr.status_code),G)
     except Exception: pass
  else:
   cen("[*] Porichito CMS signature pawa jay nai (custom site hote pare)",W)
 except Exception as e:
  cen("[-] CMS check fail: "+str(e)[:50],R); mark_missing(d,"cms")
 j,m=rep.save(); cen("Report: "+m,G)
def combined(d, funcs, kind="basic"):
 os.environ["BH_COMBINED"]="1"
 cen("[*] Full scan: pray 300+ request jabe, chhoto hosting-e WAF/limit trigger hote pare",Y)
 import glob as _g, json as _j, os as _o, sys as _sys
 from dataclasses import asdict as _asdict
 before=set(_g.glob("reports/my/"+d+"_*.json"))
 before_all=set(_g.glob("reports/*/*"))
 _prev=sorted(before,key=_o.path.getmtime)[-1] if before else None
 rep=Report(d)
 _lbl={"01":"Network & IP","02":"DNSSEC","03":"Subdomains","04":"Security Headers","05":"Server Fingerprint","06":"Database Exposure","07":"Broken Access Control","08":"API Security","12":"TLS/SSL","13":"Robots & Sitemap","14":"Cookies","15":"CORS","16":"HTTP Methods","17":"Sensitive Files","18":"Email Security (SPF/DKIM/DMARC)","19":"Host Header Injection","20":"Cache Security","21":"Open Redirect","22":"HTTPS Redirect","23":"Directory Listing & Fuzzing","24":"Robots Secrets","25":"Port Scan","26":"JS Secrets","27":"Subdomain Takeover","28":"Recovery Files","29":"Deep Probe","30":"CMS Fingerprint","33":"SQL Injection","34":"XSS","35":"CSRF","36":"SSRF","37":"IDOR/BOLA","38":"Authentication","39":"Session","40":"JWT/OAuth","41":"Reset/2FA","42":"Rate Limiting","43":"File Upload","44":"CmdInj/SSTI","45":"XXE","46":"Traversal/LFI","47":"Clickjacking","48":"CRLF","49":"Mass Assignment","50":"GraphQL","51":"WebSocket","52":"CVE/Library","53":"WAF","54":"Info Disclosure","55":"Business Logic","56":"Git/Backup Leak","57":"Param Discovery","58":"Cache Poisoning","59":"Deserialization"}
 _names={v:k+" "+_lbl.get(k,"") for k,v in SECTORS.items()}
 _ckpt="reports/.checkpoint_"+d+"_"+kind+".json"; _done=[]; _missed=[]
 if _o.path.exists(_ckpt):
  _ans="n" if _o.environ.get("BH_FRESH")=="1" else "y"
  if _ans=="y":
   try:
    _ck=_j.load(open(_ckpt)); _done=_ck.get("done",[])
    for x in _ck.get("findings",[]): rep.add(x["title"],x["severity"],x.get("evidence",""),x.get("recommendation",""),confidence=x.get("confidence","medium"))
    rep.checks=[c for c in _ck.get("checks",[]) if not (c.get("name","").startswith("Sector ") and c.get("status")=="UNKNOWN")]
    _todo=[_names.get(f,f.__name__) for f in funcs if _names.get(f,f.__name__) not in _done]
    cen("Resume: "+str(len(_done))+" ta sector agei shesh. Missing/baki: "+", ".join(_todo),G)
   except Exception: _done=[]
  else:
   _o.remove(_ckpt); cen("Checkpoint batill, notun kore shuru",Y)
 def _save_ckpt():
  _o.makedirs("reports",exist_ok=True)
  _j.dump({"target":d,"mode":__import__("core.report",fromlist=["MODE"]).MODE,"started":__import__("datetime").datetime.now().isoformat(timespec="seconds"),"done":_done,"findings":[_asdict(f) for f in rep.findings],"checks":rep.checks},open(_ckpt,"w"))
 for _round in range(3):
  _missed=[]
  for f in funcs:
   _name=_names.get(f,f.__name__)
   if _name in _done: continue
   _b=set(_g.glob("reports/my/"+d+"_*.json"))
   try: f(d)
   except KeyboardInterrupt:
    _save_ckpt(); cen("Theme gelo. Abar Full Scan dile jekhane themeche sekhan theke resume hobe",Y); return
   except Exception as e:
    rep.add_check("Sector "+_name,"UNKNOWN","error: "+str(e)[:80]); _missed.append(_name); _save_ckpt(); continue
   _fs=[]; _cks=[]
   for _path in sorted(set(_g.glob("reports/my/"+d+"_*.json"))-_b):
    try:
     _doc=_j.load(open(_path)); _fs+=_doc.get("findings",[]); _cks+=_doc.get("checks",[])
    except Exception: pass
   for _c in _cks: rep.add_check(_name+": "+str(_c.get("name","")),_c.get("status","UNKNOWN"),_c.get("detail",""))
   for x in _fs: rep.add(x["title"],x["severity"],x.get("evidence",""),x.get("recommendation",""),confidence=x.get("confidence","medium"))
   _inc=[x for x in _fs if "incomplete" in x["title"].lower()]
   _real=[x for x in _fs if x["severity"]!="info" and x not in _inc]
   rep.add_check("Sector "+_name,"FAIL" if _real else ("UNKNOWN" if (_inc or any(_c.get("status")=="UNKNOWN" for _c in _cks)) else "PASS"),str(len(_real))+" finding(s)"+(", "+str(len(_inc))+" incomplete" if _inc else ""))
   _done.append(_name); _save_ckpt()
  if not _missed: break
  if _round<2:
   cen("Missing sector abar cholbe ("+str(_round+2)+"/3 round): "+", ".join(_missed),Y)
   __import__("time").sleep(10)
 j,m=rep.save(); base=m[:-3]
 if _missed:
  _save_ckpt(); cen("Miss hoise: "+", ".join(_missed)+" | Net thik hole eki command abar dao, shudhu egulo cholbe ar report e jukto hobe",Y)
 elif _o.path.exists(_ckpt): _o.remove(_ckpt)
 _mucha=0
 for _f in set(_g.glob("reports/*/*"))-before_all:
  if _o.path.basename(base) not in _f:
   try: _o.remove(_f); _mucha+=1
   except Exception: pass
 cen("Majher sector file mucha hoise: "+str(_mucha)+" ta, shudhu combined report thaklo",C)
 score,grade=rep.score()
 cen("="*50,C)
 cen("FULL SCAN SHESH. Risk Score: "+str(score)+"/100 Grade "+grade,G)
 cen("Report: "+base+".md",G)
 cen("Client report: reports/client/"+_o.path.basename(base)+"_client.html",G)
 cen("Somadhan report (amar): "+base+"_learn.md",Y) if __import__("os").path.exists(base+"_learn.md") else cen("Mode: shudhu Report (somadhan report banano hoi nai)",Y)
 if _prev:
  try:
   _diff=load_diff(_prev,j); _lines=["Scan Diff vs ager scan","Score: "+str(_diff["score_old"])+" -> "+str(_diff["score_new"])+" | Unchanged: "+str(_diff["unchanged"])]
   _lines+=["+ NEW ["+x["severity"].upper()+"] "+x["title"] for x in _diff["added"]]
   _lines+=["- FIXED ["+x["severity"].upper()+"] "+x["title"] for x in _diff["removed"]]
   if not _diff["added"] and not _diff["removed"]: _lines.append("Kono poriborton nai")
   open(base+"_diff.txt","w").write("\n".join(_lines))
   cen("--- Scan Diff (ager scan er sathe) ---",C)
   for _l in _lines[1:]: cen(_l,G if _l.startswith("-") else R if _l.startswith("+") else W)
   cen("Diff file: "+base+"_diff.txt",W)
  except Exception as e: cen("Diff hoi nai: "+str(e)[:60],Y)
 cen("="*50,C)
 os.environ["BH_COMBINED"]=""
 try:
  from core.capture import take as _take; from core.proof import render as _render
  _pf=_render(_take(),"reports/client/"+_o.path.basename(base),d,rep.created)
  for _p in _pf: cen("Proof image: "+_p,G)
  _take()
 except Exception as _e: cen("Proof image hoi nai: "+str(_e)[:60],Y)
 cen("="*50,C)
 _unk=sorted(set(c["name"][7:] for c in rep.checks if c["name"].startswith("Sector ") and c["status"]=="UNKNOWN")|set(_missed))
 if _unk:
  cen("MISSING SECTOR ("+str(len(_unk))+" ta), report ekhono osompurno:",R)
  for _u in _unk: cen("  - "+_u,R)
  cen("Net thik hole eki scan abar chalao, shudhu egulo cholbe, report ekta-i hobe",Y)
 else: cen("MISSING SECTOR: nai, sob sector complete",G)
SECTORS={"01":s1,"02":s2,"03":s3,"04":s4,"05":s5,"06":s6,"07":s7,"08":s8,"12":s9,"13":s13,"14":s14,"15":s15,"16":s16,"17":s17,"18":s18,"19":s19,"20":s20,"21":s21,"22":s22,"23":s23,"24":s24,"25":s25,"26":s26,"27":s27,"28":s28,"29":s29,"30":s30}
from core.advanced import make_sectors as _mkadv
SECTORS.update(_mkadv(req_get,Report,cen,sector,mark_missing,G,Y,R,W))
BASIC=[s1,s2,s3,s4,s5,s6,s7,s8,s9,s13,s14,s15,s16,s17,s18,s19,s20,s21,s22,s23,s24,s25,s26,s27,s28,s29,s30]
ADVANCED=[SECTORS[str(i)] for i in range(33,60)]
def s60(d): combined(d,ADVANCED,kind="advanced")
def s61(d): combined(d,BASIC+ADVANCED,kind="premium")
SECTORS["60"]=s60; SECTORS["61"]=s61
if len(sys.argv)>1:
 args=sys.argv[1:]
 if args[0] in ("--help","-h"):
  print("BugHunter-Pro v9.0.1")
  print("Usage:")
  print("  python3 final.py [sector] [domain]        old style")
  print("  python3 final.py -d DOMAIN -s SECTOR      flag style")
  print("  python3 final.py -d DOMAIN --full         full scan")
  print("  python3 final.py -d DOMAIN --sectors 04,13  selected sectors, combined report")
  print("  python3 final.py --diff OLD.json NEW.json")
  print("  python3 final.py --apk FILE.apk")
  print("  python3 final.py --source DIR [--cve]")
  print("  python3 final.py --net DOMAIN [--yes]")
  print("  python3 final.py --screenshot DOMAIN")
  print("  python3 final.py --version")
  print("Sectors:", ", ".join(sorted(SECTORS)), "+ 09=basic full")
 elif args[0]=="--apk" and len(args)==2:
  try:
   from core.apk import analyze_apk
   info,issues=analyze_apk(args[1])
   print("Package:",info["package"],info["version"],"| SDK",info["min_sdk"],"->",info["target_sdk"],
         "| files",info["files"],"| dex",len(info["dex"]),"| native",len(info["native_libs"]))
   print("Permissions:",", ".join(info["permissions"]) or "none")
   rep=Report(info["package"] or args[1])
   rep.add("APK inventory","info",info["package"]+" "+info["version"]+" sdk "+str(info["min_sdk"])+"->"+str(info["target_sdk"])+" perms: "+", ".join(info["permissions"]),"Review permissions/components",confidence="high")
   for t,sev,ev in issues: print("[!] ["+sev+"]",t,"-",ev); rep.add(t,sev,ev,"Fix in manifest/code, rebuild, retest with --apk")
   if not issues: print("[+] Kono issue pawa jay nai")
   j,m=rep.save(); print("Report:",m)
  except Exception as e: print("APK fail:",e); sys.exit(2)
 elif args[0]=="--source" and len(args)>=2:
  try:
   import json as _json
   from core.source import scan_dir, parse_deps, sbom, osv_query, match_cves, enrich_osv
   root=args[1]; issues,n=scan_dir(root); deps=parse_deps(root)
   name=os.path.basename(os.path.abspath(root))
   print("Source:",root,"| files",n,"| deps",len(deps),"| issues",len(issues))
   rep=Report(name)
   rep.add("Source inventory","info",str(n)+" files, deps: "+", ".join(d["name"]+" "+(d["version"] or "unpinned") for d in deps),"Pin versions, review SBOM",confidence="high")
   unpinned=[d["name"] for d in deps if not d["version"]]
   if unpinned: issues.append(("Unpinned dependencies","low",", ".join(unpinned)))
   if "--cve" in args and os.environ.get("BH_NO_EXTERNAL")=="1": print("OSV: BH_NO_EXTERNAL=1, dependency list baire pathano holo na")
   elif "--cve" in args and osv_query(deps)["queries"]:
    r=requests.post("https://api.osv.dev/v1/querybatch",json=osv_query(deps),timeout=20)
    cves=match_cves(deps,enrich_osv(r.json(),lambda i: requests.get("https://api.osv.dev/v1/vulns/"+__import__("urllib.parse",fromlist=["quote"]).quote(i,safe=""),timeout=15).json())); print("OSV CVE:",len(cves),"(source OSV.dev)"); issues+=cves
   elif "--cve" in args: print("OSV: pinned version nai, CVE check holo na")
   for t,sev,ev in issues: print("[!] ["+sev+"]",t,"-",ev[:110]); rep.add(t,sev,ev,"Fix, then re-run --source")
   os.makedirs("reports",exist_ok=True)
   sp="reports/sbom_"+__import__("re").sub(r"[^A-Za-z0-9._-]","_",name).strip(".")+".json"; _json.dump(sbom(deps),open(sp,"w"),indent=1); print("SBOM:",sp)
   j,m=rep.save(); print("Report:",m)
  except Exception as e: print("Source fail:",e); sys.exit(2)
 elif args[0]=="--net" and len(args)>=2:
  try:
   import time as _t
   from core.scope_guard import validate
   from core.netinv import PORTS, port_issues, cloud_issues, tls_issues
   from core.tls import probe_versions
   if "--yes" not in args and input("Authorized target? (y/n): ").strip().lower()!="y":
    print("Cancelled"); sys.exit(0)
   host,ips=validate(args[1]); ip=ips[0]
   print("Net inventory:",host,ip,"(21 port, sequential, connect only)")
   openp=[]
   for p in sorted(PORTS):
    _t.sleep(0.2); sk=socket.socket(); sk.settimeout(2)
    try:
     if sk.connect_ex((ip,p))==0: openp.append(p)
    except Exception: pass
    finally: sk.close()
   print("Open:",openp)
   versions=probe_versions(host,ip=ip); print("TLS:",versions)
   cnames={}; nx=set()
   for h in (host,"www."+host if not host.startswith("www.") else host[4:]):
    try:
     for r in dns.resolver.resolve(h,"CNAME",lifetime=5): cnames[h]=str(r.target)
    except Exception: pass
   for h,t in cnames.items():
    try: dns.resolver.resolve(t,"A",lifetime=5)
    except dns.resolver.NXDOMAIN: nx.add(h)
    except Exception: pass
   issues=port_issues(openp)+tls_issues(versions)+cloud_issues(cnames,nx)
   rep=Report(host)
   rep.add("Network inventory","info","IP "+ip+" open "+str(openp)+" TLS "+str(sorted(versions))+" CNAME "+str(cnames),"Confirm intended exposure",confidence="high")
   for t,sev,ev in issues: print("[!] ["+sev+"]",t,"-",ev[:110]); rep.add(t,sev,ev,"Restrict/remove, then re-run --net")
   j,m=rep.save(); print("Report:",m)
  except SystemExit: raise
  except Exception as e: print("Net fail:",e); sys.exit(2)
 elif args[0]=="--authcheck" and len(args)>=2:
  try:
   from core.scope_guard import validate
   from core.authplan import classify_unauth
   if "--yes" not in args and input("Authorized target? (y/n): ").strip().lower()!="y":
    print("Cancelled"); sys.exit(0)
   host,_ips=validate(args[1]); base=baseline_404(host); rep=Report(host)
   paths=["/admin","/admin/","/dashboard","/account","/my-account","/profile","/settings","/orders","/wp-admin/","/administrator/","/cpanel","/phpmyadmin/","/api/me","/api/profile","/api/account","/api/orders"]
   print("Authcheck:",host,"login chara",len(paths),"protected path, GET only")
   for p in paths:
    try:
     r=req_get("https://"+host+p,timeout=8,allow_redirects=False)
     status,sev,reason=classify_unauth(r.status_code,r.headers.get("Location",""),r.text)
     if status=="FAIL" and is_soft404(r.status_code,r.text,base):
      status,sev,reason="UNKNOWN","info","soft-404 page, asol private content na"
     print("["+status+"]",p,r.status_code,reason)
     if status!="PASS":
      rep.add("Unauthenticated access "+p+" ["+status+"]",sev,reason,"Require login server-side, then re-run --authcheck",confidence="high" if status=="FAIL" else "low")
    except Exception as e: print("[UNKNOWN]",p,str(e)[:50])
   j,m=rep.save(); print("Report:",m)
  except SystemExit: raise
  except Exception as e: print("Authcheck fail:",e); sys.exit(2)
 elif args[0]=="--idor" and len(args)>=2:
  try:
   from core.scope_guard import validate
   from core.authplan import compare_access
   if "--yes" not in args and input("Authorized + nijer test account? (y/n): ").strip().lower()!="y":
    print("Cancelled"); sys.exit(0)
   ca,cb=os.environ.get("BH_COOKIE_A",""),os.environ.get("BH_COOKIE_B","")
   if not ca or not cb: print("BH_COOKIE_A ar BH_COOKIE_B env dao (nijer test account)"); sys.exit(2)
   url=args[1]; host,_ips=validate(url)
   ids=args[args.index("--ids")+1].split(",") if "--ids" in args else ["1"]
   import re as _re
   if any(not _re.fullmatch(r"[A-Za-z0-9_-]{1,64}",i.strip()) for i in ids): print("IDOR fail: id te shudhu letter/number/-/_ cholbe"); sys.exit(2)
   rep=Report(host); print("IDOR check:",host,"ids",ids,"GET only, A vs B")
   for i in ids[:20]:
    u=url.replace("{id}",i.strip())
    ra=req_get(u,timeout=8,headers={"Cookie":ca},allow_redirects=False)
    rb=req_get(u,timeout=8,headers={"Cookie":cb},allow_redirects=False)
    status,sev,reason=compare_access(ra.status_code,ra.text,rb.status_code,rb.text)
    print("["+status+"] id="+i,ra.status_code,"vs",rb.status_code,reason)
    if status!="PASS":
     rep.add("IDOR check id="+i+" ["+status+"]",sev,u+" "+reason,"Server-side ownership check, then re-run --idor",confidence="high" if status=="FAIL" else "low")
   j,m=rep.save(); print("Report:",m)
  except SystemExit: raise
  except Exception as e: print("IDOR fail:",e); sys.exit(2)
 elif args[0]=="--diff" and len(args)==3:
  try:
   d=load_diff(args[1],args[2])
   print("Target:",d["target"],"| Score:",d["score_old"],"->",d["score_new"],"| Unchanged:",d["unchanged"])
   for f in d["added"]: print("+ NEW ["+f["severity"].upper()+"]",f["title"])
   for f in d["removed"]: print("- FIXED ["+f["severity"].upper()+"]",f["title"])
   if not d["added"] and not d["removed"]: print("Kono poriborton nai")
   import json as _j
   from core.compare import compare as _cmp, render as _ren
   print(_ren(_cmp(_j.load(open(args[1])),_j.load(open(args[2])))))
  except Exception as e: print("Diff fail:",e); sys.exit(2)
 elif args[0]=="--screenshot" and len(args)==2:
  path,msg=capture_screenshot(dom(args[1])); print("Screenshot:",path) if path else print("Screenshot hoy nai:",msg)
 elif args[0]=="--doctor":
  from core.doctor import doctor; print(doctor())
 elif args[0] in ("--version","-v"):
  print("BugHunter-Pro v9.0.1")
 else:
  domain=None; sec=None; full=False; secs=None; i=0
  while i<len(args):
   a=args[i]
   if a in ("-d","--domain") and i+1<len(args): domain=args[i+1]; i+=2
   elif a in ("-s","--sector") and i+1<len(args): sec=args[i+1]; i+=2
   elif a=="--full": full=True; i+=1
   elif a=="--yes": _YES=True; i+=1
   elif a=="--mode" and i+1<len(args):
    from core.report import set_mode as _sm; _sm(args[i+1]); i+=2
   elif a=="--level" and i+1<len(args):
    from core.levels import normalize as _nl; os.environ["BH_LEVEL"]=_nl(args[i+1]); print("Level:",os.environ["BH_LEVEL"],"(safety rules same)"); i+=2
   elif a=="--sectors" and i+1<len(args): secs=[x.strip().zfill(2) for x in args[i+1].split(",")]; i+=2
   elif a.zfill(2) in SECTORS or a=="09": sec=a; i+=1
   elif domain is None: domain=a; i+=1
   else: i+=1
  if domain and secs:
   combined(dom(domain),[SECTORS[x] for x in secs if x in SECTORS])
  elif domain and (full or sec=="09"):
   d=dom(domain)
   combined(d,[s1,s2,s3,s4,s5,s6,s7,s8,s9,s13,s14,s15,s16,s17,s18,s19,s20,s21,s22,s23,s24,s25,s26,s27,s28,s29,s30])
  elif domain and sec and sec.zfill(2) in SECTORS:
   SECTORS[sec.zfill(2)](dom(domain))
  else:
   print("Bhull usage. python3 final.py --help dekho"); sys.exit(2)
 sys.exit(0)
while True:
 banner()
 try: ch=input(Y+"[~] Choose an option: "+X).zfill(2)
 except (EOFError, KeyboardInterrupt): break
 if ch=="00": break
 elif ch=="11": cen("BugHunter-Pro v9.0.1 - 54 scan sectors (01-30 basic + 33-59 advanced, advanced not in Full Scan) + Basic Full Scan, Report, About, Resume, Performance, JSON/MD/HTML reports",C)
 elif ch=="10":
  import glob, os, shutil
  def latest(pat):
   f = sorted(glob.glob(pat), key=os.path.getmtime)
   return f[-1] if f else None
  def download(path, kind):
   import re
   stamp = re.search(r"(\d{8}_\d{6})", os.path.basename(path))
   ext = ".html" if kind == "Client" else ".md"
   name = kind + "_Report" + ("_" + stamp.group(1) if stamp else "") + ext
   _dl=os.path.expanduser("~/Downloads")
   if not os.path.isdir(os.path.expanduser("~/storage")): os.makedirs(_dl,exist_ok=True)
   for dest in [os.path.expanduser("~/storage/downloads"), "/sdcard/Download", _dl]:
    if os.path.isdir(dest):
     for old_f in glob.glob(os.path.join(dest, kind + "_Report_*")):
      if os.path.basename(old_f) != name and re.fullmatch(kind + r"_Report_\d{8}_\d{6}" + re.escape(ext), os.path.basename(old_f)):
       os.remove(old_f)
     shutil.copy(path, os.path.join(dest, name))
     cen("Download hoise: " + os.path.join(dest, name), G)
     return
   cen("Download folder pai nai. Termux hole termux-setup-storage chalao", Y)
  while True:
   cen("=== Report ===", C)
   import re as _re
   _files = glob.glob("reports/*/*")
   _scans = {m.group(1) for f in _files for m in [_re.search(r"(\d{8}_\d{6})", f)] if m}
   from core.session import list_incomplete as _li2
   for _x in _li2(): cen("!! OSOMMPURNO: "+_x["target"]+" sector "+str(_x["sector"])+" - menu 31 Resume",R)
   cen("Mot scan joma: " + str(len(_scans)) + " ta | Mot file: " + str(len(_files)) + " ta", C)
   cen("1. Client Report", W)
   cen("2. Learning Report (amar)", W)
   cen("3. Purono report muche felo (shudhu latest thakbe)", W)
   from core.report_trash import purge_old as _po, days_left as _dl
   _po(); _left=_dl()
   cen("4. Sob report DELETE (trash e jabe, 3 din por auto muchbe)", R)
   cen("5. Recovery (trash theke ferot"+((" - "+str(_left)+" din baki") if _left is not None else " - trash khali")+")", G)
   cen("0. Back", W)
   try: r = input(Y+"[~] Choose: "+X).strip()
   except (EOFError, KeyboardInterrupt): break
   if r == "0" or r == "":
    break
   if r in ("4","5"):
    from core.report_trash import delete_all as _da, recover as _rc
    if r == "5":
     _n=_rc(); cen(str(_n)+" ta file ferot asche" if _n else "Trash khali, ferot anar kichu nai", G if _n else Y); continue
    cen("SOB report trash e jabe. 3 diner moddhe Recovery diye ferot ana jabe, tarpor auto delete.", Y)
    try: sure = input(Y+"[~] Sure? (y/n): "+X).strip().lower()
    except (EOFError, KeyboardInterrupt): sure = "n"
    if sure == "y":
     _n,_b=_da(); cen(str(_n)+" ta file trash e gese" if _n else "Delete korar moto report nai", G if _n else Y)
    else: cen("Batill, kichu delete hoi nai", Y)
    continue
   if r == "3":
    import re
    files = [f for f in glob.glob("reports/*/*") if os.path.isfile(f)]
    stamps = sorted({m.group(1) for f in files for m in [re.search(r"(\d{8}_\d{6})", f)] if m})
    if len(stamps) <= 1:
     cen("Muchar moto purono report nai", Y); continue
    keep = stamps[-1]
    purono = [f for f in files if keep not in f]
    cen(str(len(purono)) + " ta purono file muchbe, latest (" + keep + ") thakbe", Y)
    try: sure = input(Y+"[~] Sure? (y/n): "+X).strip().lower()
    except (EOFError, KeyboardInterrupt): sure = "n"
    if sure == "y":
     for f in purono: os.remove(f)
     cen("Muche gese: " + str(len(purono)) + " ta file", G)
    else:
     cen("Batill, kichu mucha hoi nai", Y)
    continue
   if r == "1":
    path, kind = latest("reports/client/*_client.html"), "Client"
   elif r == "2":
    path, kind = latest("reports/my/*_learn.md"), "Learning"
   else:
    cen("Bhull number", R); continue
   if not path:
    cen(kind + " report nai, age scan chalao", Y); continue
   while True:
    cen(kind + ": " + os.path.basename(path), C)
    cen("1. See (dekho)", W)
    cen("2. Download (Downloads folder e)", W)
    cen("0. Back", W)
    try: a = input(Y+"[~] Choose: "+X).strip()
    except (EOFError, KeyboardInterrupt): a = "0"
    if a == "0" or a == "":
     break
    elif a == "1":
     if kind == "Client":
      _op=shutil.which("termux-open") or shutil.which("xdg-open") or shutil.which("open")
      if _op: subprocess.run([_op,path],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
      elif hasattr(os,"startfile"): os.startfile(path)
      cen("Browser e khula hoise", G)
     else:
      print(open(path).read())
    elif a == "2":
     download(path, kind)
    else:
     cen("Bhull number", R)
 elif ch=="31": resume_menu()
 elif ch=="32": perf_menu()
 elif ch in ["01","02","03","04","05","06","07","08","09","12","13","14","15","16","17","18","19","20","21","22","23","24","25","26","27","28","29","30"]+[str(i) for i in range(33,62)]:
  _mode=ask_mode()
  if _mode is None: continue
  d=dom()
  if ch in ("09","60","61"):
   import time as _t
   from core.session import start as _st, finish as _fi, record_perf as _rp
   _st(d,ch,_mode); _t0=_t.time()
   if ch=="09": combined(d,BASIC)
   elif ch=="60": combined(d,ADVANCED,kind="advanced")
   else: combined(d,BASIC+ADVANCED,kind="premium")
   from core.session import list_incomplete as _li
   if any(x["target"]==d and x["kind"]=="full" for x in _li()):
    _rp(d,ch,_t.time()-_t0,False)
   else:
    _fi(d,ch); _rp(d,ch,_t.time()-_t0,True)
  else:
   run_wrapped(ch,SECTORS[ch],d,_mode)
 else: cen("Bhull number",R)
 input(P+"\nEnter dile menu..."+X)
