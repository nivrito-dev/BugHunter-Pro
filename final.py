import sys,requests,socket,dns.resolver,os,shutil,ssl
from datetime import datetime,timezone
dns.resolver.default_resolver=dns.resolver.Resolver(configure=False)
dns.resolver.default_resolver.nameservers=["8.8.8.8","1.1.1.1"]
R="\033[91m";G="\033[92m";Y="\033[93m";C="\033[96m";P="\033[95m";W="\033[97m";X="\033[0m"
def cen(t,col=""):
 w=shutil.get_terminal_size().columns
 print(col+t.center(w)+X)
def menu():
 items=[
  ("01","Network & IP",W),("02","DNSSEC Check",W),
  ("03","Subdomain Finder",W),("04","Security Headers",W),
  ("05","Server Sector",C),("06","Database Sector",C),
  ("07","Broken Sector",C),("08","App / API Sector",C),
  ("09","Full Scan",G),("10","Report Dekho",W),
  ("11","About",W),("12","SSL Checker",W),("13","Robots/Sitemap",W),("14","Cookie Checker",W),("15","CORS Checker",W),("16","HTTP Methods",W),("17","Sensitive Files",W),("18","Email Security",W),("19","CORS Check",W),("20","Cookie Security",W),("21","Open Redirect",W),("22","HTTP Methods",W),("23","Directory Listing",W),("24","Robots Secrets",W),("00","Exit",R)]
 w=shutil.get_terminal_size().columns
 bw=min(w-4,46); pad=" "*((w-bw)//2); inner=bw-2
 print(pad+C+"╔"+"═"*(bw-2)+"╗"+X)
 print(pad+C+"║"+X+G+"  BugHunter-Pro v7.0 - SELECT SECTOR".ljust(inner)+X+C+"║"+X)
 print(pad+C+"╠"+"═"*(bw-2)+"╣"+X)
 for n,t,col in items:
  if n=="09": print(pad+C+"╟"+"─"*(bw-2)+"╢"+X)
  row=f"[{n}]  {t}"
  print(pad+C+"║"+X+" "+col+row.ljust(inner-1)+X+C+"║"+X)
 print(pad+C+"╚"+"═"*(bw-2)+"╝"+X)
def banner():
 os.system("clear")
 cen("██████╗ ██╗   ██╗ ██████╗",R)
 cen("██╔══██╗██║   ██║██╔════╝",R)
 cen("██████╔╝██║   ██║██║  ███╗",Y)
 cen("██╔══██╗██║   ██║██║   ██║",Y)
 cen("██████╔╝╚██████╔╝╚██████╔╝",G)
 cen("╚═════╝  ╚═════╝  ╚═════╝",G)
 cen("HUNTER-PRO v6 FINAL",C)
 cen("--------------------------------",C)
 cen("Github: github.com/nivrito-dev",G)
 cen("Made For Bug Bounty",P)
 cen("--------------------------------",C)
 menu()
 cen("--------------------------------",C)
def sector(n,t): cen(f"==== [ {n} ] {t} ====",P)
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
        if input(Y+"Authorized target? (y/n): "+X).strip().lower() != "y":
            cen("[-] Cancelled", R); continue
        return host
def s1(d):
 sector("01","NETWORK")
 try:
  ip=socket.gethostbyname(d);cen("[+] IP: "+ip,G)
  try: cen("[+] Reverse: "+socket.gethostbyaddr(ip)[0],G)
  except: cen("[-] Reverse nai",Y)
 except: cen("[-] IP nai",R)
def s2(d):
 sector("02","DNSSEC")
 try:
  dns.resolver.resolve(d,'DNSKEY');cen("[+] DNSSEC ON",G)
 except: cen("[!] DNSSEC OFF",R)
def s3(d):
 sector("03","SUBDOMAIN")
 try:
  r=requests.get("https://crt.sh/?q=%25."+d+"&output=json",timeout=15)
  subs=set(e['name_value'] for e in r.json())
  cen("[+] Paoya geche: "+str(len(subs)),G)
  for s in list(subs)[:15]: cen("- "+s,C)
 except: cen("[-] Pawa jay nai",R)
from core.report import Report
from core.http_client import SafeClient
def s4(d):
 sector("04","HEADERS")
 rep=Report(d)
 try:
  r=SafeClient(d).get("https://"+d)
  cen("Status: "+str(r.status_code),W)
  for h in ["Strict-Transport-Security","Content-Security-Policy","X-Frame-Options","X-Content-Type-Options","Referrer-Policy"]:
   cen(("OK " if h in r.headers else "X ")+h,G if h in r.headers else R)
   if h not in r.headers: rep.add("Missing "+h,"medium","Header absent","Add "+h+" header")
  j,m=rep.save(); cen("Report: "+m,G)
 except: cen("[-] Site khule na",R)
def s5(d):
 sector("05","SERVER")
 try:
  r=SafeClient(d).get("https://"+d)
  cen("Server: "+r.headers.get("Server","Hidden"),Y)
  cen("Powered: "+r.headers.get("X-Powered-By","Hidden"),Y)
  if "Index of /" in r.text: cen("[!] Directory Listing ON",R)
  else: cen("[+] Directory Listing OFF",G)
 except: cen("[-] Error",R)
def s6(d):
 sector("06","DATABASE")
 rep=Report(d)
 for p in ["/.env","/config.php","/backup.sql","/robots.txt"]:
  try:
   r=SafeClient(d).head("https://"+d+p)
   cen(p+" -> "+str(r.status_code),R if r.status_code==200 else G)
   if r.status_code==200 and p!="/robots.txt": rep.add("Sensitive file exposed: "+p,"high","HEAD "+p+" returned 200","Remove or block "+p)
  except: cen(p+" -> error",Y)
 j,m=rep.save(); cen("Report: "+m,G)
 cen("200 mane file khola ache, report koro",Y)
def s7(d):
 sector("07","BROKEN")
 for p in ["/admin","/dashboard","/login"]:
  try:
   r=SafeClient(d).head("https://"+d+p)
   cen(p+" -> "+str(r.status_code),Y)
  except: cen(p+" -> error",Y)
 cen("[ ] Login chara admin khole kina nije dekho",P)
 cen("[ ] Onner ID diye dhoka jay kina dekho",P)
def s8(d):
 sector("08","APP / API")
 cen("App er API domain diye scan hocche",C)
 s4(d);s5(d)
 cen("[ ] Login chara API data dey kina dekho",P)
 cen("[ ] API Key fash hocche kina dekho",P)
def s9(d):
 sector("12","SSL CHECKER")
 rep=Report(d)
 try:
  ctx=ssl.create_default_context()
  with socket.create_connection((d,443),timeout=5) as sock:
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
  j,m=rep.save(); cen("Report: "+m,G)
 except Exception as e: cen("[-] SSL check fail: "+str(e)[:60],R)
def s13(d):
 sector("13","ROBOTS / SITEMAP CHECKER")
 rep=Report(d)
 for path in ["/robots.txt","/sitemap.xml","/.well-known/security.txt"]:
  try:
   r=requests.get("https://"+d+path,timeout=5,headers={"User-Agent":"BugHunter-Pro"})
   if r.status_code==200:
    cen("[+] "+path+" paowa geche ("+str(len(r.text))+" bytes)",G)
    if path=="/robots.txt":
     for line in r.text.splitlines():
      if line.lower().startswith("disallow:") and len(line)>10:
       cen("    "+line.strip()[:60],Y)
       rep.add("robots.txt disallow path","info",line.strip(),"Check if sensitive path exposed in robots.txt")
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
  r=requests.get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"})
  raw=r.headers.get("Set-Cookie","")
  if not raw:
   cen("[-] Kono cookie set kore nai",Y)
  else:
   cookies=[c.strip() for c in raw.split(", ") if "=" in c.split(";")[0]]
   cen(str(len(cookies))+" ta cookie paowa geche",W)
   for c in cookies:
    name=c.split("=")[0].strip()
    low=c.lower()
    flags=[]
    for flag,sev in [("secure","medium"),("httponly","medium"),("samesite","low")]:
     if flag in low: flags.append(flag+"=YES")
     else:
      flags.append(flag+"=NO")
      rep.add("Cookie missing "+flag,sev,name,"Set "+flag+" flag on cookie "+name)
    cen(name[:30]+" -> "+" ".join(flags),G if "NO" not in " ".join(flags) else R)
 except Exception as e: cen("[-] Cookie check fail: "+str(e)[:50],R)
 j,m=rep.save(); cen("Report: "+m,G)
def s15(d):
 sector("15","CORS CHECKER")
 rep=Report(d)
 evil="https://evil.example.com"
 try:
  r=requests.get("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro","Origin":evil})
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
 except Exception as e: cen("[-] CORS check fail: "+str(e)[:50],R)
 j,m=rep.save(); cen("Report: "+m,G)
def s16(d):
 sector("16","HTTP METHODS CHECKER")
 rep=Report(d)
 try:
  r=requests.options("https://"+d,timeout=8,headers={"User-Agent":"BugHunter-Pro"})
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
 except Exception as e: cen("[-] Methods check fail: "+str(e)[:50],R)
 j,m=rep.save(); cen("Report: "+m,G)
def s17(d):
 sector("17","SENSITIVE FILES CHECKER")
 rep=Report(d)
 paths=["/.env","/.git/config","/.DS_Store","/wp-config.php.bak","/config.php.bak","/backup.zip","/phpinfo.php","/adminer.php"]
 try:
  base=requests.head("https://"+d+"/bughunter-nonexistent-xyz123",timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
  cen("Baseline (fake path): "+str(base.status_code),W)
  for p in paths:
   try:
    r=requests.head("https://"+d+p,timeout=8,headers={"User-Agent":"BugHunter-Pro"},allow_redirects=False)
    if r.status_code==200 and base.status_code!=200:
     cen("[!] "+p+" KHOLA ACHE!",R)
     rep.add("Sensitive file exposed","high",p+" returned 200","Remove or block access to "+p)
    elif r.status_code in (401,403):
     cen("[*] "+p+" ache kintu blocked ("+str(r.status_code)+")",Y)
    else:
     cen("[+] "+p+" nai ("+str(r.status_code)+")",G)
   except Exception as e: cen("[-] "+p+" fail",R)
 except Exception as e: cen("[-] Sensitive check fail: "+str(e)[:50],R)
 j,m=rep.save(); cen("Report: "+m,G)
def s18(d):
 sector("18","EMAIL SECURITY (SPF/DMARC)")
 rep=Report(d)
 def txt_lookup(name):
  r=requests.get("https://dns.google/resolve",params={"name":name,"type":"TXT"},timeout=8)
  return [a["data"].strip('"').replace('" "','') for a in r.json().get("Answer",[])]
 try:
  txts=txt_lookup(d)
  if False:
   pass
  spf=[t for t in txts if t.lower().startswith("v=spf1")]
  if spf:
   cen("[+] SPF ache: "+spf[0][:70],G)
   if "+all" in spf[0]:
    cen("[!] SPF +all, keu mail pathate parbe!",R)
    rep.add("SPF +all allows anyone","high",spf[0],"Use -all or ~all")
  else:
   cen("[-] SPF nai!",R)
   rep.add("Missing SPF record","medium","No v=spf1 TXT","Add SPF record")
  dmarc=txt_lookup("_dmarc."+d)
  dm=[t for t in dmarc if "v=dmarc1" in t.lower()]
  if dm:
   cen("[+] DMARC ache: "+dm[0][:70],G)
   if "p=none" in dm[0].lower():
    cen("[*] DMARC p=none, sudhu monitoring",Y)
    rep.add("DMARC policy none","low",dm[0],"Move to p=quarantine or p=reject")
  else:
   cen("[-] DMARC nai!",R)
   rep.add("Missing DMARC record","medium","No _dmarc TXT","Add DMARC record")
 except Exception as e: cen("[-] Email check fail: "+str(e)[:50],R)
 j,m=rep.save(); cen("Report: "+m,G)
def s19(d):
 sector("19","CORS CHECK")
 rep=Report(d)
 evil="https://evil.example.com"
 for scheme in ("https","http"):
  try:
   r=requests.get(scheme+"://"+d,headers={"Origin":evil,"User-Agent":"BugHunter-Pro"},timeout=8,allow_redirects=False)
   acao=r.headers.get("Access-Control-Allow-Origin","")
   acac=r.headers.get("Access-Control-Allow-Credentials","")
   if acao==evil:
    cen("[!] "+scheme+": Origin reflect kore!",R)
    sev="critical" if acac.lower()=="true" else "high"
    rep.add("CORS reflects arbitrary origin",sev,scheme+" ACAO="+acao+" ACAC="+acac,"Whitelist trusted origins only")
   elif acao=="*":
    cen("[*] "+scheme+": ACAO * (wildcard)",Y)
    if acac.lower()=="true":
     rep.add("CORS wildcard with credentials","high",scheme+" ACAO=* ACAC=true","Never combine * with credentials")
   elif acao:
    cen("[+] "+scheme+": ACAO fixed: "+acao[:50],G)
   else:
    cen("[+] "+scheme+": CORS header nai, safe",G)
  except Exception as e: cen("[-] "+scheme+" fail: "+str(e)[:40],R)
 j,m=rep.save(); cen("Report: "+m,G)
def s20(d):
 sector("20","COOKIE SECURITY")
 rep=Report(d)
 try:
  r=requests.get("https://"+d,headers={"User-Agent":"BugHunter-Pro"},timeout=8)
  raw=r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers,"getlist") else []
  if not raw and "Set-Cookie" in r.headers: raw=[r.headers["Set-Cookie"]]
  if not raw: cen("[*] Kono cookie set kore nai",Y)
  for c in raw:
   name=c.split("=")[0].strip()
   low=c.lower()
   missing=[f for f in ("httponly","secure","samesite") if f not in low]
   if missing:
    cen("[!] "+name+": missing "+", ".join(missing),R)
    rep.add("Cookie missing flags: "+name,"medium",c[:120],"Add HttpOnly, Secure, SameSite")
   else:
    cen("[+] "+name+": sob flag ache",G)
 except Exception as e: cen("[-] Cookie check fail: "+str(e)[:50],R)
 j,m=rep.save(); cen("Report: "+m,G)
def s21(d):
 sector("21","OPEN REDIRECT")
 rep=Report(d)
 params=["next","url","redirect","return","returnUrl","goto","dest","continue","target","redir"]
 evil="https://evil.example.com/"
 found=0
 for p in params:
  try:
   r=requests.get("https://"+d+"/?"+p+"="+evil,headers={"User-Agent":"BugHunter-Pro"},timeout=8,allow_redirects=False)
   loc=r.headers.get("Location","")
   if "evil.example.com" in loc:
    cen("[!] ?"+p+"= diye redirect hoy!",R); found+=1
    rep.add("Open redirect via "+p,"medium","Location: "+loc,"Whitelist relative paths only")
  except Exception: pass
 if not found: cen("[+] Open redirect pawa jay nai",G)
 j,m=rep.save(); cen("Report: "+m,G)
def s22(d):
 sector("22","HTTP METHODS")
 rep=Report(d)
 try:
  r=requests.options("https://"+d,headers={"User-Agent":"BugHunter-Pro"},timeout=8)
  allow=r.headers.get("Allow","")
  cen("[*] Allow: "+(allow or "header nai"),Y)
  for m in ("TRACE","PUT","DELETE","CONNECT"):
   if m in allow.upper():
    cen("[!] "+m+" method chalu!",R)
    rep.add("Dangerous HTTP method "+m,"medium","Allow: "+allow,"Disable "+m)
  r2=requests.request("TRACE","https://"+d,headers={"User-Agent":"BugHunter-Pro","X-Test":"bughunter"},timeout=8)
  if r2.status_code==200 and "bughunter" in r2.text:
   cen("[!] TRACE kaj kore, XST possible!",R)
   rep.add("TRACE enabled (XST)","medium","TRACE echoed header","Disable TRACE method")
  else:
   cen("[+] TRACE bondho ("+str(r2.status_code)+")",G)
 except Exception as e: cen("[-] Methods fail: "+str(e)[:50],R)
 j,m=rep.save(); cen("Report: "+m,G)
def s23(d):
 sector("23","DIRECTORY LISTING")
 rep=Report(d)
 paths=["/uploads/","/files/","/backup/","/backups/","/images/","/assets/","/static/","/data/","/docs/","/private/","/tmp/","/logs/"]
 found=0
 for p in paths:
  try:
   r=requests.get("https://"+d+p,headers={"User-Agent":"BugHunter-Pro"},timeout=8)
   if r.status_code==200 and ("Index of" in r.text or "Parent Directory" in r.text):
    cen("[!] Listing khola: "+p,R); found+=1
    rep.add("Directory listing enabled "+p,"medium","Index of page at "+p,"Disable autoindex")
  except Exception: pass
 if not found: cen("[+] Directory listing pawa jay nai",G)
 j,m=rep.save(); cen("Report: "+m,G)
def s24(d):
 sector("24","ROBOTS.TXT ANALYSIS")
 rep=Report(d)
 try:
  r=requests.get("https://"+d+"/robots.txt",headers={"User-Agent":"BugHunter-Pro"},timeout=8)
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
 except Exception as e: cen("[-] Robots fail: "+str(e)[:50],R)
 j,m=rep.save(); cen("Report: "+m,G)
SECTORS={"01":s1,"02":s2,"03":s3,"04":s4,"05":s5,"06":s6,"07":s7,"08":s8,"12":s9,"13":s13,"14":s14,"15":s15,"16":s16,"17":s17,"18":s18,"19":s19,"20":s20,"21":s21,"22":s22,"23":s23,"24":s24}
if len(sys.argv)>1:
 arg=sys.argv[1]
 if arg in ("--help","-h"):
  print("Usage: python3 final.py [sector] [domain]")
  print("Example: python3 final.py 12 example.com")
  print("Sectors:", ", ".join(sorted(SECTORS)))
 elif arg in ("--version","-v"):
  print("BugHunter-Pro v7.0")
 elif arg.zfill(2) in SECTORS and len(sys.argv)>2:
  d=dom(sys.argv[2])
  SECTORS[arg.zfill(2)](d)
 else:
  print("Bhull usage. python3 final.py --help dekho")
 sys.exit(0)
while True:
 banner()
 ch=input(Y+"[~] Choose an option:: "+X).zfill(2)
 if ch=="00": break
 elif ch=="11": cen("BugHunter-Pro v7.0 - 21 scan sectors, JSON/MD/HTML reports",C)
 elif ch=="10":
  try: print(open(sorted(__import__("glob").glob("reports/*.md"))[-1]).read())
  except: cen("Report nai",Y)
 elif ch in ["01","02","03","04","05","06","07","08","09","12","13","14","15","16","17","18","19","20","21","22","23","24"]:
  d=dom()
  if ch=="01": s1(d)
  elif ch=="02": s2(d)
  elif ch=="03": s3(d)
  elif ch=="04": s4(d)
  elif ch=="05": s5(d)
  elif ch=="06": s6(d)
  elif ch=="07": s7(d)
  elif ch=="08": s8(d)
  elif ch=="12": s9(d)
  elif ch=="13": s13(d)
  elif ch=="14": s14(d)
  elif ch=="15": s15(d)
  elif ch=="16": s16(d)
  elif ch=="17": s17(d)
  elif ch=="18": s18(d)
  elif ch=="19": s19(d)
  elif ch=="20": s20(d)
  elif ch=="21": s21(d)
  elif ch=="22": s22(d)
  elif ch=="23": s23(d)
  elif ch=="24": s24(d)
  elif ch=="09":
   for f in [s1,s2,s3,s4,s5,s6,s7,s9,s13,s14,s15,s16,s17,s18,s19,s20,s21,s22,s23,s24]: f(d)
  else:
   s1(d);s2(d);s3(d);s4(d);s5(d);s6(d);s7(d);s8(d)
   open("report.txt","w").write("Target: "+d+"\nFull Scan Done")
   cen("DONE! report save hoise",G)
 else: cen("Bhull number",R)
 input(P+"\nEnter dile menu..."+X)
