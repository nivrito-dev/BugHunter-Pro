import requests, socket, ssl, json, re, os, sys
from datetime import datetime
from urllib.parse import urlparse

R="\033[91m"; G="\033[92m"; Y="\033[93m"; B="\033[94m"; C="\033[96m"; W="\033[0m"; BO="\033[1m"
requests.packages.urllib3.disable_warnings()
H={"User-Agent":"Mozilla/5.0 BugHunter-Pro/5.0"}
findings=[]; score=100

def clean(d):
  d=d.strip().lower()
  d=d.replace("https://","").replace("http://","").split("/")[0].split(":")[0]
  return d
def head(t): print(f"\n{C}{BO}[*] {t}{W}")
def ok(t): print(f"{G}[+] {t}{W}")
def bad(t,pts=5):
  global score; score-=pts; findings.append(t); print(f"{R}[-] {t}{W}")
def info(k,v): print(f"{Y}{k}:{W} {v}")
def get_ip(d):
  try: return socket.gethostbyname(d)
  except: return None

def ip_geo(d):
  head("IP Geolocation + ASN")
  ip=get_ip(d)
  if not ip: bad("IP not found",10); return
  info("Domain",d); info("IP",ip)
  try:
    j=requests.get(f"http://ip-api.com/json/{ip}",headers=H,timeout=10).json()
    for k in ["country","regionName","city","isp","org","as","timezone"]:
      if j.get(k): info(k,j[k])
    if j.get("proxy"): info("Proxy/VPN","Yes")
    if j.get("hosting"): info("Hosting/DC","Yes")
  except Exception as e: print("Geo error:",e)
  return ip

def reverse_ip(d):
  head("Reverse IP Lookup")
  ip=get_ip(d)
  if not ip: return
  try:
    t=requests.get(f"https://api.hackertarget.com/reverseiplookup/?q={ip}",headers=H,timeout=15).text
    lines=[x for x in t.splitlines() if x and "error" not in x.lower()]
    if lines:
      ok(f"Found on same server: {len(lines)}sites")
      for x in lines[:30]: print(" -",x)
    else: print("No sites found (normal behind Cloudflare)")
  except Exception as e: print("Error:",e)

def dns_txt(name):
  try:
    j=requests.get(f"https://dns.google/resolve?name={name}&type=TXT",headers=H,timeout=10).json()
    return [a["data"].strip('"') for a in j.get("Answer",[])]
  except: return []

def subdomains_crt(d):
  head("Subdomains (crt.sh)")
  subs=set()
  try:
    j=requests.get(f"https://crt.sh/?q=%25.{d}&output=json",headers=H,timeout=25).json()
    for x in j:
      for s in x.get("name_value","").splitlines():
        s=s.strip().lower().replace("*.","")
        if s.endswith(d): subs.add(s)
  except Exception as e: print("crt.sh slow/error:",e)
  if subs:
    ok(f"{len(subs)}subdomains found")
    for s in sorted(subs)[:50]: print(" -",s)
    with open(f"subs_{d}.txt","w") as f: f.write("\n".join(sorted(subs)))
    ok(f"Saved: subs_{d}.txt")
  else: print("No subdomains found")
  return subs

def email_security(d):
  head("Email Security (SPF / DMARC)")
  txt=dns_txt(d)
  spf=[x for x in txt if x.startswith("v=spf1")]
  if spf: ok("SPF found: "+spf[0][:100])
  else: bad("SPF missing, email spoofing possible",10)
  dm=dns_txt("_dmarc."+d)
  dmarc=[x for x in dm if x.startswith("v=DMARC1")]
  if dmarc:
    ok("DMARC found: "+dmarc[0][:100])
    if "p=none" in dmarc[0]: bad("DMARC p=none, monitoring only",5)
  else: bad("DMARC missing, spoofing risk",10)

def waf_headers(d):
  head("WAF + Security Headers")
  try:
    r=requests.get("https://"+d,headers=H,timeout=12,verify=False)
  except:
    r=requests.get("http://"+d,headers=H,timeout=12)
  info("Status",r.status_code)
  srv=r.headers.get("Server","Hidden"); info("Server",srv)
  waf="Not detected"
  hd=str(r.headers).lower()
  for name,sign in [("Cloudflare","cloudflare"),("Akamai","akamai"),("Sucuri","sucuri"),("Imperva","imperva"),("AWS WAF","awselb")]:
    if sign in hd or sign in srv.lower(): waf=name
  info("WAF/CDN",waf)
  checks=["Strict-Transport-Security","Content-Security-Policy","X-Frame-Options","X-Content-Type-Options","Referrer-Policy","Permissions-Policy"]
  for h in checks:
    if h in r.headers: ok(h+" present")
    else: bad(h+" missing",5)
  c=r.headers.get("Set-Cookie","")
  if c:
    if "Secure" not in c: bad("Cookie- Secure flag missing",5)
    if "HttpOnly" not in c: bad("Cookie- HttpOnly flag missing",5)
  return r

def wayback_robots(d):
  head("Wayback + Robots/Sitemap")
  try:
    j=requests.get(f"http://archive.org/wayback/available?url={d}",headers=H,timeout=10).json()
    s=j.get("archived_snapshots",{}).get("closest",{})
    if s: ok(" present: "+s.get("timestamp","")+" "+s.get("url",""))
    else: print("Wayback-  missing")
  except: print("Wayback error")
  for p in ["/robots.txt","/sitemap.xml","/.well-known/security.txt"]:
    try:
      r=requests.get("https://"+d+p,headers=H,timeout=8,verify=False)
      if r.status_code==200:
        ok(p+" found")
        for line in r.text.splitlines()[:10]:
          if "Disallow" in line or "Allow" in line: print("  ",line)
      else: print(f"[-] {p} missing ({r.status_code})")
    except: pass

def ssl_check(d):
  head("SSL Certificate")
  try:
    ctx=ssl.create_default_context()
    with socket.create_connection((d,443),timeout=8) as s:
      with ctx.wrap_socket(s,server_hostname=d) as ss:
        cert=ss.getpeercert()
    info("Expires",cert.get("notAfter"))
    info("Issuer",dict(x[0] for x in cert.get("issuer",[])).get("organizationName"))
    ok("SSL present")
  except Exception as e: bad("SSL problem: "+str(e)[:80],10)

def report(d):
  global score; score=max(0,score)
  grade="A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F"
  head("FINAL REPORT")
  print(f"{BO}Target:{W} {d}")
  print(f"{BO}Security Score:{W} {score}/100 Grade: {grade}")
  if findings:
    print(f"\n{R}  found:{W}")
    for i,f in enumerate(findings,1): print(f" {i}. {f}")
  else: ok("No major problems found")
  name=f"report_{d}.html"
  items="".join(f"<li>{x}</li>" for x in findings) or "<li>No major issue found</li>"
  html=f"<html><head><meta charset='utf-8'><title>BugHunter-Pro Report</title><style>body{{background:#0d1117;color:#e6edf3;font-family:sans-serif;padding:20px}}h1{{color:#ff4757}}.score{{font-size:32px;color:#2ed573}}</style></head><body><h1>BugHunter-Pro v5</h1><p>Target: {d}</p><p>{datetime.now()}</p><p class='score'>{score}/100 (Grade {grade})</p><h2>Findings</h2><ul>{items}</ul><p>By nivrito-dev</p></body></html>"
  open(name,"w").write(html)
  ok("HTML report saved: "+name)

def full(d):
  global findings,score; findings=[]; score=100
  ip_geo(d); reverse_ip(d); subdomains_crt(d); email_security(d)
  waf_headers(d); ssl_check(d); wayback_robots(d); report(d)

def banner():
  print(f"{R}{BO}    ██████╗ ██╗  ██╗ ██████╗ {W}")
  print(f"{R}{BO}    ██╔══██╗██║  ██║██╔════╝ {W}")
  print(f"{Y}{BO}    ██████╔╝██║  ██║██║ ███╗{W}")
  print(f"{Y}{BO}    ██╔══██╗██║  ██║██║  ██║{W}")
  print(f"{G}{BO}    ██████╔╝╚██████╔╝╚██████╔╝{W}")
  print(f"{G}{BO}    ╚═════╝ ╚═════╝ ╚═════╝ {W}")
  print(f"{C}{BO}     HUNTER-PRO v5.0 FINAL{W}")
  print(f"{C}   ------------------------------{W}")
  print(f"{G}   Github: github.com/nivrito-dev{W}")
  print(f"{R}     Made For Bug Bounty{W}")
  print(f"{C}   ------------------------------{W}")

def main():
  while True:
    banner()
    print(f"""
{G}[01]{W} IP Geolocation + ASN
{G}[02]{W} Reverse IP
{G}[03]{W} Subdomain Finder (crt.sh)
{G}[04]{W} Email Security (SPF/DMARC)
{G}[05]{W} WAF + Security Headers
{G}[06]{W} SSL Checker
{G}[07]{W} Wayback + Robots
{G}[08]{W} {R}{BO}FULL SCAN + Report{W}
{G}[00]{W} Exit""")
    c=input(f"\n{Y}Select Option >>> {W}").strip()
    if c in ["0","00"]: print("Bye!"); break
    d=clean(input("Domain (example.com): "))
    if not d: continue
    global findings,score; findings=[]; score=100
    try:
      if c in ["1","01"]: ip_geo(d)
      elif c in ["2","02"]: reverse_ip(d)
      elif c in ["3","03"]: subdomains_crt(d)
      elif c in ["4","04"]: email_security(d)
      elif c in ["5","05"]: waf_headers(d)
      elif c in ["6","06"]: ssl_check(d)
      elif c in ["7","07"]: wayback_robots(d)
      elif c in ["8","08"]: full(d)
      else: print("Wrong option")
    except KeyboardInterrupt: print("\nStopped")
    input(f"\n{C}Press Enter for menu...{W}")

if __name__=="__main__": main()
