import requests, socket, dns.resolver
G="\033[92m";R="\033[91m";Y="\033[93m";C="\033[96m";W="\033[0m";B="\033[94m"
def sector(n,t):
    print(f"\n{B}{'='*50}{W}")
    print(f"{C}  [ SECTOR {n} ] {t}{W}")
    print(f"{B}{'='*50}{W}")
print(f"{G}=== BugHunter-Pro v3 FINAL ==={W}")
print(f"{Y}For Authorized Bug Bounty Only{W}")
domain=input(f"\n{C}[?] Target Domain (example.com): {W}").replace("https://","").replace("http://","").strip()
url="https://"+domain
report=[]
sector("1","NETWORK & REVERSE IP")
try:
    ip=socket.gethostbyname(domain)
    print(f"  {G}[+] IP: {ip}{W}")
    try:
        rev=socket.gethostbyaddr(ip)
        print(f"  {G}[+] Reverse IP -> Domain: {rev[0]}{W}")
    except:
        print(f"  {Y}[-] Reverse Domain nai{W}")
    report.append(f"[IP] {ip}")
except:
    print(f"  {R}[-] IP pawa jay nai{W}")
sector("2","DNSSEC CHECK")
try:
    dns.resolver.resolve(domain,'DNSKEY')
    print(f"  {G}[+] DNSSEC ON - majhkhan theke uttor bodlano jabe na{W}")
    report.append("[DNSSEC] ON")
except:
    print(f"  {R}[!] DNSSEC OFF{W}")
    print(f"  {Y}-> Majhkhan theke bhul uttor aste pare. Eta tomar Google somossar moto!{W}")
    report.append("[DNSSEC] OFF")
sector("3","SUBDOMAIN FINDER")
try:
    r=requests.get(f"https://crt.sh/?q=%25.{domain}&output=json",timeout=15)
    subs=set(e['name_value'] for e in r.json())
    print(f"  {G}[+] Subdomain paoya geche: {len(subs)}{W}")
    for s in list(subs)[:15]: print(f"    - {s}")
    with open("subdomains.txt","w") as f:
        for s in subs: f.write(s+"\n")
    report.append(f"[SUBDOMAIN] {len(subs)}")
except:
    print(f"  {R}[-] Subdomain pawa jay nai{W}")
sector("4","SECURITY HEADERS")
try:
    r=requests.get(url,timeout=10)
    print(f"  Status: {r.status_code}")
    checks={"Strict-Transport-Security":"HSTS Missing","Content-Security-Policy":"CSP Missing","X-Frame-Options":"Clickjacking Missing","X-Content-Type-Options":"MIME Missing","Referrer-Policy":"Referrer Missing"}
    for h,m in checks.items():
        if h in r.headers: print(f"  {G}OK {h}{W}")
        else:
            print(f"  {R}X {h} - {m}{W}")
            report.append(f"[HEADER] {h} MISSING")
except:
    print(f"  {R}[-] Site khultese na{W}")
sector("5","MANUAL - Sukkho Bug Tomar Jonno")
print(f"  {Y}[ ] IDOR check koro{W}")
print(f"  {Y}[ ] Price Tampering check koro{W}")
print(f"  {Y}[ ] Broken Access check koro{W}")
with open("report.txt","w") as f:
    f.write(f"Target: {domain}\n\n")
    for line in report: f.write(line+"\n")
print(f"\n{G}DONE! report.txt te save hoye geche{W}")
