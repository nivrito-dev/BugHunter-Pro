import re,os,base64,json
from urllib.parse import urljoin,urlparse,parse_qs,urlencode,quote
BAD=("logout","signout","delete","remove","unsubscribe","destroy","deactivate","approve","reject","reset-password","verify","activate","action=","do=","cmd=","/add","add-to-cart","/cart","/checkout","/pay","/payment","/order","/follow","/unfollow","/like","/vote","/cancel","/confirm","/accept","/decline","/block","/unblock","/join","/leave","/purchase","/transfer","/withdraw","/deposit","/redeem","/claim","/subscribe","/enroll","/book","/reserve","/apply","/magic","token=","code=","otp=","/callback","/auth/")
def make_sectors(req_get,Report,cen,sector,mark_missing,G,Y,R,W,req_head=None):
    def home(d):
        r=req_get("https://"+d); return r
    def hdr(r): return {k.lower():v for k,v in r.headers.items()}
    def links(d,html):
        out=[]; twin=d[4:] if d.startswith("www.") else "www."+d
        for l in re.findall(r'(?:href|src|action)=["\']([^"\']+)["\']',html or ""):
            u=urljoin("https://"+d+"/",l)
            if urlparse(u).hostname in (d,twin) and not any(b in u.lower() for b in BAD) and u not in out: out.append(u)
        return out
    def purls(d,html):
        out=[u for u in links(d,html) if "?" in u]
        for c in ["/?s=test","/?q=test","/?search=test","/?id=1","/?page=1","/search?q=test"]:
            u="https://"+d+c
            if u not in out: out.append(u)
        return out[:12]
    def forms(html):
        out=[]
        for m in re.finditer(r'<form\b([^>]*)>(.*?)</form>',html or "",re.I|re.S):
            attrs,body=m.group(1),m.group(2)
            def a(n):
                x=re.search(n+r'=["\']([^"\']*)',attrs,re.I); return x.group(1) if x else ""
            fields=[(x.group(1).lower(),x.group(0)) for x in re.finditer(r'<(?:input|select|textarea)\b[^>]*name=["\']([^"\']+)',body,re.I)]
            out.append({"action":a("action"),"method":(a("method") or "get").lower(),"enctype":a("enctype").lower(),"fields":fields,"html":body})
        return out
    def run(code,title,d,fn):
        sector(code,title); rep=Report(d)
        try: fn(d,rep)
        except Exception as e:
            cen("[-] "+title+" fail: "+str(e)[:60],R); mark_missing(d,"adv"+code)
            rep.add_check(title,"UNKNOWN","check incomplete: "+str(e)[:80])
        j,m=rep.save(); cen("Report: "+m,G)
    def done(rep,title,found,okmsg):
        if found: rep.add_check(title,"FAIL",str(found)+" signal(s) found")
        else: rep.add_check(title,"PASS",okmsg); cen("[+] "+okmsg,G)
    S={}
    def reg(code,title):
        def deco(fn):
            S[code]=lambda d,fn=fn,code=code,title=title: run(code,title,d,fn); return fn
        return deco
    SQLERR=["sql syntax","mysql_fetch","ora-01756","postgresql query failed","sqlite3.operationalerror","unclosed quotation","syntax error at or near","microsoft ole db","odbc sql"]
    @reg("33","SQL INJECTION CHECK")
    def s33(d,rep):
        h=home(d); found=0; tested=0
        for u in purls(d,h.text):
            p=urlparse(u); qs=parse_qs(p.query)
            for param in list(qs)[:3]:
                try:
                    base=req_get(u,timeout=8); tested+=1
                    q=dict(qs); q[param]=[qs[param][0]+"'"]
                    r=req_get(p._replace(query=urlencode(q,doseq=True)).geturl(),timeout=8)
                    hit=[e for e in SQLERR if e in r.text.lower() and e not in base.text.lower()]
                    if hit:
                        found+=1; cen("[!] SQL error: "+p.path+"?"+param,R)
                        rep.add("SQL injection possible "+p.path,"critical","DB error '"+hit[0]+"' via param "+param+" (absent in baseline)","Use prepared statements / parameterized queries; retest same param",confidence="high")
                    elif r.status_code>=500 and base.status_code<500:
                        rep.add("Possible SQL injection (500 on quote) "+p.path,"medium","Param "+param+": baseline "+str(base.status_code)+" -> "+str(r.status_code),"Review query handling; use prepared statements",confidence="low")
                except Exception: pass
        if not tested: rep.add_check("SQL Injection","UNKNOWN","no parameter URL tested")
        else: done(rep,"SQL Injection",found,"SQL error signature pawa jay nai ("+str(tested)+" param)")
    @reg("34","XSS SCANNER")
    def s34(d,rep):
        h=home(d); found=0; marker="bhx7k9"
        for u in purls(d,h.text):
            p=urlparse(u); qs=parse_qs(p.query)
            for param in list(qs)[:3]:
                try:
                    q=dict(qs); q[param]=[marker+'<>"']
                    r=req_get(p._replace(query=urlencode(q,doseq=True)).geturl(),timeout=8)
                    if marker+'<>"' in r.text:
                        found+=1; cen("[!] Reflected XSS: "+p.path+"?"+param,R)
                        rep.add("Reflected XSS possible "+p.path,"high","Marker reflected unescaped in param "+param,"Contextual output encoding; CSP as defense-in-depth; retest marker",confidence="high")
                except Exception: pass
        sinks=[s for s in ("innerHTML","document.write","eval(","insertAdjacentHTML","outerHTML") if s in h.text]
        src=[s for s in ("location.hash","location.search","document.URL","document.referrer","postMessage") if s in h.text]
        if sinks and src:
            rep.add("DOM XSS sink+source present","medium","Sinks "+",".join(sinks)+" with sources "+",".join(src),"Use textContent; sanitize before DOM insertion; manual confirm",confidence="medium"); found+=1
        rep.add_check("Stored XSS","UNKNOWN","guided only: posting content is a write, not automated")
        done(rep,"Reflected/DOM XSS",found,"Unescaped reflection / DOM sink-source jora pawa jay nai")
    @reg("35","CSRF CHECK")
    def s35(d,rep):
        h=home(d); fs=[f for f in forms(h.text) if f["method"]=="post"]; found=0
        for f in fs:
            names=[n for n,_ in f["fields"]]
            if not any("csrf" in n or "token" in n or "_token" in n or "authenticity" in n for n in names):
                found+=1; cen("[!] POST form e CSRF token nai: "+(f["action"] or "/"),Y)
                rep.add("POST form without CSRF token","medium","Form action "+(f["action"] or "/")+" fields "+",".join(names[:6]),"Add per-session CSRF token + SameSite=Lax/Strict; retest form",confidence="medium")
        ck=hdr(h).get("set-cookie","")
        if ck and "samesite" not in ck.lower():
            rep.add("Cookie without SameSite","low","Set-Cookie present, SameSite missing","Set SameSite=Lax or Strict on session cookies",confidence="high"); found+=1
        if not fs: rep.add_check("CSRF","UNKNOWN","homepage e POST form nai; login/account page e abar check koro")
        else: done(rep,"CSRF",found,"POST form gulo te token ache")
    @reg("36","SSRF CHECK")
    def s36(d,rep):
        h=home(d); names=("url","uri","redirect","next","return","callback","image","img","fetch","proxy","webhook","feed","src","dest","target","link")
        hits=[]
        for u in links(d,h.text):
            for k in parse_qs(urlparse(u).query):
                if k.lower() in names: hits.append(urlparse(u).path+"?"+k)
        if hits:
            rep.add("SSRF-prone URL parameters","medium","Params: "+", ".join(sorted(set(hits))[:8]),"Allowlist hosts, block private IPs, disable redirects to internal; manual confirm with own callback",confidence="medium")
            rep.add_check("SSRF","FAIL","URL-fetch parameter ache, manual confirm lagbe")
        else: done(rep,"SSRF",0,"URL-fetch type parameter pawa jay nai")
        cen("[*] Internal address probe kora hoy na (safety rule)",W)
    @reg("37","IDOR / BOLA CHECK")
    def s37(d,rep):
        url=os.environ.get("BH_IDOR_URL",""); ca=os.environ.get("BH_COOKIE_A",""); cb=os.environ.get("BH_COOKIE_B","")
        if not (url and ca and cb):
            rep.add_check("IDOR/BOLA","UNKNOWN","nijer A/B test account lagbe: BH_IDOR_URL (nijer object URL), BH_COOKIE_A, BH_COOKIE_B env set koro")
            cen("[!] A/B account env nai, guided mode. Onner data te test hobe na",Y); return
        def get(cookie):
            return req_get(url,timeout=8,headers={"User-Agent":"BugHunter-Pro","Cookie":cookie},allow_redirects=False)
        ra,rb,rn=get(ca),get(cb),req_get(url,timeout=8,allow_redirects=False)
        if ra.status_code==200 and rb.status_code==200 and len(rb.text)>200 and abs(len(ra.text)-len(rb.text))<max(200,len(ra.text)//5):
            rep.add("Possible IDOR/BOLA","high","Account B got 200 with similar-size body on A's object; anon="+str(rn.status_code),"Enforce per-object ownership check server-side; retest A vs B",confidence="medium")
            rep.add_check("IDOR/BOLA","FAIL","B account A-er object peye geche bole mone hocche")
        else: done(rep,"IDOR/BOLA",0,"B account A-er object pay nai (A="+str(ra.status_code)+" B="+str(rb.status_code)+" anon="+str(rn.status_code)+")")
    @reg("38","AUTHENTICATION TEST")
    def s38(d,rep):
        h=home(d); fs=forms(h.text); login=[f for f in fs if any("pass" in n for n,_ in f["fields"])]
        body=h.text.lower(); found=0
        if not login:
            rep.add_check("Authentication","UNKNOWN","homepage e login form nai"); return
        for f in login:
            if f["method"]!="post": rep.add("Login form uses GET","high","Credentials would leak in URL/logs","Use POST over HTTPS",confidence="high"); found+=1
            if "captcha" not in body and "turnstile" not in body and "hcaptcha" not in body:
                rep.add("No CAPTCHA on login","low","No captcha/turnstile marker","Add CAPTCHA or progressive delay after failures",confidence="medium"); found+=1
        hd=hdr(h)
        if not any(k in hd for k in ("x-ratelimit-limit","ratelimit-limit","retry-after")):
            rep.add_check("Login rate-limit","UNKNOWN","header e proman nai; brute-force test kora hoy na, lockout policy manually verify koro")
        rep.add_check("Default credentials","UNKNOWN","login attempt kora hoy na; vendor default change kora ache kina nije confirm koro")
        done(rep,"Authentication hardening",found,"Login form hardening thik ache")
    @reg("39","SESSION MANAGEMENT")
    def s39(d,rep):
        h=home(d); ck=hdr(h).get("set-cookie",""); found=0
        if not ck:
            rep.add_check("Session","UNKNOWN","homepage cookie set kore na; login er por check koro"); return
        low=ck.lower()
        for flag,sev in (("secure","medium"),("httponly","medium"),("samesite","low")):
            if flag not in low:
                rep.add("Session cookie missing "+flag,sev,"Set-Cookie: "+ck[:90],"Set "+flag+" on session cookies",confidence="high"); found+=1
        m=re.search(r'max-age=(\d+)',low)
        if m and int(m.group(1))>86400*30:
            rep.add("Very long session cookie lifetime","low","Max-Age="+m.group(1),"Shorten session lifetime; idle timeout rakho",confidence="high"); found+=1
        rep.add_check("Fixation/logout invalidation","UNKNOWN","nijer account diye guided: login e session ID bodlay kina, logout er por purono cookie kaj kore kina")
        done(rep,"Session cookie flags",found,"Cookie flag gulo thik ache")
    @reg("40","JWT / OAUTH CHECK")
    def s40(d,rep):
        h=home(d); found=0
        toks=re.findall(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*',h.text+hdr(h).get("set-cookie",""))
        for t in toks[:3]:
            try:
                head=json.loads(base64.urlsafe_b64decode(t.split(".")[0]+"=="))
                alg=str(head.get("alg",""))
                if alg.lower() in ("none",""):
                    rep.add("JWT alg none","critical","Header alg="+alg,"Reject none; pin expected algorithm",confidence="high"); found+=1
                elif alg.upper().startswith("HS"):
                    rep.add("JWT HMAC algorithm","info","alg="+alg+"; secret strength manually verify","Use strong secret or RS256/ES256",confidence="medium")
            except Exception: pass
        oauth=[u for u in links(d,h.text) if "oauth" in u.lower() or "authorize" in u.lower()]
        for u in oauth[:5]:
            q=parse_qs(urlparse(u).query)
            if "redirect_uri" in q and "state" not in q:
                rep.add("OAuth authorize without state","medium",u[:110],"Add unpredictable state; exact redirect_uri allowlist",confidence="high"); found+=1
            if q.get("response_type")==["code"] and "code_challenge" not in q:
                rep.add("OAuth code flow without PKCE","low",u[:110],"Enable PKCE (S256)",confidence="high"); found+=1
        if not toks and not oauth: rep.add_check("JWT/OAuth","UNKNOWN","homepage e JWT/OAuth link nai")
        else: done(rep,"JWT/OAuth",found,"JWT/OAuth config e somossa pawa jay nai")
    @reg("41","PASSWORD RESET & 2FA")
    def s41(d,rep):
        h=home(d); body=h.text.lower(); found=0
        reset=[u for u in links(d,h.text) if any(x in u.lower() for x in ("forgot","reset","recover"))]
        if reset: cen("[+] Reset page: "+reset[0][:80],G)
        else: rep.add_check("Password reset","UNKNOWN","reset link homepage e nai")
        if any(x in body for x in ("two-factor","2fa","authenticator","otp","one-time")):
            cen("[+] 2FA/OTP ullekh ache",G)
        else:
            rep.add("No 2FA mention found","low","Homepage e 2FA/OTP kichu nai","Offer TOTP/WebAuthn 2FA, bishesh kore admin der",confidence="low"); found+=1
        rep.add_check("Reset token/OTP strength","UNKNOWN","guided: token lomba/random kina, expiry, ekbar use, OTP attempt limit; guess kora hoy na")
        done(rep,"Reset/2FA surface",found,"Reset/2FA surface thik ache")
    @reg("42","RATE LIMITING CHECK")
    def s42(d,rep):
        h=home(d); hd=hdr(h)
        keys=[k for k in hd if "ratelimit" in k or k=="retry-after"]
        if keys: done(rep,"Rate limiting",0,"Rate-limit header ache: "+", ".join(keys))
        else:
            rep.add("No rate-limit headers","low","X-RateLimit/Retry-After header nai","Add rate limiting on login/API; 429 + Retry-After dao",confidence="medium")
            rep.add_check("Rate limiting","UNKNOWN","header nai mane limit nai na; flood test kora hoy na")
    @reg("43","FILE UPLOAD CHECK")
    def s43(d,rep):
        h=home(d); ups=[f for f in forms(h.text) if "multipart" in f["enctype"] or 'type="file"' in f["html"].lower() or "type='file'" in f["html"].lower()]
        if not ups:
            rep.add_check("File upload","UNKNOWN","homepage e upload form nai"); return
        found=0
        for f in ups:
            if "accept=" not in f["html"].lower():
                rep.add("Upload form without accept restriction","low","Action "+(f["action"] or "/"),"Server-side extension+MIME allowlist, random filename, execute off",confidence="medium"); found+=1
        rep.add_check("Upload execution test","UNKNOWN","guided: harmless .txt diye try, web-accessible/executable kina dekho; shell upload kokhono na")
        done(rep,"File upload surface",found,"Upload form e accept restriction ache")
    @reg("44","COMMAND INJECTION / SSTI")
    def s44(d,rep):
        h=home(d); found=0
        for u in purls(d,h.text)[:6]:
            p=urlparse(u); qs=parse_qs(p.query)
            for param in list(qs)[:2]:
                for payload,expect in (("{{7*7}}bhx","49bhx"),("${7*7}bhx","49bhx"),("<%=7*7%>bhx","49bhx")):
                    try:
                        q=dict(qs); q[param]=[payload]
                        r=req_get(p._replace(query=urlencode(q,doseq=True)).geturl(),timeout=8)
                        if expect in r.text and payload not in r.text:
                            rep.add("Template injection possible "+p.path,"critical",payload+" evaluated via param "+param,"Never render user input as template; sandbox",confidence="high"); found+=1
                    except Exception: pass
        rep.add_check("Command injection","UNKNOWN","command payload chalano hoy na; file/cmd type param thakle code review koro")
        done(rep,"SSTI",found,"Template evaluation signature pawa jay nai")
    @reg("45","XXE CHECK")
    def s45(d,rep):
        h=home(d); hits=[u for u in links(d,h.text) if any(x in u.lower() for x in (".xml","soap","wsdl","/xml","saml"))]
        if "application/xml" in hdr(h).get("content-type","") or hits:
            rep.add("XML-processing surface","medium","Endpoints: "+", ".join(hits[:5]) or hdr(h).get("content-type",""),"Disable DTD/external entities in parser; retest with harmless entity in staging",confidence="medium")
            rep.add_check("XXE","UNKNOWN","entity payload pathano hoy na; parser config verify koro")
        else: done(rep,"XXE surface",0,"XML endpoint signature pawa jay nai")
    @reg("46","PATH TRAVERSAL / LFI / RFI")
    def s46(d,rep):
        h=home(d); found=0
        for u in purls(d,h.text):
            p=urlparse(u); qs=parse_qs(p.query)
            for param in list(qs)[:3]:
                if param.lower() not in ("file","page","path","template","include","doc","view","load","name"): continue
                rep.add("File-path parameter present "+p.path,"low","Param '"+param+"' file/page type; production e system-file probe chalano hoy na","Whitelist allowed files; never join user input to paths; staging/lab e synthetic file diye verify koro",confidence="medium"); found+=1
        rep.add_check("RFI","UNKNOWN","remote file include test kora hoy na; allow_url_include off kina config e dekho")
        rep.add_check("LFI active probe","UNKNOWN","BLOCKED BY SAFETY: production e /etc/passwd type probe chalano hoy na; staging e synthetic file diye manual verify")
        done(rep,"Path traversal/LFI surface",found,"File-path parameter pawa jay nai")
    @reg("47","CLICKJACKING CHECK")
    def s47(d,rep):
        h=home(d); hd=hdr(h); xfo=hd.get("x-frame-options",""); csp=hd.get("content-security-policy",""); found=0
        if "frame-ancestors" in csp: cen("[+] CSP frame-ancestors ache",G)
        elif xfo.upper() in ("DENY","SAMEORIGIN"): cen("[+] X-Frame-Options: "+xfo,G)
        else:
            rep.add("Clickjacking protection missing","medium","XFO="+(xfo or "nai")+", CSP frame-ancestors nai","Add CSP frame-ancestors 'self' or X-Frame-Options DENY/SAMEORIGIN",confidence="high"); found+=1
        done(rep,"Clickjacking",found,"Framing protection ache")
    @reg("48","CRLF / HEADER INJECTION")
    def s48(d,rep):
        h=home(d); found=0
        for u in purls(d,h.text)[:6]:
            p=urlparse(u); qs=parse_qs(p.query)
            for param in list(qs)[:2]:
                try:
                    q=dict(qs); q[param]=["bhx%0d%0aX-BH-Test:%201"]
                    r=req_get(p._replace(query=urlencode(q,doseq=True)).geturl(),timeout=8,allow_redirects=False)
                    if "x-bh-test" in hdr(r):
                        rep.add("CRLF header injection "+p.path,"high","Injected X-BH-Test header via param "+param,"Strip CR/LF from values used in headers/redirects",confidence="high"); found+=1
                except Exception: pass
        done(rep,"CRLF injection",found,"Header injection signature pawa jay nai")
    @reg("49","MASS ASSIGNMENT")
    def s49(d,rep):
        h=home(d); risky=("role","is_admin","admin","is_staff","verified","balance","price","discount","user_id","owner_id")
        hits=[]
        for f in forms(h.text):
            for n,tag in f["fields"]:
                if n in risky: hits.append(n+(" (hidden)" if "hidden" in tag.lower() else ""))
        if hits:
            rep.add("Sensitive fields in forms","medium","Fields: "+", ".join(sorted(set(hits))),"Server-side allowlist of bindable fields; ignore role/price from client",confidence="medium")
            rep.add_check("Mass assignment","UNKNOWN","field ache; nijer account e guided verify, privilege change try na kore code review")
        else: done(rep,"Mass assignment surface",0,"Sensitive form field pawa jay nai")
    @reg("50","GRAPHQL CHECK")
    def s50(d,rep):
        found=0; seen=0
        for path in ("/graphql","/api/graphql","/graphql/api","/query"):
            try:
                r=req_get("https://"+d+path+"?query="+quote("{__typename}"),timeout=8)
                if "__typename" in r.text or '"data"' in r.text:
                    seen+=1; cen("[*] GraphQL endpoint: "+path,W)
                    r2=req_get("https://"+d+path+"?query="+quote("{__schema{queryType{name}}}"),timeout=8)
                    if "__schema" in r2.text and "queryType" in r2.text:
                        rep.add("GraphQL introspection enabled","medium",path+" schema readable","Disable introspection in production; depth/alias limits dao",confidence="high"); found+=1
            except Exception: pass
        if not seen: rep.add_check("GraphQL","UNKNOWN","porichito path e GraphQL endpoint pawa jay nai")
        else: done(rep,"GraphQL introspection",found,"Introspection bondho ache")
    @reg("51","WEBSOCKET CHECK")
    def s51(d,rep):
        h=home(d); ws=re.findall(r'wss?://[^\s"\'<>]+',h.text); found=0
        if "socket.io" in h.text.lower(): ws.append("socket.io client")
        if not ws: done(rep,"WebSocket surface",0,"WebSocket signature pawa jay nai"); return
        for u in ws[:5]:
            if u.startswith("ws://"):
                rep.add("Insecure WebSocket ws://","medium",u[:90],"Use wss://; origin check + auth on connect",confidence="high"); found+=1
        rep.add_check("WebSocket origin/auth","UNKNOWN","endpoint: "+", ".join(ws[:3])[:120]+"; cross-origin connect hoy kina guided verify")
        done(rep,"WebSocket transport",found,"wss:// use hocche")
    @reg("52","KNOWN CVE / OUTDATED LIBRARY")
    def s52(d,rep):
        h=home(d); found=0
        libs=[("jquery",r'jquery[-./](\d+)\.(\d+)\.(\d+)',(3,5,0)),("angular",r'angular[-./](\d+)\.(\d+)\.(\d+)',(1,8,0)),("bootstrap",r'bootstrap[-./](\d+)\.(\d+)\.(\d+)',(4,6,0)),("lodash",r'lodash[-./](\d+)\.(\d+)\.(\d+)',(4,17,21))]
        for name,pat,minv in libs:
            m=re.search(pat,h.text,re.I)
            if m:
                v=tuple(int(x) for x in m.groups())
                if v<minv:
                    rep.add("Outdated "+name+" "+".".join(map(str,v)),"medium","Known-vulnerable range (<"+".".join(map(str,minv))+")","Update "+name+"; SBOM/OSV diye full CVE list dekho (--sbom)",confidence="medium"); found+=1
                else: cen("[+] "+name+" "+".".join(map(str,v)),G)
        done(rep,"Outdated JS libraries",found,"Porichito purono library pawa jay nai")
    @reg("53","WAF DETECTION")
    def s53(d,rep):
        h=home(d); hd=hdr(h); blob=(str(hd)+h.text[:2000]).lower()
        sigs={"Cloudflare":("cf-ray","cloudflare"),"Akamai":("akamai",),"AWS WAF/CloudFront":("x-amz-cf-id","cloudfront"),"Imperva":("incap_ses","imperva"),"Sucuri":("sucuri",),"Fastly":("x-served-by","fastly"),"ModSecurity":("mod_security","modsecurity")}
        hits=[k for k,v in sigs.items() if any(s in blob for s in v)]
        if hits:
            rep.add("WAF/CDN detected: "+", ".join(hits),"info","Header/cookie signature","WAF thakleo app-level fix lagbe; origin IP leak check koro",confidence="medium")
            rep.add_check("WAF detection","PASS","detected: "+", ".join(hits)); cen("[+] WAF/CDN: "+", ".join(hits),G)
        else: rep.add_check("WAF detection","UNKNOWN","signature pawa jay nai; WAF nai mane na")
    @reg("54","ERROR / INFO DISCLOSURE")
    def s54(d,rep):
        found=0; h=home(d); hd=hdr(h)
        for k in ("server","x-powered-by","x-aspnet-version"):
            if k in hd and any(c.isdigit() for c in hd[k]):
                rep.add("Version disclosure in "+k,"low",k+": "+hd[k][:60],"Remove/version-hide banner headers",confidence="high"); found+=1
        try:
            r=req_get("https://"+d+"/bh-notfound-7k9x",timeout=8)
            traces=["traceback (most recent call last)","stack trace","fatal error","warning: mysql","exception in thread","at java.","django.core","laravel","whoops"]
            hit=[t for t in traces if t in r.text.lower() and t not in h.text.lower()]
            if hit:
                rep.add("Stack trace / debug error disclosure","medium","404 page e: "+", ".join(hit),"Generic error page; debug off in production",confidence="high"); found+=1
        except Exception: pass
        done(rep,"Info disclosure",found,"Version/stack-trace disclosure pawa jay nai")
    @reg("55","BUSINESS LOGIC TEST")
    def s55(d,rep):
        h=home(d); found=0
        for f in forms(h.text):
            for n,tag in f["fields"]:
                if n in ("price","amount","total","discount") and "hidden" in tag.lower():
                    rep.add("Price in hidden form field","medium","Field "+n+" client theke ashe","Price server-side DB theke nao; client value trust koro na",confidence="medium"); found+=1
                if n in ("quantity","qty") and "min=" not in tag.lower():
                    rep.add("Quantity field without min","low","Field "+n,"Server-side quantity>0 validate; negative/decimal reject",confidence="low"); found+=1
        rep.add_check("Race condition","UNKNOWN","guided checklist: coupon/balance ekbar use hoy kina nije manually; parallel burst pathano hoy na")
        done(rep,"Business logic surface",found,"Hidden price / unguarded quantity pawa jay nai")
    @reg("56","GIT/BACKUP/CONFIG LEAK")
    def s56(d,rep):
        found=0
        try: base=req_get("https://"+d+"/bh-notfound-7k9x",timeout=8)
        except Exception: base=None
        checks=[("/.git/HEAD","ref:"),("/.env","="),("/.git/config","[core]"),("/backup.zip","PK"),("/db.sql","CREATE TABLE"),("/.svn/entries",""),("/config.php.bak","<?php"),("/wp-config.php.bak","DB_")]
        for path,mark in checks:
            try:
                if os.environ.get("BH_SENSITIVE")!="1" and req_head:
                    r=req_head("https://"+d+path,timeout=8)
                    soft=base is not None and r.status_code==base.status_code
                    if r.status_code in (200,206) and not soft:
                        rep.add("Exposed file possibly "+path,"medium","HEAD "+str(r.status_code)+" type="+r.headers.get("Content-Type","?")+" len="+r.headers.get("Content-Length","?")+" (body not inspected; BH_SENSITIVE=1 dile bounded check)","Block dotfiles/backups at server; verify manually",confidence="medium"); found+=1; cen("[?] Thakte pare: "+path,Y)
                    continue
                r=req_get("https://"+d+path,timeout=8,allow_redirects=False,headers={"Range":"bytes=0-1023"})
                soft=base is not None and r.status_code==base.status_code and abs(len(r.text)-len(base.text))<100
                if r.status_code in (200,206) and not soft and (not mark or mark in r.text[:2000]):
                    from core.secrets import fingerprint as _fp
                    rep.add("Exposed file "+path,"high",str(r.status_code)+" with expected content marker, body fp:"+_fp(r.text[:1024]),"Block dotfiles/backups at server; rotate leaked secrets",confidence="high"); found+=1; cen("[!] Khola: "+path,R)
            except Exception: pass
        done(rep,"Git/backup/config leak",found,"Leak file khola pawa jay nai")
    @reg("57","PARAMETER DISCOVERY")
    def s57(d,rep):
        try: base=req_get("https://"+d+"/",timeout=8)
        except Exception as e: raise
        words=["debug","test","admin","preview","format","output","callback","redirect","next","lang","theme","sort","filter","search","id","page","view","mode","action","type"]
        hits=[]
        for w in words:
            try:
                r=req_get("https://"+d+"/?"+w+"=bhx7k9",timeout=8)
                if r.status_code!=base.status_code or abs(len(r.text)-len(base.text))>max(300,len(base.text)//4):
                    hits.append(w+" ("+str(r.status_code)+")")
            except Exception: pass
        if hits:
            rep.add("Parameters that change response","info",", ".join(hits),"Review each: debug/admin param production e off rakho",confidence="medium")
            rep.add_check("Parameter discovery","PASS",str(len(hits))+" responsive param")
        else: done(rep,"Parameter discovery",0,"Responsive hidden param pawa jay nai")
    @reg("58","CACHE POISONING / SMUGGLING")
    def s58(d,rep):
        h=home(d); hd=hdr(h); found=0
        cc=hd.get("cache-control","")
        try:
            r=req_get("https://"+d+"/?bh-cache-"+__import__("uuid").uuid4().hex[:8]+"=1",timeout=8,headers={"User-Agent":"BugHunter-Pro","X-Forwarded-Host":"bhx7k9.invalid","Cache-Control":"no-cache","Pragma":"no-cache"})
            if "bhx7k9.invalid" in r.text:
                sev="high" if ("public" in cc or "s-maxage" in cc) else "medium"
                rep.add("Unkeyed X-Forwarded-Host reflected","high" if sev=="high" else "medium","Host header value page e reflect, Cache-Control: "+(cc or "nai"),"Ignore/allowlist forwarded host; cache key te host rakho",confidence="medium"); found+=1
        except Exception: pass
        rep.add_check("Request smuggling","UNKNOWN","smuggling payload pathano hoy na; front/back-end CL/TE handling config review koro")
        done(rep,"Cache poisoning surface",found,"Forwarded-host reflection pawa jay nai")
    @reg("59","INSECURE DESERIALIZATION")
    def s59(d,rep):
        h=home(d); blob=h.text+hdr(h).get("set-cookie",""); found=0
        sigs=[("PHP serialized object",r'O:\d+:"[A-Za-z_]'),("Java serialized (base64)",r'rO0AB'),("Python pickle (base64)",r'gASV'),(".NET ViewState",r'__VIEWSTATE'),("Ruby Marshal",r'BAh')]
        for name,pat in sigs:
            if re.search(pat,blob):
                rep.add("Serialized data indicator: "+name,"medium","Cookie/page e signature","Signed, integrity-checked token use koro; untrusted data deserialize koro na",confidence="medium"); found+=1
        rep.add_check("Deserialization exploit","UNKNOWN","payload pathano hoy na; indicator thakle code review")
        done(rep,"Deserialization indicators",found,"Serialized-data signature pawa jay nai")
    return S
