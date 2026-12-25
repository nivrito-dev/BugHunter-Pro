"""Structured findings + JSON/Markdown report export."""
import hashlib, json, os, html, re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

SEVERITIES = ("critical", "high", "medium", "low", "info")
MODE = "solution"  # "report" = client report only, "solution" = + learn/solution report
def set_mode(mode):
    global MODE
    MODE = "report" if str(mode).lower().startswith("r") else "solution"
    return MODE


CWE_MAP = [
    ("xss", "CWE-79"), ("sql", "CWE-89"), ("cors", "CWE-942"), ("cookie", "CWE-614"), ("dkim", "CWE-345"), ("spf", "CWE-345"), ("dmarc", "CWE-345"), ("caa", "CWE-295"), ("trace", "CWE-693"), ("method enabled", "CWE-650"), ("sensitive file", "CWE-538"), ("in js", "CWE-798"), ("graphql", "CWE-200"), ("jwt", "CWE-347"), ("takeover", "CWE-350"), ("backup file", "CWE-538"), ("directory listing", "CWE-548"),
    ("cookie", "CWE-614"), ("dkim", "CWE-345"), ("spf", "CWE-345"), ("dmarc", "CWE-345"), ("caa", "CWE-295"), ("trace", "CWE-693"), ("method enabled", "CWE-650"), ("sensitive file", "CWE-538"), ("in js", "CWE-798"), ("graphql", "CWE-200"), ("jwt", "CWE-347"), ("takeover", "CWE-350"), ("backup file", "CWE-538"), ("directory listing", "CWE-548"), ("clickjack", "CWE-1021"),
    ("redirect", "CWE-601"), ("sensitive", "CWE-538"),
    ("secret", "CWE-798"), ("listing", "CWE-548"),
    ("header", "CWE-693"), ("csp", "CWE-693"), ("hsts", "CWE-319"), ("tls", "CWE-326"), ("ssl", "CWE-326"), ("certificate", "CWE-295"), ("cors", "CWE-942"), ("cookie", "CWE-614"), ("dkim", "CWE-345"), ("spf", "CWE-345"), ("dmarc", "CWE-345"), ("caa", "CWE-295"), ("trace", "CWE-693"), ("method enabled", "CWE-650"), ("sensitive file", "CWE-538"), ("in js", "CWE-798"), ("graphql", "CWE-200"), ("jwt", "CWE-347"), ("takeover", "CWE-350"), ("backup file", "CWE-538"), ("directory listing", "CWE-548"), ("missing", "CWE-693"),
    ("ssl", "CWE-295"), ("tls", "CWE-295"),
    ("spf", "CWE-290"), ("dmarc", "CWE-290"),
    ("takeover", "CWE-350"), ("admin", "CWE-862"),
]

LIFECYCLES = ("New","Triaged","Confirmed","Fix proposed","Fixed","Retest pending","Resolved","Accepted risk","False positive")
_SECRET_RES = [re.compile(p) for p in (
    r"(?i)(set-cookie:\s*[^=;\s]+=)[^;\s]+", r"(?i)([?&](?:code|otp|auth|session|sessionid|access_token|refresh_token)=)[^&\s]+" ,
    r"AKIA[0-9A-Z]{16}", r"gh[pousr]_[A-Za-z0-9]{20,}", r"sk_(live|test)_[A-Za-z0-9]{10,}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}", r"AIza[0-9A-Za-z_-]{20,}",
    r"(?i)(bearer\s+)[A-Za-z0-9._-]{12,}", r"(?i)((?:password|passwd|api[_-]?key|secret|token)\s*[:=]\s*)\S+",
 r"SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}", r"(?:AKIA|ASIA)[0-9A-Z]{16}",
 r"[sr]k_(?:live|test)_[0-9A-Za-z]{10,}", r"eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}",
 r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
 r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[ \t]+[0-9A-Za-z+/=]{8,})?(?:\n[0-9A-Za-z+/=]{8,})*",
 r"(?i)(\b[a-z][a-z0-9+.-]*://[^:/@\s]+:)[^@\s]+(?=@)",
 r"(?i)(authorization:\s*basic\s+)[A-Za-z0-9+/=]{8,}",
 r"(?i)((?:^|\s)cookie:\s*)[^\r\n]+",
 r"github_pat_[0-9A-Za-z_]{20,}", r"\bsk-[0-9A-Za-z_-]{20,}",
 r"eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]*")]
def redact(text):
    out = str(text)
    for rx in _SECRET_RES:
        out = rx.sub(lambda m: ((m.group(1) if m.groups() and m.group(1)[-1:] in " =:" else "") + "[REDACTED]"), out)
    return out

def guess_cwe(title):
    t = title.lower()
    for k, v in CWE_MAP:
        if k in t:
            return v
    return ""


_EN=[("pawa jay nai","not found"),("pawa jayni","not found"),("thik ache","OK"),
("khola ache","is open"),("bondho ache","is disabled"),("ullekh ache","mention present"),
("form nai","form not found"),("link nai","link not found"),("header nai","header missing"),
("cookie set kore na","does not set cookies"),("set kore nai","not set"),
("manual confirm lagbe","manual confirmation required"),("confirm lagbe","confirmation required"),
("fix lagbe","fix required"),("lagbe","required"),("check koro","please verify"),
("dekho","review"),("kora hoy na","is not performed"),("chalano hoy na","is not executed"),
("pathano hoy na","is not sent"),("kokhono na","never"),("try na kore","without trying"),
("nijer account","own account"),("nijer","own"),("diye","using"),("thakle","if present"),
("na thakle","if missing"),("ache kina","whether present"),("kina","whether"),
("porichito","known"),("purono","old"),("somossa","issue"),("gulo",""),("gulo te",""),
("homepage e","on homepage"),("page e","on page"),("form e","in form"),("path e","at path"),
("cache key te host rakho","include host in cache key"),("rakho","keep"),
("dao","add"),("bishesh kore","especially"),("der",""),("jora","pair"),
("ache","present"),("nai","missing"),("kore",""),("hoy","is"),("jay","goes")]
def to_english(text):
    out=str(text)
    for a,b in _EN:
        out=re.sub(r"\b"+re.escape(a)+r"\b",b,out,flags=re.I)
    return " ".join(out.split())

@dataclass
class Finding:
    title: str
    severity: str
    target: str
    evidence: str = ""
    recommendation: str = ""
    confidence: str = "medium"
    finding_id: str = ""
    cwe: str = ""
    status: str = "FAIL"
    lifecycle: str = "New"
    classification: str = ""
    stable_key: str = ""
    retest: str = ""
    def __post_init__(self):
        self.severity = self.severity.lower()
        if self.severity not in SEVERITIES:
            raise ValueError("Bad severity: " + self.severity)
        self.confidence = self.confidence.lower()
        if self.confidence not in ("high", "medium", "low"):
            raise ValueError("Bad confidence: " + self.confidence)
        self.status = self.status.upper()
        if self.status not in ("PASS", "INFO", "WARNING", "FAIL", "UNKNOWN", "ERROR"):
            raise ValueError("Bad status: " + self.status)
        if self.lifecycle not in LIFECYCLES:
            raise ValueError("Bad lifecycle: " + self.lifecycle)
        self.title = redact(" ".join(str(self.title).split()))
        self.evidence = redact(to_english(self.evidence))
        self.recommendation = redact(to_english(self.recommendation))
        if not self.classification:
            self.classification = ("informational" if self.severity == "info" else
                                   "confirmed" if self.confidence == "high" and self.evidence else "suspected")
        if self.classification not in ("confirmed", "suspected", "informational"):
            raise ValueError("Bad classification: " + self.classification)
        if not self.retest:
            self.retest = "Apply the fix and re-run the same sector; if the finding is gone mark Resolved, otherwise compare the evidence."
        if not self.stable_key:
            raw = f"{self.target}|{self.title.strip().lower()}|{self.evidence.strip().lower()}"
            self.stable_key = hashlib.sha256(raw.encode()).hexdigest()[:12]

@dataclass
class Report:
    target: str
    findings: list = field(default_factory=list)
    checks: list = field(default_factory=list)
    incomplete: bool = False
    created: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    def add(self, title, severity, evidence="", recommendation="", confidence=None):
        for old_f in self.findings:
            if old_f.title == title and old_f.evidence == evidence:
                return old_f
        if " via " in title and any(f.title.split(" via ")[0] == title.split(" via ")[0] for f in self.findings):
            return self.findings[0]
        if sum(1 for f in self.findings if f.title == title) >= 5:
            return self.findings[0]
        if confidence is None:
            t = title.lower()
            confidence = "high" if t.startswith(("missing", "no ")) or "not enabled" in t or "disclosure" in t else "medium"
        _status = "INFO" if severity == "info" else "FAIL"
        if severity != "info" and not str(evidence).strip():
            confidence, _status = "low", "UNKNOWN"
            evidence = "No evidence captured; manual verification required before reporting."
        f = Finding(title, severity, self.target, evidence, recommendation, confidence,
                    finding_id=f"BH-{len(self.findings)+1:03d}", cwe=guess_cwe(title),
                    status=_status)
        self.findings.append(f)
        return f
    def add_check(self, name, status, detail=""):
        self.checks.append({"name": redact(" ".join(str(name).split())), "status": status.upper(), "detail": redact(to_english(detail))})
    def coverage(self):
        checks={st: sum(1 for c in self.checks if c["status"]==st) for st in ("PASS","FAIL","UNKNOWN","ERROR")}
        cls={"confirmed":0,"suspected":0,"informational":0}
        for f in self.findings:
            cls[getattr(f,"classification","suspected") if f.severity!="info" else "informational"]+=1
        return {"checks":checks,"findings_class":cls,
                "unknown_findings":sum(1 for f in self.findings if f.status=="UNKNOWN"),
                "note":"Zero findings is not zero risk. UNKNOWN means not verified, not safe.",
                "methodology":"Score starts 100. Deductions: critical 25, high 15, medium 7, low 3, capped per severity, weighted by confidence (high 1.0, medium 0.8, low 0.5). Incomplete/UNKNOWN checks cap grade below A."}
    def summary(self):
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}
    def score(self):
        w = {"critical": 25, "high": 15, "medium": 7, "low": 3, "info": 0}
        cap = {"critical": 50, "high": 30, "medium": 21, "low": 9, "info": 0}
        _cf = {"high": 1.0, "medium": 0.8, "low": 0.5}
        ded = sum(min(cap[k], w[k] * sum(_cf[f.confidence] for f in self.findings if f.severity == k)) for k in w)
        s = max(0, 100 - round(ded))
        if any(c["status"] == "UNKNOWN" for c in self.checks):
            s = min(s, 89)  # provisional: incomplete checks cannot earn an A
        g = "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"
        return s, g
    def save(self, folder="reports"):
        os.makedirs(os.path.join(folder, "my"), mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(folder, "client"), mode=0o700, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", str(self.target)).strip(".") or "report"
        base = os.path.join(folder, "my", f"{safe}_{stamp}")
        client_base = os.path.join(folder, "client", f"{safe}_{stamp}")
        def _md(s):
            s=str(s).replace("\\","\\\\")
            for ch in "`*_{}[]()#+-.!|<>":
                s=s.replace(ch,"\\"+ch)
            return s.replace("\r"," ").replace("\n","<br>")
        def _atomic(path,text):
            _tmp=path+".tmp"+str(os.getpid())
            fd=os.open(_tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
            with os.fdopen(fd,"w") as fh: fh.write(text); fh.flush(); os.fsync(fh.fileno())
            os.replace(_tmp,path); os.chmod(path,0o600)
        _score, _grade = self.score()
        data = {"target": self.target, "created": self.created, "mode": MODE, "incomplete": self.incomplete,
                "risk_score": _score, "grade": _grade,
                "summary": self.summary(), "coverage": self.coverage(), "level": __import__("core.levels",fromlist=["normalize"]).normalize(os.environ.get("BH_LEVEL")),
                "checks": self.checks, "findings": [asdict(f) for f in self.findings]}
        _atomic(base + ".json", json.dumps(data, indent=2))
        lines = [f"# BugHunter-Pro Report: {_md(self.target)}", ""] + (["**INCOMPLETE SCAN: this scan did not finish. Re-run or resume before relying on it.**", ""] if self.incomplete else []) + [
                 f"Created: {self.created}", "",
                 f"Risk Score: {_score}/100 (Grade {_grade})",
                 "Summary: " + ", ".join(f"{k}={v}" for k, v in self.summary().items() if v), "",
                 "Coverage: checks " + str(self.coverage()["checks"]) + " findings " + str(self.coverage()["findings_class"]),
                 self.coverage()["note"], self.coverage()["methodology"], ""] + __import__("core.levels",fromlist=["explain"]).explain(__import__("core.levels",fromlist=["normalize"]).normalize(os.environ.get("BH_LEVEL")), self.summary(), self.coverage()) + [""]
        if self.checks:
            lines += ["## Checks Performed", "", "| Check | Status | Detail |", "|---|---|---|"]
            lines += [f"| {_md(c['name'])} | {c['status']} | {_md(c['detail'])} |" for c in self.checks] + [""]
        for f in sorted(self.findings, key=lambda x: SEVERITIES.index(x.severity)):
            lines += [f"## [{f.severity.upper()}] {f.finding_id} {_md(f.title)}",
                      f"- Status: {f.status} | CWE: {f.cwe or 'n/a'}",
                      f"- Confidence: {f.confidence}",
                      f"- Evidence: {_md(f.evidence or 'n/a')}",
                      f"- Fix: {_md(f.recommendation or 'n/a')}", ""]
        _atomic(base + ".md", "\n".join(lines))
        colors = {"critical": "#ff1744", "high": "#ff5722", "medium": "#ffc107",
                  "low": "#03a9f4", "info": "#9e9e9e"}
        rows = ""
        for f in sorted(self.findings, key=lambda x: SEVERITIES.index(x.severity)):
            c = colors[f.severity]
            rows += (f'<div class="card" style="border-left:5px solid {c}">'
                     f'<h3 style="color:{c}">[{f.severity.upper()}] {html.escape(f.title)}</h3>'
                     f'<p><b>ID:</b> {f.finding_id} &nbsp; <b>Status:</b> {f.status} &nbsp; <b>Class:</b> {f.classification} &nbsp; <b>Lifecycle:</b> {f.lifecycle} &nbsp; <b>CWE:</b> {f.cwe or "n/a"}</p>'
                     f'<p><b>Confidence:</b> {f.confidence}</p>'
                     f'<p><b>Evidence:</b> {html.escape(f.evidence or "n/a")}</p>'
                     f'<p><b>Fix:</b> {html.escape(f.recommendation or "n/a")}</p></div>')
        if not rows:
            rows = '<div class="card"><h3>No findings</h3></div>'
        summary = " ".join(f'<span class="badge" style="background:{colors[k]}">{k}: {v}</span>'
                           for k, v in self.summary().items() if v)
        page = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BugHunter-Pro Report: {html.escape(self.target)}</title>
<style>body{{background:#0d1117;color:#e6edf3;font-family:sans-serif;margin:20px}}
.card{{background:#161b22;border-radius:8px;padding:12px 16px;margin:12px 0}}
.badge{{color:#000;border-radius:12px;padding:2px 10px;margin-right:6px;font-weight:bold}}</style>
</head><body><h1>BugHunter-Pro Report</h1>
<p><b>Target:</b> {html.escape(self.target)}<br><b>Created:</b> {self.created}</p>
<p style="font-size:28px"><b>Risk Score: {_score}/100 &nbsp; Grade {_grade}</b></p>
<p>{summary}</p>{rows}</body></html>"""
        # Client report: 100% English, polished
        _inc=[f.title for f in self.findings if "incomplete" in f.title.lower()]
        _top=[f for f in sorted(self.findings,key=lambda x:SEVERITIES.index(x.severity)) if f.severity in ("critical","high","medium")][:5]
        _prov=" Score is provisional: some checks were incomplete, so the grade is capped below A until they are re-run." if any(c["status"]=="UNKNOWN" for c in self.checks) else ""
        _exec=("<p><b>INCOMPLETE SCAN:</b> this scan did not finish. Re-run or resume before relying on it.</p>" if self.incomplete else "")+"<h2>Executive Summary</h2><p>"+str(len(self.findings))+" finding(s) recorded. "+("Priority items: "+", ".join(html.escape(f.title) for f in _top)+"." if _top else "No critical, high, or medium severity findings were recorded.")+_prov+"</p>"
        _cov=self.coverage(); _scope="<h2>Coverage</h2><p>Checks: "+str(_cov["checks"])+" Findings: "+str(_cov["findings_class"])+"</p><p>"+_cov["note"]+" "+_cov["methodology"]+"</p><h2>Scope and Method</h2><p>Read-only, non-intrusive checks against the authorized target only. No data was modified and no exploitation was performed. Findings are based on observable responses at scan time; low-confidence findings should be manually confirmed before remediation.</p>"
        _lim="<h2>Limitations</h2><p>Automated checks cannot prove the absence of vulnerabilities. WAF/CDN behaviour, rate limiting, and network errors can affect results.</p>"+("<p><b>Incomplete checks (re-run recommended):</b> "+", ".join(html.escape(t) for t in _inc)+"</p>" if _inc else "")
        _chk="<h2>Checks Performed</h2><p>Automated read-only checks were performed for the selected sector. PASS/FAIL detail is recorded in the accompanying data file.</p>"
        if self.checks:
            _chk="<h2>Checks Performed</h2><table border=1 cellpadding=6 cellspacing=0><tr><th>Check</th><th>Status</th><th>Detail</th></tr>"+"".join(f"<tr><td>{html.escape(c['name'])}</td><td>{c['status']}</td><td>{html.escape(c['detail'])}</td></tr>" for c in self.checks)+"</table><p>PASS means the check ran and recorded no finding. It does not prove the target is free of that issue.</p>"
        client = page.replace("<h1>BugHunter-Pro Report</h1>","<h1>Security Assessment Report</h1>"+_exec+_scope+_lim+_chk+"<h2>Findings</h2>")
        _atomic(client_base + "_client.html", client)
        # Learning report: Bangla-English mix for the owner
        lessons = [
            ("xss", "XSS mane attacker er script victim er browser e chole. Cookie/session churi hote pare. Fix: output escape kora."),
            ("sql", "SQL injection mane database query te dhuke data ber kora ba muche fela jay. Fix: prepared statement."),
            ("missing", "Security header na thakle browser er extra surakkha kaj kore na, clickjacking/XSS shohoj hoy."),
            ("header", "Security header na thakle browser er extra surakkha kaj kore na, clickjacking/XSS shohoj hoy."),
            ("cookie", "Cookie flag na thakle session churi shohoj. HttpOnly, Secure, SameSite lagbe."),
            ("cors", "CORS vul hole onno website theke victim er data pora jay."),
            ("takeover", "Subdomain takeover mane attacker tomar subdomain dokhol kore phishing korte pare."),
            ("secret", "JS e secret thakle je keu niye API misuse korte pare. Rotate kore server e rakho."),
            ("sensitive", "Sensitive file khola mane config/password leak. Block ba delete korte hobe."),
            ("admin", "Admin panel login chara khulle puro site dokhol hote pare."),
            ("redirect", "Open redirect diye phishing link banano jay, domain tomar tai manush biswas kore."),
            ("spf", "SPF/DMARC na thakle tomar domain theke vuya email pathano jay."),
            ("dmarc", "SPF/DMARC na thakle tomar domain theke vuya email pathano jay."),
            ("ssl", "SSL somossa mane data majhkhane pora ba bodlano jete pare."),
            ("port", "Risky port khola mane hacker sorasori service e attack korte pare."),
            ("listing", "Directory listing e file er talika dekha jay, lukano file beriye pore."),
        ]
        learn = [f"# Learning Report (amar jonno): {self.target}", "",
                 f"Risk Score: {_score}/100, Grade {_grade}. 90+ mane A (bhalo), 40 er niche F (khub bipod).", "",
                 "Protita finding: ki, keno bipod, hacker kivabe kaj e lagay, fix ki.", ""]
        for f in sorted(self.findings, key=lambda x: SEVERITIES.index(x.severity)):
            tip = "General hardening issue. Evidence dekhe bujho, fix follow koro."
            for k, v in lessons:
                if k in f.title.lower():
                    tip = v; break
            learn += [f"## [{f.severity.upper()}] {f.title}",
                      f"- Confidence: {f.confidence} (high mane nishchit, low mane sondeho)",
                      f"- Evidence: {_md(f.evidence or 'n/a')}",
                      f"- Bujhiye boli: {tip}",
                      f"- Fix: {_md(f.recommendation or 'n/a')}", ""]
        if not self.findings:
            learn += ["Kono finding nai. Mane ei sector e ja check kora hoyeche sob thik ache.", ""]
        if MODE != "report":
            with open(base + "_learn.md", "w",encoding='utf-8') as fh:
                fh.write("\n".join(learn))
        self.proof_files=[]
        if os.environ.get("BH_COMBINED")!="1":
            try:
                from core.capture import take as _take
                from core.proof import render as _render
                self.proof_files=_render(_take(),client_base,self.target,self.created)
                for _p in self.proof_files: print("Proof image:",_p)
                _take()
            except Exception: pass
        return base + ".json", base + ".md"

# --- Phase 14 hooks (PDF/CSV/hash auto-export on any save/export method) ---
try:
    from core import phase14 as _p14
except Exception:
    import phase14 as _p14
Report.integrity_hash=lambda self:_p14.integrity_hash(self)
Report.save_pdf=lambda self,path:_p14.report_pdf(self,path)
Report.save_csv=lambda self,path:_p14.findings_csv(self,path)
def _p14_wrap(_name,_fn):
    def wrapped(self,*a,**kw):
        result=_fn(self,*a,**kw)
        try:
            cands=[]
            def collect(x):
                if isinstance(x,(str,os.PathLike)): cands.append(str(x))
                elif isinstance(x,(list,tuple)):
                    for y in x: collect(y)
                elif isinstance(x,dict):
                    for y in x.values(): collect(y)
            collect(result); collect(a)
            base=None
            for c in cands:
                if os.path.splitext(c)[1].lower() in (".json",".html",".md"):
                    base=os.path.splitext(c)[0]; break
            if base:
                _p14.report_pdf(self,base+".pdf"); _p14.findings_csv(self,base+"_findings.csv")
                _p14.write_hash_sidecar(self,base+".sha256")
                _ch=os.path.join(os.path.dirname(os.path.dirname(base)),"client",os.path.basename(base)+"_client.html")
                _p14.export_client_reports(cands+[_ch,base+".pdf",base+"_findings.csv",base+".sha256"],self)
        except Exception:
            pass
        return result
    return wrapped
for _n in list(vars(Report)):
    if _n.startswith(("save","export","write")) and _n not in ("save_pdf","save_csv") and callable(vars(Report)[_n]):
        setattr(Report,_n,_p14_wrap(_n,vars(Report)[_n]))

# --- Eagle-eye audit: remaining Bangla tokens in evidence/check/recommendation ---
_EN += [(a,b) for a,b in [
 ("lomba","long"),("ekbar","once"),("onner","others"),("proman","proof"),("mane","means"),
 ("thakleo","even if present"),("nao","take"),("nischit","certain"),("nijei","itself"),
 ("nije","yourself"),("pay nai","not found"),("pay","found"),("ashe","comes"),("khola","open"),
 ("koro na","do not"),("korbe","will"),("atke","stuck"),("barano","increased"),("jachai","verify"),
 ("pathano","sent"),("chalano","executed"),("kora","done"),("hoyni","not done"),("nirapod","safe"),
 ("sohaj","simple"),("kothay","words"),("geche","gone"),("onujayi","by"),("sajano","arranged"),
 ("buijha","understanding"),("parle","if possible"),("kauke","anyone"),("pathio","send"),
 ("chaliye","running"),("tarpor","then"),("er",""),("te","in"),("e","in"),("na","not"),
]]
_EN += [(a,b) for a,b in [("purono","old"),("muche","delete"),("thakbe","will remain"),
 ("por","after"),("kina","whether"),("sob","all"),("pray","about"),("chhoto","small"),
 ("peyeche","received"),("thaklo","remains"),("banano","created"),("mucha","removed"),
 ("poriborton","change"),("baki","remaining"),("cholbe","will run"),("agei","already"),
 ("felo","delete"),("muchbe","will be deleted"),("moddhe","within"),("ferot","back"),
 ("khali","empty"),("kichu","anything"),("khula","opened"),("uddhar","recovered"),
 ("ekhono","still"),("baire","outside"),("pai","found"),("hole","if"),("kintu","but"),
 ("mile","matches"),("newa","taken"),("ekhon","now"),("notun","new"),("majher","intermediate"),
 ("sathe","with"),("dile",""),("theke","from"),("jekhane","where"),("themeche","stopped"),
 ("gula",""),("ta",""),("hote","may"),("pare","")]]
_EN += [(a,b) for a,b in [("jabe","will go"),("hobe","will be"),("kono","any"),("ager","previous"),
 ("hoise","done"),("shudhu","only"),("theme","stopped"),("gelo",""),("abar","again"),
 ("sekhan","there"),("shesh","complete"),("din","days"),("anar",""),("koro","do"),
 ("somoy","time"),("laglo","taken"),("osommpurno","incomplete"),("chalao","run"),
 ("batill","cancel"),("bhull","wrong"),("porikkhar","test"),("somadhan","solution"),
 ("gor","average"),("dekho","view"),("ache","present"),("nai","missing"),("pawa","found"),
 ("khola","open"),("thik","OK"),("lagbe","required"),("rakho","keep"),("dao","add"),
 ("gulo",""),("somossa","issue"),("porichito","known")]]
_EN=[(a,b) for a,b in _EN if len(a)>2]
