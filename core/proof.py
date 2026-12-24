import os,re,textwrap
TR=[(r"Full scan: pray 300\+ request jabe.*","Full scan: around 300+ requests will be sent. Small hosting may trigger WAF/rate limits."),
(r"Majher sector file mucha hoise: (\d+) ta.*",r"Intermediate sector files merged: \1 files. Only the combined report remains."),
(r"FULL SCAN SHESH\.","FULL SCAN COMPLETE."),(r"Report: .*",""),(r"Client report: .*",""),
(r"Somadhan report \(amar\): .*",""),(r"Mode: shudhu Report.*",""),(r"Scan Diff vs ager scan","Scan diff vs previous scan"),
(r"Agertaa majhpothe themechilo.*",""),(r"Resume: (\d+) ta sector agei shesh.*",r"Resume: \1 sectors already finished, continuing."),
(r"Checkpoint batill.*","Checkpoint discarded, starting fresh."),(r"Theme gelo\..*","Stopped. Run Full Scan again to resume."),
(r"Kono poriborton nai","No changes."),(r"\bpawa jay nai\b","not found"),(r"\bpaoya jay nai\b","not found"),(r"\bhoi nai\b","was not"),(r"\bjay nai\b","not possible"),(r"\bhoise\b","done")]
TR+=[(r"Kono cookie set kore nai","No cookies were set"),(r"Diff file: .*",""),(r"Authorized target.*",""),(r"Kono (.*) nai",r"No \1 found"),(r"\bkore nai\b","did not"),(r"\bpaoya jay nai\b","not found"),(r"\bpawa jay nai\b","not found")]
TR+=[(r"--- Scan Diff \(ager scan er sathe\) ---","--- Scan Diff (vs previous scan) ---")]
TR+=[(r"Kono cookie set kore not found","No cookies were set"),(r"Kono (.*) not found",r"No \1 found"),(r"\bkore\b",""),(r"\bKono\b","No")]
def clean(lines):
 try:
  from core.report import redact
 except Exception:
  redact=lambda x:x
 lines=[redact(str(l))[:500] for l in lines][:5000]
 out=[]
 for l in lines:
  if any(c in l for c in "╔╗╚╝║═█") or set(l)<=set("-= "): continue
  for pat,rep in TR: l=re.sub(pat,rep,l,flags=re.I)
  if not l.strip(): continue
  out+=textwrap.wrap(l,80) or [l]
 return out
def _font(sz):
 from PIL import ImageFont
 for p in ["/data/data/com.termux/files/usr/share/fonts/TTF/DejaVuSansMono.ttf","/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"]:
  if os.path.exists(p): return ImageFont.truetype(p,sz)
 return ImageFont.load_default()
def render(lines,base,target,created):
 from PIL import Image,ImageDraw
 lines=clean(lines) or ["(no terminal output captured)"]
 pages=[lines[i:i+52] for i in range(0,len(lines),52)]; made=[]
 for n,page in enumerate(pages,1):
  W,H=1240,120+len(page)*34+50; im=Image.new("RGB",(W,H),(10,12,16)); dr=ImageDraw.Draw(im)
  dr.rectangle([0,0,W,8],fill=(0,200,150))
  dr.text((36,26),f"BugHunter-Pro  |  Terminal Proof  |  {target}",font=_font(27),fill=(0,200,150))
  dr.text((36,66),f"{str(created)[:19].replace('T',' ')} UTC   Page {n}/{len(pages)}",font=_font(22),fill=(140,150,160))
  y=118
  for l in page:
   col=(255,90,90) if ("[!]" in l or "FAIL" in l) else (90,230,140) if ("[+]" in l or "PASS" in l) else (90,200,255) if "[*]" in l else (220,228,236)
   dr.text((36,y),l,font=_font(23),fill=col); y+=34
  out=base+"_proof.png" if len(pages)==1 else f"{base}_proof{n}.png"
  im.save(out); made.append(out)
 return made

# --- Phase 14: opt-in proof auto-export to gallery (BH_PROOF_GALLERY=1) ---
try:
    from core.phase14 import auto_export_proof as _auto_export
except Exception:
    from phase14 import auto_export_proof as _auto_export
_orig_render=render
def render(*a,**kw):
    result=_orig_render(*a,**kw)
    try: _auto_export(result)
    except Exception: pass
    return result

# --- 100% English proof: phrase + word translations (learning report stays Bangla-mix) ---
TR = [
 (r"1\. Shudhu porikkhar report.*","1. Test report only"),
 (r"2\. Porikkhar report o somadhan.*","2. Test report and solution"),
 (r"Bhull number","Wrong number"),(r"Somoy laglo:","Time taken:"),
 (r"Enter dile menu.*","Press Enter for menu"),
 (r"Report Dekho","View Reports"),
 (r"!! OSOMMPURNO scan: (.*) - 31 Resume diye chalao",r"!! INCOMPLETE scan: \1 - run 31 Resume"),
 (r"Theme gelo! Osommpurno hishebe mark roilo\. Menu 31 Resume diye abar chalao","Stopped! Marked incomplete. Run menu 31 Resume to continue"),
 (r"Osommpurno kono scan nai, sob complete","No incomplete scans, all complete"),
 (r"Konta resume\? Number dao, batill korte number er pore x \(jemon 1x\):","Which to resume? Enter number, add x to cancel (e.g. 1x):"),
 (r"authorized to\?","authorized?"),(r"Batill hoise, osommpurno mark muche gese","Cancelled, incomplete mark removed"),
 (r"Ei sector resume kora jay na:","This sector cannot be resumed:"),
 (r"Performance data nai, age scan chalao","No performance data, run a scan first"),
 (r"ager gor theke","vs previous average"),(r"\bDHIR\b","slower"),(r"\bdruto\b","faster"),
 (r"\(scan ekhanei hobe\)","(scan will run here)"),
 (r"client domain third-party site e jabe","client domain will be sent to third-party sites"),
 (r"\bBondho:","Disable:"),(r"Reverse nai","No reverse DNS"),(r"IP nai","No IP found"),
 (r"WAF/CDN fingerprint pawa jay nai","No WAF/CDN fingerprint found"),
 (r"DNSKEY ache","DNSKEY present"),(r"DNSKEY nai","no DNSKEY"),
 (r"Subdomain pawa jay nai","No subdomains found"),
 (r"Soft-404 site: sob path e 200 dey, sabdhane jachai hobe","Soft-404 site: returns 200 for all paths, verify carefully"),
 (r"khola ache!","is open!"),(r"\(soft-404, asol na\)","(soft-404, not real)"),
 (r"\(login page hote pare\)","(may be a login page)"),(r"\(docs hote pare, API na\)","(may be docs, not API)"),
 (r"JWT pawa jay nai","No JWT found"),(r"Kono cookie set kore nai","No cookies were set"),
 (r"\(nai\)","(none)"),(r"\(public data hole thik ache\)","(OK for public data)"),
 (r"CORS thik ache","CORS is OK"),(r"\(header nai\)","(no header)"),
 (r"enabled, auth ache kina check koro","enabled, check whether auth is required"),
 (r"Allow header nai, method list jana gelo na","No Allow header, method list unknown"),
] + TR + [
 (r"\bshudhu\b","only"),(r"\bporikkhar\b","test"),(r"\bporikkha\b","test"),
 (r"\bsomadhan\b","solution"),(r"\bbhull\b","wrong"),(r"\bbhul\b","wrong"),
 (r"\bsomoy\b","time"),(r"\blaglo\b","taken"),(r"\bosommpurno\b","incomplete"),
 (r"\bosompurno\b","incomplete"),(r"\bchalao\b","run"),(r"\babar\b","again"),
 (r"\bkono\b","any"),(r"\bsob\b","all"),(r"\bshuru\b","started"),(r"\bshesh\b","last"),
 (r"\bbatill\b","cancel"),(r"\bbatil\b","cancel"),(r"\bhoise\b","done"),
 (r"\bache\b","present"),(r"\bnai\b","not found"),(r"\bpawa\b","found"),
 (r"\bkhola\b","open"),(r"\bthik\b","OK"),(r"\bgor\b","average"),(r"\bager\b","previous"),
 (r"\bdekho\b","view"),(r"\bkor[o]?\b","do"),(r"\bhobe\b","will be"),(r"\bjabe\b","will go"),
]

# --- Eagle-eye audit: every remaining Bangla token from full codebase scan ---
TR += [(r"\b"+a+r"\b",b) for a,b in [
 ("pray","about"),("chhoto","small"),("ashe","comes"),("gula",""),("peyeche","received"),
 ("thaklo","remains"),("banano","created"),("hoi",""),("mucha","removed"),("poriborton","change"),
 ("amar","my"),("baki","remaining"),("cholbe","will run"),("agei","already"),("felo","delete"),
 ("din","days"),("muchbe","will be deleted"),("moddhe","within"),("ferot","back"),("ana","bring"),
 ("tarpor","then"),("khali","empty"),("anar",""),("kichu","anything"),("muchar",""),("moto","like"),
 ("khula","opened"),("uddhar","recovered"),("ekhono","still"),("baire","outside"),("pai","found"),
 ("hole","if"),("kintu","but"),("mile","matches"),("newa","taken"),("ekhon","now"),("ar","and"),
 ("atke","stuck"),("barano","increased"),("diye","using"),("diye","using"),("jachai","verify"),
 ("pathano","sent"),("korbe","will"),("claimed","claimed"),("wala",""),("notun","new"),
 ("majher","intermediate"),("sathe","with"),("dile",""),("theke","from"),("sekhan","there"),
 ("jekhane","where"),("themeche","stopped"),("pay","found"),("nijei","itself"),("nije","yourself"),
 ("lomba","long"),("ekbar","once"),("onner","others"),("proman","proof"),("mane","means"),
 ("thakleo","even if present"),("nao","take"),("nischit","certain"),("sohaj","simple"),
 ("kothay","words"),("geche","gone"),("onujayi","by"),("sajano","arranged"),("hoyni","not done"),
 ("nirapod","safe"),("buijha","understanding"),("parle","if possible"),("kauke","anyone"),
 ("pathio","send"),("chaliye","running"),("protita","each"),("keno","why"),("bipod","risk"),
 ("kivabe","how"),("lagay","uses"),("dekhe","seeing"),("bujho","understand"),("chole","runs"),
 ("dhuke","entering"),("ber","out"),("fela",""),("vul","flaw"),("onno","other"),("pora","read"),
 ("tomar","your"),("je","who"),("keu","anyone"),("niye","taking"),("chara","without"),
 ("khulle","if open"),("puro","whole"),("tai","so"),("manush","people"),("biswas","trust"),
 ("majhkhane","in between"),("bodlano","changed"),("jete",""),("sorasori","directly"),
 ("talika","list"),("lukano","hidden"),("beriye","out"),("bhalo","good"),("niche","below"),
 ("khub","very"),("nishchit","certain"),("sondeho","doubt"),("ja","what"),("hoye",""),
 ("surakkha","protection"),("shohoj","easy"),("churi","theft"),("dokhol","takeover"),
 ("vuya","forged"),("er",""),("te","in"),("e","in"),("o","and"),("na","not"),
]]
TR += [(r"\b"+a+r"\b",b) for a,b in [("purono","old"),("muche","delete"),("thakbe","will remain"),
 ("por","after"),("kina","whether"),("kora","done"),("lagbe","required"),("hote","may"),
 ("pare",""),("ta",""),("gula",""),("sob","all")]]
TR=[(p,r) for p,r in TR if p not in (r"\be\b",r"\ber\b",r"\bte\b")]
