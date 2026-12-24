"""Phase 14: PDF/CSV export, profiles, multi-target, integrity hash, proof gallery export."""
import csv, hashlib, json, os, re, shutil, subprocess, textwrap
from datetime import datetime
from dataclasses import asdict, is_dataclass

def _findings(report):
    out=[]
    for f in getattr(report,"findings",[]) or []:
        out.append(asdict(f) if is_dataclass(f) else dict(f))
    return out

def integrity_hash(report):
    data={"target":getattr(report,"target",""),"created":getattr(report,"created",""),
          "findings":_findings(report),"checks":getattr(report,"checks",[])}
    raw=json.dumps(data,sort_keys=True,ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()

def write_hash_sidecar(report,path):
    os.makedirs(os.path.dirname(os.path.abspath(path)),exist_ok=True)
    h=integrity_hash(report)
    with open(path,"w",encoding='utf-8') as fh: fh.write(h+"  "+os.path.basename(path)+"\n")
    return h

def findings_csv(report,path):
    h=integrity_hash(report); rows=_findings(report)
    cols=["finding_id","title","severity","confidence","status","classification","cwe","target","evidence","recommendation","lifecycle","stable_key","report_sha256"]
    os.makedirs(os.path.dirname(os.path.abspath(path)),exist_ok=True)
    with open(path,"w",newline="",encoding="utf-8-sig") as fh:
        w=csv.DictWriter(fh,fieldnames=cols,extrasaction="ignore"); w.writeheader()
        for r in rows:
            r=dict(r); r["report_sha256"]=h
            for k,v in r.items():
                if isinstance(v,str) and v[:1] in ("=","+","-","@","\t","\r"): r[k]="'"+v
            w.writerow(r)
    return path

def _pdf_escape(s):
    return str(s).encode("latin-1","replace").decode("latin-1").replace("\\","\\\\").replace("(","\\(").replace(")","\\)")

def report_pdf(report,path):
    h=integrity_hash(report); lines=["BugHunter-Pro Client Report","",
      "Target: "+str(getattr(report,"target","")),"Created: "+str(getattr(report,"created","")),
      "SHA-256: "+h,"","Findings: "+str(len(_findings(report)))," "]
    for r in _findings(report):
        lines += textwrap.wrap(f"[{r.get('severity','').upper()}] {r.get('finding_id','')} {r.get('title','')}",92)
        for k in ("confidence","status","cwe","evidence","recommendation"):
            if r.get(k): lines += textwrap.wrap(f"  {k}: {r[k]}",92)
        lines.append("")
    if not _findings(report): lines.append("No findings recorded. Zero findings is not zero risk.")
    pages=[lines[i:i+46] for i in range(0,len(lines),46)] or [[]]
    objs=[]  # 1 catalog,2 pages,3 font, then page/content pairs
    kids=" ".join(f"{4+i*2} 0 R" for i in range(len(pages)))
    objs.append("<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>")
    objs.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    for page in pages:
        content="BT /F1 10 Tf 42 800 Td 13 TL " + " ".join(f"({_pdf_escape(x)}) Tj T*" for x in page) + " ET"
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {len(objs)+2} 0 R >>")
        objs.append(f"<< /Length {len(content.encode('latin-1'))} >>\nstream\n{content}\nendstream")
    out=b"%PDF-1.4\n"; offsets=[]
    for i,obj in enumerate(objs,1):
        offsets.append(len(out)); out+=f"{i} 0 obj\n{obj}\nendobj\n".encode("latin-1")
    xref=len(out); out+=f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode()
    for off in offsets: out+=f"{off:010d} 00000 n \n".encode()
    out+=f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    os.makedirs(os.path.dirname(os.path.abspath(path)),exist_ok=True)
    with open(path,"wb") as fh: fh.write(out)
    return path

PROFILE_FILE=os.environ.get("BH_PROFILES","reports/profiles.json")
def load_profiles(path=None):
    path=path or PROFILE_FILE
    try: return json.load(open(path,encoding='utf-8'))
    except Exception: return {}
def save_profile(name,target,mode="solution",sector="09",path=None):
    path=path or PROFILE_FILE; data=load_profiles(path)
    data[str(name)]={"target":validate_target(target),"mode":mode,"sector":str(sector)}
    os.makedirs(os.path.dirname(path) or ".",exist_ok=True)
    json.dump(data,open(path,"w",encoding='utf-8'),indent=2); return data[str(name)]
def get_profile(name,path=None):
    p=load_profiles(path).get(str(name))
    if not p: raise KeyError("Profile not found: "+str(name))
    return p

def validate_target(t):
    t=str(t).strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0]
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+",t):
        raise ValueError("Invalid target: "+str(t))
    return t

def multi_target(targets,runner,authorize):
    """Sequential, deduped, each target authorized separately. runner(target)->result"""
    seen=[]; results=[]
    for raw in targets:
        t=validate_target(raw)
        if t in seen: continue
        seen.append(t)
        if not authorize(t):
            results.append({"target":t,"status":"skipped-unauthorized"}); continue
        try: results.append({"target":t,"status":"done","result":runner(t)})
        except Exception as e: results.append({"target":t,"status":"error","error":str(e)})
    return results


def _media_scan(paths):
    imgs=[p for p in paths if p.lower().endswith((".png",".jpg",".jpeg"))]
    if not imgs: return
    exe=shutil.which("termux-media-scan")
    if exe:
        try:
            subprocess.run([exe]+imgs,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
            return
        except Exception: pass
    am=shutil.which("am")
    if am:
        for p in imgs:
            try: subprocess.run([am,"broadcast","-a","android.intent.action.MEDIA_SCANNER_SCAN_FILE","-d","file://"+p],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
            except Exception: pass

def auto_export_proof(paths,dest="/sdcard/Pictures/BugHunter-Pro"):
    if os.environ.get("BH_PROOF_GALLERY")=="0": return []
    if isinstance(paths,(str,os.PathLike)): paths=[paths]
    done=[]
    try: os.makedirs(dest,exist_ok=True)
    except Exception: return []
    for p in paths or []:
        try:
            q=os.path.join(dest,os.path.basename(str(p)))
            if os.path.exists(q) and os.path.getsize(q)!=os.path.getsize(p):
                stem,ext=os.path.splitext(q); n=2
                while os.path.exists(stem+"_"+str(n)+ext): n+=1
                q=stem+"_"+str(n)+ext
            shutil.copy2(p,q); done.append(q)
        except Exception: pass
    if done: _media_scan(done)
    return done

def export_client_reports(paths,report=None,dest="/sdcard/Download/BugHunter-Pro"):
    """Auto-download client reports to Download/BugHunter-Pro with clear names.
    Disable with BH_REPORT_DOWNLOAD=0."""
    if os.environ.get("BH_REPORT_DOWNLOAD")=="0": return []
    if isinstance(paths,(str,os.PathLike)): paths=[paths]
    target=validate_target(getattr(report,"target","target")) if report else "target"
    stamp=datetime.now().strftime("%Y%m%d_%H%M")
    labels={".pdf":"Client_Report",".html":"Client_Report",".csv":"Findings",
            ".sha256":"Report_Hash",".json":"Client_Data"}
    done=[]
    try: os.makedirs(dest,exist_ok=True)
    except Exception: return []
    for p in paths or []:
        p=str(p); low=p.lower(); ext=os.path.splitext(low)[1]
        if ext not in labels or "learn" in low: continue
        if not os.path.isfile(p): continue
        name=f"{labels[ext]}_{target}_{stamp}{ext}"
        q=os.path.join(dest,name)
        try: shutil.copy2(p,q); done.append(q)
        except Exception: pass
    if done: _media_scan(done)
    return done
