"""Incomplete-scan checkpoints + performance history."""
import glob, json, os, time
from datetime import datetime, timezone
DIR="reports"; PERF=os.path.join(DIR,".performance.json")
def _now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def ckpt_path(target,sector): return os.path.join(DIR,f".incomplete_{target}_{sector}.json")
def _atomic(path,data):
 os.makedirs(DIR,exist_ok=True); tmp=path+".tmp"+str(os.getpid())
 fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
 with os.fdopen(fd,"w") as fh: json.dump(data,fh); fh.flush(); os.fsync(fh.fileno())
 os.replace(tmp,path); os.chmod(path,0o600)
def start(target,sector,mode="solution"):
 data={"target":target,"sector":str(sector),"mode":mode,"started":_now(),"status":"incomplete"}
 _atomic(ckpt_path(target,sector),data); return data
def finish(target,sector):
 p=ckpt_path(target,sector)
 if os.path.exists(p): os.remove(p)
def cancel(path):
 if os.path.exists(path): os.remove(path)
def list_incomplete():
 out=[]
 for p in sorted(glob.glob(os.path.join(DIR,".incomplete_*.json"))):
  try: d=json.load(open(p,encoding='utf-8')); d["path"]=p; d["kind"]="sector"; out.append(d)
  except Exception: out.append({"target":"?","sector":"CORRUPT checkpoint (resume hobe na): "+os.path.basename(p),"path":p,"kind":"corrupt"})
 for p in sorted(glob.glob(os.path.join(DIR,".checkpoint_*.json"))):
  try:
   d=json.load(open(p,encoding='utf-8'))
   _k=d.get("kind","basic"); _sec={"basic":"09","advanced":"60","premium":"61"}.get(_k,"09")
   out.append({"target":d.get("target","?"),"sector":_sec+" Full Scan","full_kind":_k,"mode":d.get("mode","solution"),
               "started":d.get("started",""),"done":len(d.get("done",[])),"path":p,"kind":"full"})
  except Exception: out.append({"target":"?","sector":"CORRUPT checkpoint (resume hobe na): "+os.path.basename(p),"path":p,"kind":"corrupt"})
 return out
def record_perf(target,sector,seconds,ok=True):
 os.makedirs(DIR,exist_ok=True)
 hist=[]
 if os.path.exists(PERF):
  try: hist=json.load(open(PERF,encoding='utf-8'))
  except Exception: hist=[]
 hist.append({"target":target,"sector":str(sector),"seconds":round(seconds,2),"ok":bool(ok),"at":_now()})
 _atomic(PERF,hist[-200:]); return hist
def perf_summary():
 if not os.path.exists(PERF): return None
 try: hist=json.load(open(PERF,encoding='utf-8'))
 except Exception: return None
 if not hist: return None
 by={}
 for h in hist: by.setdefault(h["sector"],[]).append(h)
 rows=[]
 for sec,items in sorted(by.items()):
  secs=[i["seconds"] for i in items]
  rows.append({"sector":sec,"runs":len(items),"avg":round(sum(secs)/len(secs),2),
               "last":secs[-1],"prev_avg":round(sum(secs[:-1])/len(secs[:-1]),2) if len(secs)>1 else None,
               "errors":sum(1 for i in items if not i["ok"])})
 slowest=max(rows,key=lambda r:r["avg"])
 return {"total_runs":len(hist),"rows":rows,"slowest":slowest,
         "success_rate":round(100*sum(1 for h in hist if h["ok"])/len(hist),1)}
