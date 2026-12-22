import os,re,textwrap
TR=[(r"Full scan: pray 300\+ request jabe.*","Full scan: around 300+ requests will be sent. Small hosting may trigger WAF/rate limits."),
(r"Majher sector file mucha hoise: (\d+) ta.*",r"Intermediate sector files merged: \1 files. Only the combined report remains."),
(r"FULL SCAN SHESH\.","FULL SCAN COMPLETE."),(r"Report: .*",""),(r"Client report: .*",""),
(r"Somadhan report \(amar\): .*",""),(r"Mode: shudhu Report.*",""),(r"Scan Diff vs ager scan","Scan diff vs previous scan"),
(r"Agertaa majhpothe themechilo.*",""),(r"Resume: (\d+) ta sector agei shesh.*",r"Resume: \1 sectors already finished, continuing."),
(r"Checkpoint batill.*","Checkpoint discarded, starting fresh."),(r"Theme gelo\..*","Stopped. Run Full Scan again to resume."),
(r"Kono poriborton nai","No changes."),(r"\bhoise\b","done"),(r"\bnai\b","not found"),(r"\bache\b","found")]
TR+=[(r"Kono cookie set kore nai","No cookies were set"),(r"Diff file: .*",""),(r"Authorized target.*",""),(r"Kono (.*) nai",r"No \1 found"),(r"\bkore nai\b","did not"),(r"\bpaoya jay nai\b","not found"),(r"\bpawa jay nai\b","not found")]
TR+=[(r"--- Scan Diff \(ager scan er sathe\) ---","--- Scan Diff (vs previous scan) ---")]
TR+=[(r"Kono cookie set kore not found","No cookies were set"),(r"Kono (.*) not found",r"No \1 found"),(r"\bkore\b",""),(r"\bKono\b","No")]
def clean(lines):
 out=[]
 for l in lines:
  if any(c in l for c in "╔╗╚╝║═█") or set(l)<=set("-= "): continue
  for pat,rep in TR: l=re.sub(pat,rep,l)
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
