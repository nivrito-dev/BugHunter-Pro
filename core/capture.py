import re,sys,threading
_LOCK=threading.Lock(); OVERFLOW=[0]; MAX_LINES=5000
LINES=[]; _ansi=re.compile(r"\x1b\[[0-9;]*m|\x1b\[2J|\x1b\[H")
class Tee:
 def __init__(s,real): s.real=real; s.buf=""
 def write(s,t):
  s.real.write(t); s.buf=(s.buf+_ansi.sub("",str(t)))[-100000:]
  while "\n" in s.buf:
   line,s.buf=s.buf.split("\n",1); line=line.strip()
   if line:
    try:
     from core.report import redact; line=redact(line)
    except Exception: pass
    with _LOCK:
     LINES.append(line[:500])
     if len(LINES)>MAX_LINES:
      _drop=len(LINES)-MAX_LINES; del LINES[:_drop]; OVERFLOW[0]+=_drop
  return len(t)
 def flush(s): s.real.flush()
 def isatty(s): return s.real.isatty()
def install():
 if not isinstance(sys.stdout,Tee): sys.stdout=Tee(sys.stdout)
def take():
 with _LOCK:
  out=LINES[:]; LINES.clear(); ov=OVERFLOW[0]; OVERFLOW[0]=0
 if ov: out.insert(0,"[capture overflow: "+str(ov)+" console line(s) dropped, structured findings unaffected]")
 return out
