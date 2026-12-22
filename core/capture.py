import re,sys
LINES=[]; _ansi=re.compile(r"\x1b\[[0-9;]*m|\x1b\[2J|\x1b\[H")
class Tee:
 def __init__(s,real): s.real=real; s.buf=""
 def write(s,t):
  s.real.write(t); s.buf+=_ansi.sub("",str(t))
  while "\n" in s.buf:
   line,s.buf=s.buf.split("\n",1); line=line.strip()
   if line: LINES.append(line)
  return len(t)
 def flush(s): s.real.flush()
 def isatty(s): return s.real.isatty()
def install():
 if not isinstance(sys.stdout,Tee): sys.stdout=Tee(sys.stdout)
def take():
 out=LINES[:]; LINES.clear(); return out
