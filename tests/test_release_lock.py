import os,sys,threading,unittest
sys.argv=[sys.argv[0]]
from unittest import mock
import final
from core import capture
class T(unittest.TestCase):
 def test_active_execution_blocked_not_just_helper(self):
  ran=[]
  with mock.patch.dict(os.environ,{"BH_ACTIVE":"0","BH_SENSITIVE":"0","BH_INFRA":"0"}):
   for ctx in ("single","combined","resume"): final.run_wrapped("33",lambda d:ran.append(d),"example.com","test",context=ctx)
  self.assertEqual(ran,[])
 def test_capture_concurrent_overflow(self):
  class Fake:
   def write(s,t): return len(t)
   def flush(s): pass
   def isatty(s): return False
  capture.LINES.clear(); capture.OVERFLOW[0]=0; old=capture.MAX_LINES; capture.MAX_LINES=100
  try:
   tee=capture.Tee(Fake())
   def w():
    for i in range(200): tee.write("x"*50+chr(10))
   ts=[threading.Thread(target=w) for _ in range(8)]
   [t.start() for t in ts]; [t.join() for t in ts]
   out=capture.take()
  finally: capture.MAX_LINES=old
  self.assertLessEqual(len(out),101); self.assertIn("capture overflow",out[0])
 def test_secret_helper_masks(self):
  class R:
   def __init__(s): s.items=[]
   def add(s,*a,**k): s.items.append(a)
  r=R(); raw="AKIA"+"JQ7K2M9PX4RT8WZN"
  final._secret_findings(r,"/db.sql","key="+raw)
  self.assertTrue(r.items); self.assertNotIn(raw,str(r.items))
if __name__=="__main__": unittest.main()
