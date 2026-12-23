import unittest, struct, zipfile, tempfile, os
from core.apk import parse_axml, manifest_info, apk_issues, analyze_apk
def build(elems):
    strs=[]
    def idx(s):
        if s not in strs: strs.append(s)
        return strs.index(s)
    for tag,attrs in elems:
        idx(tag)
        for k,v in attrs.items(): idx(k);  idx(v) if isinstance(v,str) else None
    data=b""; offs=[]
    for s in strs:
        b=s.encode(); offs.append(len(data)); data+=bytes([len(s),len(b)])+b+b"\x00"
    psz=28+4*len(strs)+len(data); psz+=(-psz)%4
    pool=struct.pack("<HHIIIIII",1,28,psz,len(strs),0,0x100,28+4*len(strs),0)
    pool+=b"".join(struct.pack("<I",o) for o in offs)+data
    pool+=b"\x00"*((-len(pool))%4)
    body=b""
    for tag,attrs in elems:
        if tag.startswith("/"):
            body+=struct.pack("<HHIIIII",0x0103,16,24,0,0xFFFFFFFF,0xFFFFFFFF,idx(tag[1:])); continue
        chunk=struct.pack("<HHIIIIIHHHHHH",0x0102,16,36+20*len(attrs),0,0xFFFFFFFF,0xFFFFFFFF,idx(tag),20,20,len(attrs),0,0,0)
        for k,v in attrs.items():
            if isinstance(v,bool): raw,dt,val=0xFFFFFFFF,0x12,int(v)
            elif isinstance(v,int): raw,dt,val=0xFFFFFFFF,0x10,v
            else: raw,dt,val=idx(v),0x03,idx(v)
            chunk+=struct.pack("<IIIHBBI",0xFFFFFFFF,idx(k),raw,8,0,dt,val)
        body+=chunk
    total=8+len(pool)+len(body)
    return struct.pack("<II",0x00080003,total)+pool+body
ELEMS=[("manifest",{"package":"com.example.app","versionName":"1.2"}),
 ("uses-sdk",{"minSdkVersion":24,"targetSdkVersion":28}),
 ("uses-permission",{"name":"android.permission.CAMERA"}),
 ("application",{"debuggable":True,"allowBackup":False,"usesCleartextTraffic":True}),
 ("activity",{"name":".Main"}),("intent-filter",{}),
 ("data",{"scheme":"myapp","host":"open"}),("/data",{}),("/intent-filter",{}),("/activity",{}),
 ("/application",{}),("/manifest",{})]
class T(unittest.TestCase):
    def test_axml(self):
        info=manifest_info(parse_axml(build(ELEMS)))
        self.assertEqual(info["package"],"com.example.app")
        self.assertEqual(info["target_sdk"],28); self.assertTrue(info["debuggable"])
        self.assertFalse(info["allow_backup"]); self.assertEqual(info["permissions"],["CAMERA"])
        self.assertTrue(info["components"][0]["exported"])  # intent-filter, no explicit
        self.assertEqual(info["deep_links"],["myapp://open"])
        titles=[t for t,_,_ in apk_issues(info)]
        for t in ("APK debuggable=true","APK cleartext traffic allowed","APK old targetSdk","APK exported components"):
            self.assertIn(t,titles)
    def test_bad(self):
        with self.assertRaises(ValueError): parse_axml(b"plain xml")
    def test_analyze(self):
        with tempfile.TemporaryDirectory() as td:
            p=os.path.join(td,"a.apk")
            with zipfile.ZipFile(p,"w") as z:
                z.writestr("AndroidManifest.xml",build(ELEMS))
                z.writestr("classes.dex",b"xx AKIA1234567890ABCDEF http://api.example.com/v1 yy")
            info,issues=analyze_apk(p)
            self.assertEqual(info["dex"],["classes.dex"])
            self.assertTrue(any(ev.startswith("\u2022"*8+" fp:") for _,_,ev in issues) and not any("AKIA" in ev for _,_,ev in issues))
            self.assertIn("http://api.example.com/v1",info["cleartext_urls"])
if __name__=="__main__": unittest.main()
