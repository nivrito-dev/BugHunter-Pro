"""Phase 5: APK static analysis. Pure-python binary AXML parser, no deps."""
import re, struct, zipfile
from core.parsers import secret_scan

def _strings(data, off, hsize):
    count,_,flags,start,_=struct.unpack_from("<IIIII",data,off+8); count=min(count,200000)
    utf8=bool(flags&0x100); out=[]
    for i in range(count):
        p=off+start+struct.unpack_from("<I",data,off+hsize+i*4)[0]
        try:
            if utf8:
                for _ in range(2):
                    n=data[p]; p+=1
                    if n&0x80: p+=1
                end=data.index(b"\x00",p); out.append(data[p:end].decode("utf-8","replace"))
            else:
                n=struct.unpack_from("<H",data,p)[0]; p+=2
                if n&0x8000:
                    n=((n&0x7fff)<<16)|struct.unpack_from("<H",data,p)[0]; p+=2
                out.append(data[p:p+n*2].decode("utf-16-le","replace"))
        except Exception: out.append("")
    return out

def parse_axml(data):
    if len(data)<8 or struct.unpack_from("<I",data,0)[0]!=0x00080003:
        raise ValueError("not binary AndroidManifest.xml")
    strings=[]; elems=[]; stack=[]; off=8
    while off+8<=len(data):
        ctype,hsize,size=struct.unpack_from("<HHI",data,off)
        if size<8: break
        if ctype==0x0001: strings=_strings(data,off,hsize)
        elif ctype==0x0102:  # start element
            name_i=struct.unpack_from("<I",data,off+20)[0]
            astart,asize,acount=struct.unpack_from("<HHH",data,off+24)
            attrs={}
            for i in range(acount):
                a=off+16+astart+i*asize
                an,raw=struct.unpack_from("<II",data,a+4)
                dtype,val=struct.unpack_from("<BI",data,a+15) if False else (data[a+15],struct.unpack_from("<I",data,a+16)[0])
                aname=strings[an] if an<len(strings) else str(an)
                if raw!=0xFFFFFFFF and raw<len(strings): v=strings[raw]
                elif dtype==0x03: v=strings[val] if val<len(strings) else ""
                elif dtype==0x12: v=bool(val)
                elif dtype==0x10: v=val if val<0x80000000 else val-0x100000000
                elif dtype==0x01: v="@"+hex(val)
                else: v=val
                attrs[aname]=v
            el={"tag":strings[name_i] if name_i<len(strings) else "?","attrs":attrs,"children":[]}
            if stack: stack[-1]["children"].append(el)
            elems.append(el); stack.append(el)
        elif ctype==0x0103:
            if stack: stack.pop()
        off+=size
    return elems

DANGEROUS=("READ_SMS","SEND_SMS","READ_CONTACTS","RECORD_AUDIO","ACCESS_FINE_LOCATION",
 "CAMERA","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE","READ_CALL_LOG","BODY_SENSORS",
 "ACCESS_BACKGROUND_LOCATION","QUERY_ALL_PACKAGES","MANAGE_EXTERNAL_STORAGE","REQUEST_INSTALL_PACKAGES")

def manifest_info(elems):
    info={"package":"","version":"","min_sdk":None,"target_sdk":None,"permissions":[],
          "debuggable":False,"allow_backup":True,"cleartext":None,"components":[],"deep_links":[]}
    for e in elems:
        a,t=e["attrs"],e["tag"]
        if t=="manifest": info["package"]=a.get("package",""); info["version"]=str(a.get("versionName",""))
        elif t=="uses-sdk": info["min_sdk"]=a.get("minSdkVersion"); info["target_sdk"]=a.get("targetSdkVersion")
        elif t in ("uses-permission","uses-permission-sdk-23"):
            if a.get("name"): info["permissions"].append(str(a["name"]).rsplit(".",1)[-1])
        elif t=="application":
            info["debuggable"]=a.get("debuggable") is True
            if "allowBackup" in a: info["allow_backup"]=a["allowBackup"] is True
            if "usesCleartextTraffic" in a: info["cleartext"]=a["usesCleartextTraffic"] is True
        elif t in ("activity","activity-alias","service","receiver","provider"):
            has_filter=any(c["tag"]=="intent-filter" for c in e["children"])
            exp=a.get("exported")
            info["components"].append({"type":t,"name":str(a.get("name","")),
                "exported":exp is True or (exp is None and has_filter),"explicit":exp is not None})
            for c in e["children"]:
                if c["tag"]=="intent-filter":
                    for g in c["children"]:
                        if g["tag"]=="data" and g["attrs"].get("scheme"):
                            info["deep_links"].append(str(g["attrs"]["scheme"])+"://"+str(g["attrs"].get("host","")))
    return info

def apk_issues(info):
    out=[]
    if info["debuggable"]: out.append(("APK debuggable=true","high","android:debuggable true"))
    if info["allow_backup"]: out.append(("APK allowBackup enabled","medium","adb backup may extract app data"))
    if info["cleartext"] is True: out.append(("APK cleartext traffic allowed","medium","usesCleartextTraffic=true"))
    if isinstance(info["target_sdk"],int) and info["target_sdk"]<29:
        out.append(("APK old targetSdk","low","targetSdk="+str(info["target_sdk"])))
    dang=[p for p in info["permissions"] if p in DANGEROUS]
    if dang: out.append(("APK dangerous permissions","info",", ".join(sorted(dang))))
    exp=[c for c in info["components"] if c["exported"]]
    if exp: out.append(("APK exported components","low",
        ", ".join(c["type"]+":"+c["name"].rsplit(".",1)[-1] for c in exp[:15])))
    if info["deep_links"]: out.append(("APK deep links","info",", ".join(sorted(set(info["deep_links"]))[:10])))
    return out

def _read_capped(z,name,cap):
    with z.open(name) as f: return f.read(cap)
def analyze_apk(path):
    with zipfile.ZipFile(path) as z:
        names=z.namelist()
        if "AndroidManifest.xml" not in names: raise ValueError("AndroidManifest.xml nai, APK na?")
        info=manifest_info(parse_axml(_read_capped(z,"AndroidManifest.xml",5_000_000)))
        info["files"]=len(names)
        info["dex"]=[n for n in names if re.fullmatch(r"classes\d*\.dex",n)]
        info["native_libs"]=[n for n in names if n.endswith(".so")][:20]
        blob=b""
        for n in info["dex"]+["resources.arsc"]:
            if n in names: blob+=_read_capped(z,n,8_000_000)
    text=blob.decode("latin1","ignore")
    info["secrets"]=[(t.replace(" in JS"," in APK"),s,ev) for t,s,ev in secret_scan(text)]
    urls=sorted(set(re.findall(r"http://[A-Za-z0-9.\-]+(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?",text)))
    info["cleartext_urls"]=[u for u in urls if "schemas.android.com" not in u and "www.w3.org" not in u][:15]
    issues=apk_issues(info)+info["secrets"]
    if info["cleartext_urls"]:
        issues.append(("Cleartext HTTP URLs in APK","low",", ".join(info["cleartext_urls"][:8])))
    return info,issues
