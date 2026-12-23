import os, platform, shutil, sys
def doctor():
    L=[f"Python: {sys.version.split()[0]} ({'OK' if sys.version_info>=(3,9) else 'OLD, 3.9+ lagbe'})",
       f"Platform: {platform.system()} {platform.machine()}"]
    for mod in ("requests","dns.resolver"):
        try: __import__(mod); L.append(f"Dep {mod}: OK")
        except Exception: L.append(f"Dep {mod}: MISSING (pip install -r requirements.txt)")
    chrome=next((x for x in ("chromium","chromium-browser","google-chrome","chrome") if shutil.which(x)),None)
    L.append("Screenshot: "+(chrome if chrome else "UNSUPPORTED here (no Chromium/Chrome in PATH)"))
    opener=shutil.which("termux-open-url") or shutil.which("termux-open") or shutil.which("xdg-open") or shutil.which("open") or ("os.startfile" if hasattr(os,"startfile") else None)
    L.append("Open report: "+(opener or "UNSUPPORTED (file path manually khulo)"))
    L.append("Core scans: pure Python, Linux/Termux/macOS/Windows/headless server e cholar kotha.")
    L.append("Not tested by us: Windows, macOS (code portable, kintu verify hoyni).")
    return "\n".join(L)
