"""Unified Full Scan: 10 stages, dedupe, completeness. Pure logic, no network."""
STAGES=[
 ("Stage 1/10 Scope & Safety Gate",set()),
 ("Stage 2/10 Passive Recon",{"01","02","03","18","27","53"}),
 ("Stage 3/10 TLS & Transport",{"12","22"}),
 ("Stage 4/10 Surface Mapping",{"05","13","23","30","57"}),
 ("Stage 5/10 Headers, Cookies & CORS",{"04","14","15","16","20","47"}),
 ("Stage 6/10 Exposure & Secrets",{"06","17","24","26","28","54","56"}),
 ("Stage 7/10 API & Access Control",{"07","08","37","50","51"}),
 ("Stage 8/10 Auth & Session",{"35","38","39","40","41","42","55"}),
 ("Stage 9/10 Active Validation (opt-in)",{"19","21","25","29","33","34","36","43","44","45","46","48","49","58","59","52"}),
 ("Stage 10/10 Reporting & Verification",set()),
]
def stage_of(code):
    c=str(code).zfill(2)
    for i,(_,s) in enumerate(STAGES):
        if c in s: return i
    return 8
def dedupe(findings):
    seen,out=set(),[]
    for f in findings:
        k=(f.get("title","").strip().lower(),f.get("severity",""),f.get("evidence","").strip())
        if k in seen: continue
        seen.add(k); out.append(f)
    return out
def completeness(total,done,missed,blocked):
    if total==0: return "NOT_TESTED"
    if missed: return "INCOMPLETE"
    if blocked and len(done)+len(blocked)>=total: return "COMPLETE_WITH_BLOCKED_BY_SAFETY"
    if len(done)>=total: return "COMPLETE"
    return "INCOMPLETE"
