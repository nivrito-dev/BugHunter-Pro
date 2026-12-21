def _key(f): return (f.get("title",""), f.get("severity",""))
def compare(old, new):
    o={_key(f):f for f in old.get("findings",[]) if f.get("severity")!="info"}
    n={_key(f):f for f in new.get("findings",[]) if f.get("severity")!="info"}
    return {"fixed":sorted(set(o)-set(n)),"new":sorted(set(n)-set(o)),
            "still":sorted(set(o)&set(n)),
            "score_old":old.get("risk_score"),"score_new":new.get("risk_score")}
def render(c):
    L=[f"Score: {c['score_old']} -> {c['score_new']}",
       f"FIXED ({len(c['fixed'])}):"]+[f"  + [{s}] {t}" for t,s in c["fixed"]]+[
       f"NEW ({len(c['new'])}):"]+[f"  ! [{s}] {t}" for t,s in c["new"]]+[
       f"STILL OPEN ({len(c['still'])}):"]+[f"  - [{s}] {t}" for t,s in c["still"]]
    if c["new"]: L.append("Retest: not clean, new findings ache.")
    elif c["still"]: L.append("Retest: progress, kintu still open ache.")
    else: L.append("Retest: recorded findings sob fixed. UNKNOWN check thakle segulo alada verify koro.")
    return "\n".join(L)
