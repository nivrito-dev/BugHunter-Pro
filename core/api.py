"""Phase 4: OpenAPI/Swagger + OIDC config review (pure parsers)."""
METHODS=("get","post","put","patch","delete","head","options")
SENSITIVE=("admin","user","account","payment","billing","token","password","internal","debug","export")

def parse_openapi(spec):
    if not isinstance(spec,dict) or not isinstance(spec.get("paths"),dict): return None
    eps=[]; global_sec=bool(spec.get("security"))
    for path,ops in spec["paths"].items():
        if not isinstance(ops,dict): continue
        for m,op in ops.items():
            if m.lower() not in METHODS or not isinstance(op,dict): continue
            sec=op.get("security", None)
            auth=global_sec if sec is None else bool(sec)
            eps.append({"method":m.upper(),"path":path,"auth":auth,
                        "deprecated":bool(op.get("deprecated")),
                        "params":len(op.get("parameters") or [])})
    servers=[s.get("url","") for s in spec.get("servers") or [] if isinstance(s,dict)]
    if spec.get("host"): servers.append(spec.get("schemes",["https"])[0]+"://"+spec["host"]+(spec.get("basePath") or ""))
    return {"title":(spec.get("info") or {}).get("title",""),"version":spec.get("openapi") or spec.get("swagger",""),
            "endpoints":sorted(eps,key=lambda e:(e["path"],e["method"])),"servers":servers}

def openapi_issues(inv):
    out=[]
    if not inv: return out
    for s in inv["servers"]:
        if s.startswith("http://"): out.append(("OpenAPI server over plain HTTP","medium",s))
    noauth=[e for e in inv["endpoints"] if not e["auth"]]
    mut=[e for e in noauth if e["method"] in ("POST","PUT","PATCH","DELETE")]
    if mut: out.append(("Unauthenticated mutating API operations","medium",
        ", ".join(e["method"]+" "+e["path"] for e in mut[:10])))
    sens=[e for e in noauth if any(k in e["path"].lower() for k in SENSITIVE)]
    if sens: out.append(("Sensitive API paths without declared auth","low",
        ", ".join(e["method"]+" "+e["path"] for e in sens[:10])))
    dep=[e for e in inv["endpoints"] if e["deprecated"]]
    if dep: out.append(("Deprecated API operations still documented","info",
        ", ".join(e["method"]+" "+e["path"] for e in dep[:10])))
    return out

def oidc_issues(cfg):
    out=[]
    if not isinstance(cfg,dict) or not cfg.get("issuer"): return out
    if not str(cfg["issuer"]).startswith("https://"):
        out.append(("OIDC issuer not HTTPS","medium",str(cfg["issuer"])))
    grants=cfg.get("grant_types_supported") or []
    if "implicit" in grants: out.append(("OIDC implicit grant supported","low","grant_types_supported includes implicit"))
    if "password" in grants: out.append(("OIDC password grant supported","low","grant_types_supported includes password"))
    algs=cfg.get("id_token_signing_alg_values_supported") or []
    if "none" in algs: out.append(("OIDC id_token alg none supported","high","alg_values includes none"))
    return out
