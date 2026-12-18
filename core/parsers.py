def parse_cookie(raw):
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=")[0].strip() if parts else ""
    attrs = {}
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1); attrs[k.strip().lower()] = v.strip()
        elif p:
            attrs[p.lower()] = True
    return {"name": name, "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": str(attrs.get("samesite", "")).lower()}

def spf_issues(txts):
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spf: return [("Missing SPF record", "medium", "No v=spf1 TXT")]
    issues = []
    if len(spf) > 1:
        issues.append(("Multiple SPF records", "high", f"{len(spf)} records"))
    rec = spf[0]; low = rec.lower()
    if "+all" in low: issues.append(("SPF +all allows anyone", "high", rec))
    elif "?all" in low: issues.append(("SPF ?all is neutral", "medium", rec))
    elif "~all" in low: issues.append(("SPF ~all softfail", "low", rec))
    elif "-all" not in low and "redirect=" not in low:
        issues.append(("SPF missing all mechanism", "medium", rec))
    lookups = sum(low.count(m) for m in ("include:", "a:", "mx:", "ptr", "exists:", "redirect="))
    if lookups > 10:
        issues.append(("SPF too many DNS lookups", "medium", f"{lookups} lookups"))
    return issues

def dmarc_issues(txts):
    dm = [t for t in txts if t.lower().startswith("v=dmarc1")]
    if not dm: return [("Missing DMARC record", "medium", "No _dmarc TXT")]
    tags = {}
    for part in dm[0].split(";"):
        if "=" in part:
            k, v = part.split("=", 1); tags[k.strip().lower()] = v.strip().lower()
    issues = []
    if tags.get("p") == "none":
        issues.append(("DMARC policy none", "low", dm[0]))
    if tags.get("pct", "100") != "100":
        issues.append(("DMARC pct below 100", "low", dm[0]))
    if "rua" not in tags:
        issues.append(("DMARC missing rua reporting", "info", dm[0]))
    return issues
