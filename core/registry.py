"""Scan Safety Registry: every sector must be classified before it can run.
Unknown/unclassified sectors are disabled (fail closed)."""
PASSIVE="PASSIVE"; CONTROLLED_ACTIVE="CONTROLLED_ACTIVE"
SENSITIVE="SENSITIVE_DATA_INSPECTION"; INFRA="INFRASTRUCTURE_TEST"
MANUAL="MANUAL_ONLY"; DISABLED="DISABLED"
# sector: (classification, risk, note)
REGISTRY={
"01":(PASSIVE,"low","DNS/IP lookup"),"02":(PASSIVE,"low","DNSSEC records"),
"03":(PASSIVE,"low","subdomain discovery, external opt-in"),
"04":(PASSIVE,"low","headers"),"05":(PASSIVE,"low","fingerprint"),
"06":(SENSITIVE,"high","database exposure indicators"),
"07":(PASSIVE,"medium","access-control indicators"),
"08":(PASSIVE,"medium","API surface"),"12":(PASSIVE,"low","TLS"),
"13":(PASSIVE,"low","robots/sitemap"),"14":(PASSIVE,"low","cookies"),
"15":(PASSIVE,"low","CORS"),"16":(CONTROLLED_ACTIVE,"medium","HTTP methods probe"),
"17":(SENSITIVE,"high","sensitive file exposure, no content collection"),
"18":(PASSIVE,"low","email DNS"),"19":(CONTROLLED_ACTIVE,"medium","host header probe"),
"20":(PASSIVE,"low","cache headers"),"21":(CONTROLLED_ACTIVE,"medium","open redirect probe"),
"22":(PASSIVE,"low","https redirect"),"23":(CONTROLLED_ACTIVE,"medium","directory fuzzing"),
"24":(SENSITIVE,"medium","robots secrets"),"25":(INFRA,"high","port scan"),
"26":(SENSITIVE,"medium","JS secret scan, masked evidence"),
"27":(PASSIVE,"medium","takeover fingerprints"),"28":(SENSITIVE,"high","recovery files"),
"29":(CONTROLLED_ACTIVE,"high","deep probe"),"30":(PASSIVE,"low","CMS fingerprint"),
"33":(CONTROLLED_ACTIVE,"high","SQLi indicators"),"34":(CONTROLLED_ACTIVE,"high","XSS indicators"),
"35":(PASSIVE,"medium","CSRF indicators"),"36":(CONTROLLED_ACTIVE,"high","SSRF indicators"),
"37":(MANUAL,"high","IDOR needs two accounts"),"38":(PASSIVE,"medium","auth surface"),
"39":(PASSIVE,"medium","session cookies"),"40":(PASSIVE,"medium","JWT/OAuth surface"),
"41":(MANUAL,"high","reset/2FA manual"),"42":(MANUAL,"high","rate limit manual"),
"43":(MANUAL,"high","upload manual"),"44":(CONTROLLED_ACTIVE,"high","cmd/SSTI indicators"),
"45":(CONTROLLED_ACTIVE,"high","XXE indicators"),"46":(CONTROLLED_ACTIVE,"high","traversal indicators"),
"47":(PASSIVE,"low","clickjacking"),"48":(CONTROLLED_ACTIVE,"medium","CRLF probe"),
"49":(MANUAL,"high","mass assignment manual"),"50":(PASSIVE,"medium","GraphQL surface"),
"51":(PASSIVE,"medium","WebSocket surface"),"52":(PASSIVE,"low","CVE/library, OSV opt-in"),
"53":(PASSIVE,"low","WAF fingerprint"),"54":(SENSITIVE,"medium","info disclosure"),
"55":(MANUAL,"medium","business logic manual"),"56":(SENSITIVE,"high","git/backup leak indicators"),
"57":(CONTROLLED_ACTIVE,"medium","param discovery"),"58":(CONTROLLED_ACTIVE,"high","cache poisoning probe"),
"59":(PASSIVE,"medium","deserialization indicators"),
"60":(CONTROLLED_ACTIVE,"medium","advanced combined"),"61":(CONTROLLED_ACTIVE,"medium","premium combined"),
}
# All CONTROLLED_ACTIVE sectors are gated in combined/full scan (registry-driven).
ACTIVE_GATED={c for c,v in REGISTRY.items() if v[0]==CONTROLLED_ACTIVE}
def classification(code):
    return REGISTRY.get(str(code).zfill(2),(DISABLED,"high","unclassified"))[0]
def is_registered(code): return str(code).zfill(2) in REGISTRY
def gate(code,context="single",active_opt_in=False,sensitive_opt_in=None,infra_opt_in=None):
    """Central fail-closed gate. context: single|combined|resume.
    Combined/resume: PASSIVE only by default; CONTROLLED_ACTIVE needs BH_ACTIVE,
    SENSITIVE needs BH_SENSITIVE, INFRA needs BH_INFRA, MANUAL never auto-runs.
    Single: explicit selection authorizes active/sensitive/manual guidance;
    INFRA still needs separate BH_INFRA ownership authorization."""
    import os
    if sensitive_opt_in is None: sensitive_opt_in=os.environ.get("BH_SENSITIVE")=="1"
    if infra_opt_in is None: infra_opt_in=os.environ.get("BH_INFRA")=="1"
    c=str(code).zfill(2)
    if not is_registered(c): return False,"unregistered sector "+c+" (fail closed)"
    cls=classification(c)
    if cls==DISABLED: return False,"sector "+c+" disabled"
    if cls==INFRA and not infra_opt_in:
        return False,"infrastructure sector "+c+": BH_INFRA=1 ownership authorization lagbe"
    if context in ("combined","resume"):
        if cls==MANUAL: return False,"manual-only sector "+c+": guided workflow, auto scan e cholbe na"
        if cls==CONTROLLED_ACTIVE and not active_opt_in:
            return False,"active sector "+c+": BH_ACTIVE=1 opt-in lagbe"
        if cls==SENSITIVE and not sensitive_opt_in:
            return False,"sensitive sector "+c+": BH_SENSITIVE=1 opt-in lagbe"
    return True,""
def may_run(code,active_opt_in=False):
    return gate(code,"combined",active_opt_in)[0]
