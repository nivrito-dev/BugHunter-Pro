"""Phase 8: assisted auth/business-logic workflow. Plans only, never logs in."""
ROLES=["anonymous","user A (own data)","user B (other user)","admin"]
CHECKS=[
 ("Horizontal access (IDOR)","As user B, open user A object URL/ID from your own test accounts","B must get 403/404, never A data"),
 ("Vertical access","As normal user, open admin URL from sitemap/JS routes","403/redirect to login, no admin data"),
 ("Unauthenticated access","Logged out, open account/dashboard/API URLs","Redirect to login, no private data in body"),
 ("Session after logout","Logout, then reuse old session cookie in your browser","Server must reject old session"),
 ("Session timeout","Stay idle past stated timeout, then act","Re-authentication required"),
 ("Password reset token","Request reset for your own account twice","Old token invalid, token single-use, expires"),
 ("Price/quantity tamper","In your own cart, change price/qty fields before submit","Server recalculates, ignores client price"),
 ("Coupon reuse","Apply your coupon, complete, try same coupon again","Second use rejected if single-use"),
 ("Race on balance/points","Submit same redeem twice quickly (own account)","Only one succeeds"),
 ("Role change via profile","Edit own profile, add role/is_admin field","Role unchanged server-side"),
]
def plan(domain, roles=ROLES):
    rows=[]
    for title,step,expect in CHECKS:
        rows.append({"check":title,"roles":roles,"step":step,"expected":expect,
                     "result":"UNKNOWN (human verify)","domain":domain})
    return rows
def matrix(roles=ROLES):
    return {r:["own data only" if r.startswith("user") else
               "all (admin)" if r=="admin" else "public only"] for r in roles}

SEVERITY={"Horizontal access (IDOR)":"high","Vertical access":"high","Unauthenticated access":"high",
 "Session after logout":"medium","Session timeout":"low","Password reset token":"high",
 "Price/quantity tamper":"high","Coupon reuse":"medium","Race on balance/points":"high",
 "Role change via profile":"critical"}
def evaluate(title, outcome, evidence=""):
    """outcome: pass|fail|skip. Returns (status, severity, evidence)."""
    if outcome=="fail":
        return ("FAIL", SEVERITY.get(title,"medium"), evidence or "human observed unexpected result")
    if outcome=="pass":
        return ("PASS","info", evidence or "human verified expected behaviour")
    return ("UNKNOWN","info","not tested by human yet")

PRIVATE_MARKERS=("logout","sign out","my account","my orders","order history","account settings","welcome back","dashboard")
def classify_unauth(status, location="", body=""):
    """Automatic unauthenticated-access verdict. Returns (status, severity, reason)."""
    loc=(location or "").lower(); b=(body or "").lower()
    if status in (401,403): return ("PASS","info",str(status)+" protected")
    if status in (301,302,303,307,308):
        if any(k in loc for k in ("login","signin","sign-in","auth")):
            return ("PASS","info","redirect to login")
        return ("UNKNOWN","info","redirect to "+loc[:60])
    if status==404: return ("PASS","info","404 not found")
    if status==200:
        if 'type="password"' in b or "type='password'" in b:
            return ("PASS","info","200 but login form")
        hits=[k for k in PRIVATE_MARKERS if k in b]
        if hits: return ("FAIL","high","200 without login, private markers: "+", ".join(hits[:3]))
        return ("UNKNOWN","info","200, private content kina nischit na")
    return ("UNKNOWN","info","status "+str(status))

def compare_access(status_a, body_a, status_b, body_b):
    """Same object URL as owner A vs other user B. FAIL if B sees A's content."""
    import difflib, re
    if status_b in (401,403,404): return ("PASS","info","B blocked "+str(status_b))
    if status_a!=200: return ("UNKNOWN","info","A nijei pay nai "+str(status_a))
    if status_b!=200: return ("UNKNOWN","info","B status "+str(status_b))
    norm=lambda t: re.sub(r"\s+"," ",(t or "").lower())[:6000]
    ratio=difflib.SequenceMatcher(None,norm(body_a),norm(body_b)).ratio()
    if ratio>0.85: return ("FAIL","high","B A-er content dekhte pacche, similarity "+str(round(ratio,2)))
    return ("PASS","info","B alada content, similarity "+str(round(ratio,2)))
