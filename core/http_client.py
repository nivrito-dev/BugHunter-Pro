"""Safe HTTP client: scope-checked, IP-pinned (no DNS rebinding), size-limited."""
import gzip, http.client, os, socket, ssl, time
_SSL_CTX=None
def _ctx():
    global _SSL_CTX
    if _SSL_CTX is None: _SSL_CTX=ssl.create_default_context()
    return _SSL_CTX
from types import SimpleNamespace
from urllib.parse import urlencode, urljoin, urlparse
import requests
from requests.structures import CaseInsensitiveDict
from core.scope_guard import validate, ScopeError

LIMIT = 2 * 1024 * 1024

class _RawHeaders:
    def __init__(self, pairs): self._pairs = pairs
    def getlist(self, name): return [v for k, v in self._pairs if k.lower() == name.lower()]

class SafeClient:
    _last_by_host = {}
    _count = 0
    _b = os.environ.get("BUGHUNTER_BUDGET", "3000")
    try: budget = int(_b)
    except ValueError: raise ScopeError("Invalid BUGHUNTER_BUDGET (number lagbe): " + _b)
    if budget < 1: raise ScopeError("Invalid BUGHUNTER_BUDGET (1+ lagbe)")
    budget = min(budget, 3000)  # hard ceiling: env shudhu komate pare, barate na
    min_interval = 0.2  # max ~5 req/s per host, every sector
    def __init__(self, host, delay=0.5, timeout=10, strict=False):
        self.host, self.delay, self.timeout, self.strict = host, delay, timeout, strict
        self._last = 0

    @classmethod
    def throttle(cls, host, extra=0):
        """Central policy for HTTP + raw sockets: budget + min interval, no bypass."""
        if cls._count >= cls.budget:
            raise ScopeError(f"Request budget sesh ({cls.budget}, hard ceiling 3000)")
        try: iv = float(os.environ.get("BH_INTERVAL", "0") or 0)
        except Exception: iv = 0.0
        interval = max(cls.min_interval, extra or 0, min(max(iv, 0), 60))
        wait = interval - (time.time() - cls._last_by_host.get(host, 0))
        if wait > 0: time.sleep(wait)
        cls._last_by_host[host] = time.time(); cls._count += 1

    def _check(self, url):
        h = urlparse(url).hostname
        if not h:
            raise ScopeError("Bad URL: " + url)
        twin = self.host[4:] if self.host.startswith("www.") else "www." + self.host
        allowed = (self.host,) if self.strict else (self.host, twin)
        if h not in allowed:
            raise ScopeError(f"Redirect out of scope blocked: {h}")
        return validate(url)[1]  # validated public IPs, pinned below

    def _once(self, method, url, headers, params, timeout, allow_host=False):
        if method.upper() not in ("GET","HEAD","OPTIONS"):
            raise ScopeError("Safe Mode: only GET/HEAD/OPTIONS, "+method+" blocked (no harm to client)")
        if any(c in url for c in "\r\n\x00"): raise ScopeError("CRLF in URL blocked")
        for _k,_v in (headers or {}).items():
            if any(c in str(_k)+str(_v) for c in "\r\n\x00"): raise ScopeError("CRLF in header blocked")
        ips = self._check(url)
        if not ips:
            raise ScopeError("No validated IP for " + url)
        p = urlparse(url)
        ip = next((i for i in ips if ":" not in i), ips[0])
        port = p.port or (443 if p.scheme == "https" else 80)
        path = p.path or "/"
        q = p.query
        if params:
            q = (q + "&" if q else "") + urlencode(params)
        if q: path += "?" + q
        hdrs = {"Host": p.hostname, "User-Agent": "BugHunter-Pro/8.8 (authorized testing)",
                "Accept-Encoding": "gzip", "Connection": "close"}
        for k, v in (headers or {}).items():
            if k.lower() == "host":
                if allow_host and v.endswith(".example.com"): hdrs[k] = v
            else: hdrs[k] = v
        _rng=str((headers or {}).get("Range","")); _m=__import__("re").fullmatch(r"bytes=0-(\d+)",_rng.strip())
        _limit=min(int(_m.group(1))+1,4096) if _m else LIMIT
        if time.time()<getattr(SafeClient,"_breaker_until",0): raise ScopeError("Circuit breaker: server chape ache, scan thamano holo (60s cooldown)")
        SafeClient.throttle(self.host, extra=0 if self.strict else self.delay)
        raw = socket.create_connection((ip, port), timeout=timeout)
        if p.scheme == "https":
            raw = _ctx().wrap_socket(raw, server_hostname=p.hostname)
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.sock = raw
        try:
            conn.request(method, path, headers=hdrs)
            resp = conn.getresponse()
            pairs = resp.getheaders()
            data = b""
            if method != "HEAD":
                _deadline = time.time() + max(timeout * 3, 20)
                while len(data) <= _limit:
                    _left = _deadline - time.time()
                    if _left <= 0: raise ScopeError("Response too slow (total deadline), scan atke jabe na")
                    _st=getattr(conn.sock,"settimeout",None)
                    if _st: _st(min(timeout, _left))
                    _chunk = resp.read(min(65536, _limit + 1 - len(data)))
                    if not _chunk: break
                    data += _chunk
                data = data[:_limit]
            status = resp.status
            SafeClient._bad=(getattr(SafeClient,"_bad",0)+1) if (status==429 or status>=500) else 0
            if SafeClient._bad>=8: SafeClient._breaker_until=time.time()+60; SafeClient._bad=0
            if "gzip" in (dict((k.lower(),v) for k,v in pairs).get("content-encoding","")):
                try:
                    import zlib as _zl
                    _d=_zl.decompressobj(31); _out=b""; _cap=min(_limit, max(1048576, len(data)*100))
                    for _i in range(0,len(data),65536):
                        _out+=_d.decompress(data[_i:_i+65536], _cap+1-len(_out))
                        if len(_out)>_cap: break
                    data=_out[:_limit]
                except Exception: data=b""
        finally:
            conn.close()
        self._last = SafeClient._last_by_host[self.host] = time.time()
        r = requests.Response()
        r.status_code, r.url, r._content = status, url, data
        r.headers = CaseInsensitiveDict(pairs)
        r.raw = SimpleNamespace(headers=_RawHeaders(pairs))
        ct = r.headers.get("Content-Type", "")
        r.encoding = ct.split("charset=")[-1].strip() if "charset=" in ct else "utf-8"
        for sc in r.raw.headers.getlist("Set-Cookie"):
            pair = sc.split(";")[0]
            if "=" in pair:
                k, v = pair.split("=", 1); r.cookies.set(k.strip(), v.strip())
        return r

    def get(self, url, **kw):
        follow = kw.pop("allow_redirects", True)
        timeout = kw.pop("timeout", self.timeout)
        headers, params = kw.pop("headers", None), kw.pop("params", None)
        kw.pop("stream", None); _ah = kw.pop("allow_host", False)
        if url.startswith("/"): url = "https://" + self.host + url
        for _ in range(6):
            r = self._once("GET", url, headers, params, timeout, allow_host=_ah)
            params = None
            if follow and r.status_code in (301, 302, 303, 307, 308) and "Location" in r.headers:
                nxt = urljoin(url, r.headers["Location"])
                if url.startswith("https://") and nxt.startswith("http://"):
                    raise ScopeError("HTTPS downgrade redirect blocked")
                if urlparse(nxt).hostname != urlparse(url).hostname and headers:
                    headers = {k: v for k, v in headers.items() if k.lower() not in ("cookie", "authorization")}
                url = nxt; continue
            return r
        raise ScopeError("Too many redirects")

    def request(self, method, url, **kw):
        if url.startswith("/"): url = "https://" + self.host + url
        return self._once(method, url, kw.get("headers"), kw.get("params"), kw.get("timeout", self.timeout))

    def head(self, url, **kw):
        if url.startswith("/"): url = "https://" + self.host + url
        return self._once("HEAD", url, kw.get("headers"), None, kw.get("timeout", self.timeout))

def canonical_twin(host, location):
    h = urlparse(location or "").hostname
    twin = host[4:] if host.startswith("www.") else "www." + host
    return h if h == twin else host

def osv_json(method,path,payload=None):
    """Only external POST in the tool: OSV.dev, allowlisted host, capped, budgeted.
    Caller must already have BH_EXTERNAL=1 consent."""
    if method not in ("GET","POST") or not path.startswith(("/v1/querybatch","/v1/vulns/")):
        raise ScopeError("OSV path not allowlisted")
    SafeClient.throttle("api.osv.dev")
    import json as _j
    with requests.request(method,"https://api.osv.dev"+path,json=payload,timeout=20,stream=True,verify=True) as r:
        r.raise_for_status(); data=b""
        for chunk in r.iter_content(65536):
            data+=chunk
            if len(data)>LIMIT: raise ScopeError("OSV response too large")
    return _j.loads(data or b"{}")
