"""Safe HTTP client: never leaves authorized scope, even via redirects."""
import time
from urllib.parse import urljoin, urlparse
import requests
from core.scope_guard import validate, ScopeError

class SafeClient:
    def __init__(self, host, delay=0.5, timeout=10):
        self.host = host
        self.delay = delay
        self.timeout = timeout
        self._last = 0
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "BugHunter-Pro/8.7 (authorized testing)"})

    def _check(self, url):
        h = urlparse(url).hostname
        if not h:
            raise ScopeError("Bad URL: " + url)
        # Exact host, plus apex<->www twin only; other subdomains need separate authorization
        twin = self.host[4:] if self.host.startswith("www.") else "www." + self.host
        if h not in (self.host, twin):
            raise ScopeError(f"Redirect out of scope blocked: {h}")
        validate(url)  # scheme/port/public-IP check

    def get(self, url, **kw):
        _follow = kw.pop("allow_redirects", True)
        _timeout = kw.pop("timeout", self.timeout)
        if url.startswith("/"):
            url = "https://" + self.host + url
        for _ in range(6):  # max 5 redirects
            self._check(url)
            wait = self.delay - (time.time() - self._last)
            if wait > 0:
                time.sleep(wait)
            kw.setdefault("stream", True)
            r = self.session.get(url, timeout=_timeout,
                                 allow_redirects=False, **kw)
            self._last = time.time()
            if _follow and r.status_code in (301, 302, 303, 307, 308) and "Location" in r.headers:
                url = urljoin(url, r.headers["Location"])
                r.close()
                continue
            limit = 2 * 1024 * 1024
            data = b""
            for chunk in r.iter_content(65536):
                data += chunk
                if len(data) >= limit:
                    data = data[:limit]
                    break
            r._content = data
            r.close()
            return r
        raise ScopeError("Too many redirects")

    def head(self, url, **kw):
        if url.startswith("/"):
            url = "https://" + self.host + url
        self._check(url)
        wait = self.delay - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        r = self.session.head(url, timeout=self.timeout,
                              allow_redirects=False, **kw)
        self._last = time.time()
        return r

def canonical_twin(host, location):
    """Return www/apex twin if redirect Location points there, else host."""
    h = urlparse(location or "").hostname
    twin = host[4:] if host.startswith("www.") else "www." + host
    return h if h == twin else host
