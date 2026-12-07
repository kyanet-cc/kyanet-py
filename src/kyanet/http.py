"""Tiny cached HTTP client on the standard library. Polite by default: identifies itself,
caches answers on disk and never retries in a loop."""
import hashlib
import json
import os
import time
import urllib.error
import urllib.request

UA = "kyanet/0.1 (+https://github.com/kyanet-cc/kyanet-py)"


def cache_dir():
    base = os.environ.get("KYANET_CACHE") or os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "kyanet")
    return base


def _path(url):
    return os.path.join(cache_dir(), hashlib.sha256(url.encode()).hexdigest()[:40] + ".json")


def get(url, ttl=3600, headers=None, timeout=12, as_text=False):
    """GET a URL. Returns parsed JSON (or text). Raises Fetch on failure. ttl seconds, 0 disables the cache."""
    p = _path(url)
    if ttl and not os.environ.get("KYANET_NO_CACHE"):
        try:
            if time.time() - os.path.getmtime(p) < ttl:
                with open(p, "r", encoding="utf-8") as f:
                    return json.load(f)["v"]
        except (OSError, ValueError, KeyError):
            pass
    req = urllib.request.Request(url, headers={"user-agent": UA, "accept": "application/json, text/plain", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(8_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raise Fetch("HTTP %d" % e.code, e.code)
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise Fetch(str(getattr(e, "reason", e))[:80])
    try:
        v = raw if as_text else json.loads(raw)
    except ValueError:
        raise Fetch("bad response")
    if ttl and not os.environ.get("KYANET_NO_CACHE"):
        try:
            os.makedirs(cache_dir(), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"v": v}, f)
        except OSError:
            pass
    return v


class Fetch(Exception):
    def __init__(self, msg, code=0):
        super().__init__(msg)
        self.code = code
