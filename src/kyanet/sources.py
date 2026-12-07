"""Lookups. Every source is free and public. Each lookup returns a plain dict; a source that
fails puts a short message under "errors" and the rest still comes back."""
import ipaddress
import os
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from .http import Fetch, get

RIPE = "https://stat.ripe.net/data/%s/data.json?resource=%s"
DOH = "https://cloudflare-dns.com/dns-query?name=%s&type=%s"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)


def classify(text):
    """Return ('ip'|'cidr'|'domain'|None, normalised value)."""
    t = str(text).strip().strip("[]").lower().rstrip(".")
    if not t:
        return None, t
    if t.startswith(("http://", "https://")):
        t = re.sub(r"^https?://", "", t).split("/")[0].split("?")[0].split(":")[0] if not re.match(r"^https?://[\d.]+/", t) else re.sub(r"^https?://", "", t).split("/")[0]
    if "/" in t:
        try:
            return "cidr", str(ipaddress.ip_network(t, strict=False))
        except ValueError:
            return None, t
    try:
        return "ip", str(ipaddress.ip_address(t))
    except ValueError:
        pass
    if DOMAIN_RE.match(t):
        return "domain", t
    return None, t


def _doh(name, rtype):
    d = get(DOH % (quote(name), rtype), ttl=900, headers={"accept": "application/dns-json"})
    vals = [a["data"].rstrip(".") for a in d.get("Answer", []) if a.get("type") == {"A": 1, "AAAA": 28, "NS": 2, "MX": 15, "TXT": 16, "PTR": 12}[rtype]]
    return [v for v in vals if v.strip() not in ("", "0")]


def _ripe(call, res, ttl=3600):
    d = get(RIPE % (call, quote(res)), ttl=ttl)
    return d.get("data", {})


def _tor_exits():
    t = get("https://check.torproject.org/torbulkexitlist", ttl=6 * 3600, as_text=True)
    return set(x.strip() for x in t.splitlines() if x.strip() and not x.startswith("#"))


def _feodo():
    return {x["ip_address"]: x for x in get("https://feodotracker.abuse.ch/downloads/ipblocklist.json", ttl=3600)}


def _ip_network(ip, out):
    d = _ripe("prefix-overview", ip)
    asns = d.get("asns") or []
    out["network"] = {"prefix": d.get("resource"), "announced": d.get("announced"), "asn": ["AS%s" % a["asn"] for a in asns], "holder": asns[0]["holder"] if asns else None}
    if asns:
        try:
            r = get("https://stat.ripe.net/data/rpki-validation/data.json?resource=%s&prefix=%s" % (asns[0]["asn"], quote(d.get("resource", ""))), ttl=3600).get("data", {})
            out["network"]["rpki"] = r.get("status")
        except Fetch:
            pass


def _ip_geo(ip, out):
    d = get("https://ipwho.is/" + quote(ip), ttl=24 * 3600)
    if not d.get("success", True):
        raise Fetch(d.get("message", "no data"))
    c = d.get("connection") or {}
    out["geo"] = {"country": d.get("country"), "cc": d.get("country_code"), "region": d.get("region"), "city": d.get("city"), "lat": d.get("latitude"), "lon": d.get("longitude"), "timezone": (d.get("timezone") or {}).get("id"), "isp": c.get("isp"), "org": c.get("org")}


def _ip_rdns(ip, out):
    rev = ipaddress.ip_address(ip).reverse_pointer
    out["rdns"] = _doh(rev, "PTR")


def _ip_abuse(ip, out):
    d = _ripe("abuse-contact-finder", ip, ttl=24 * 3600)
    out["abuse_contact"] = (d.get("abuse_contacts") or [None])[0]


def _ip_lists(ip, out):
    hits = []
    if ip in _tor_exits():
        hits.append({"list": "Tor exit nodes", "kind": "proxy", "note": "published by the Tor Project"})
    f = _feodo().get(ip)
    if f:
        hits.append({"list": "abuse.ch Feodo Tracker", "kind": "malware C2", "note": "%s, %s" % (f.get("malware"), f.get("status"))})
    out["lists"] = hits


def _ip_greynoise(ip, out):
    try:
        d = get("https://api.greynoise.io/v3/community/" + quote(ip), ttl=12 * 3600, headers={"key": os.environ["KYANET_GREYNOISE_KEY"]} if os.environ.get("KYANET_GREYNOISE_KEY") else None)
    except Fetch as e:
        if e.code == 404:
            out["greynoise"] = {"seen": False}
            return
        raise
    out["greynoise"] = {"seen": bool(d.get("noise") or d.get("riot")), "classification": d.get("classification"), "riot": bool(d.get("riot")), "name": d.get("name") if d.get("name") != "unknown" else None, "last_seen": d.get("last_seen"), "link": d.get("link")}


def _ip_otx(ip, out):
    kind = "IPv6" if ":" in ip else "IPv4"
    d = get("https://otx.alienvault.com/api/v1/indicators/%s/%s/general" % (kind, quote(ip)), ttl=12 * 3600)
    out["otx"] = {"pulses": (d.get("pulse_info") or {}).get("count", 0), "reputation": d.get("reputation"), "link": "https://otx.alienvault.com/indicator/ip/" + ip}


def _vt(kind, value, out):
    key = os.environ.get("KYANET_VT_KEY")
    if not key:
        raise Fetch("set KYANET_VT_KEY to use --vt (your own free VirusTotal key)")
    d = get("https://www.virustotal.com/api/v3/%s/%s" % (kind, quote(value)), ttl=6 * 3600, headers={"x-apikey": key})
    st = (d.get("data", {}).get("attributes", {}) or {}).get("last_analysis_stats", {})
    out["virustotal"] = {"malicious": st.get("malicious", 0), "suspicious": st.get("suspicious", 0), "harmless": st.get("harmless", 0), "link": "https://www.virustotal.com/gui/%s/%s" % ("ip-address" if kind == "ip_addresses" else "domain", value)}


def _run(tasks, out):
    """Run source functions in parallel; a failure becomes an entry under errors."""
    errs = {}

    def one(t):
        name, fn = t
        try:
            fn()
        except Fetch as e:
            errs[name] = str(e)
        except Exception as e:  # a bad source must never break the rest
            errs[name] = "failed (%s)" % type(e).__name__

    with ThreadPoolExecutor(max_workers=6) as ex:
        list(ex.map(one, tasks))
    if errs:
        out["errors"] = errs


def verdict(out):
    """Plain-language label from the evidence. An estimate, not a verdict."""
    score, why = 0, []
    for h in out.get("lists", []):
        score += 3 if h["kind"] == "malware C2" else 2
        why.append(h["list"])
    g = out.get("greynoise") or {}
    if g.get("classification") == "malicious":
        score += 2
        why.append("GreyNoise: malicious scanner")
    elif g.get("riot"):
        score -= 1
    if out.get("type") == "ip" and (out.get("otx") or {}).get("pulses", 0) >= 10:
        score += 1
        why.append("%d OTX pulses" % out["otx"]["pulses"])
    vt = out.get("virustotal") or {}
    if vt.get("malicious", 0) >= 3:
        score += 2
        why.append("VirusTotal: %d engines" % vt["malicious"])
    label = "high" if score >= 4 else "medium" if score >= 2 else "low" if score >= 1 else "clean"
    return {"label": label, "score": max(score, 0), "reasons": why, "note": "estimate from free public sources"}


def lookup_ip(ip, vt=False):
    ip = str(ipaddress.ip_address(ip))
    out = {"type": "ip", "query": ip}
    a = ipaddress.ip_address(ip)
    if a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast:
        out["note"] = "private or reserved address, nothing public to look up"
        return out
    tasks = [("network", lambda: _ip_network(ip, out)), ("geo", lambda: _ip_geo(ip, out)), ("rdns", lambda: _ip_rdns(ip, out)), ("abuse", lambda: _ip_abuse(ip, out)),
             ("lists", lambda: _ip_lists(ip, out)), ("greynoise", lambda: _ip_greynoise(ip, out)), ("otx", lambda: _ip_otx(ip, out))]
    if vt:
        tasks.append(("virustotal", lambda: _vt("ip_addresses", ip, out)))
    _run(tasks, out)
    out["threat"] = verdict(out)
    return out


def _rdap_domain(dom, out):
    d = get("https://rdap.org/domain/" + quote(dom), ttl=6 * 3600)
    ev = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in d.get("events", [])}
    reg = None
    for e in d.get("entities", []):
        if "registrar" in (e.get("roles") or []):
            for item in (e.get("vcardArray") or [None, []])[1]:
                if item[0] == "fn":
                    reg = item[3]
    out["registration"] = {"registrar": reg, "created": ev.get("registration"), "expires": ev.get("expiration"), "updated": ev.get("last changed"), "status": d.get("status", []), "nameservers": sorted(n.get("ldhName", "").lower() for n in d.get("nameservers", []))}


def _dns(dom, out):
    recs = {}
    with ThreadPoolExecutor(max_workers=5) as ex:
        for t, r in zip(("A", "AAAA", "NS", "MX", "TXT"), ex.map(lambda t: _safe(lambda: _doh(dom, t)), ("A", "AAAA", "NS", "MX", "TXT"))):
            if r:
                recs[t] = r
    out["dns"] = recs
    mail = recs.get("TXT", [])
    out["email_auth"] = {"spf": any("v=spf1" in x for x in mail)}


def _safe(fn):
    try:
        return fn()
    except Fetch:
        return []


def _dom_otx(dom, out):
    d = get("https://otx.alienvault.com/api/v1/indicators/domain/%s/general" % quote(dom), ttl=12 * 3600)
    out["otx"] = {"pulses": (d.get("pulse_info") or {}).get("count", 0), "link": "https://otx.alienvault.com/indicator/domain/" + dom}


def lookup_domain(dom, vt=False):
    dom = dom.lower().rstrip(".")
    out = {"type": "domain", "query": dom}
    tasks = [("dns", lambda: _dns(dom, out)), ("rdap", lambda: _rdap_domain(dom, out)), ("otx", lambda: _dom_otx(dom, out))]
    if vt:
        tasks.append(("virustotal", lambda: _vt("domains", dom, out)))
    _run(tasks, out)
    out["threat"] = verdict(out)
    return out


def lookup_cidr(cidr):
    n = ipaddress.ip_network(cidr, strict=False)
    out = {"type": "cidr", "query": str(n), "version": n.version, "network": str(n.network_address), "last": str(n.broadcast_address if n.version == 4 else n[-1]), "prefixlen": n.prefixlen, "addresses": n.num_addresses,
           "private": n.is_private, "global": n.is_global}
    if n.version == 4:
        out["netmask"] = str(n.netmask)
        out["wildcard"] = str(n.hostmask)
        out["usable_hosts"] = max(n.num_addresses - 2, n.num_addresses if n.prefixlen >= 31 else 0)
    if n.is_global:
        def net():
            d = _ripe("prefix-overview", str(n))
            asns = d.get("asns") or []
            out["routing"] = {"announced_as": d.get("resource"), "announced": d.get("announced"), "asn": ["AS%s" % a["asn"] for a in asns], "holder": asns[0]["holder"] if asns else None}
        _run([("routing", net)], out)
    return out


def lookup(text, vt=False):
    kind, v = classify(text)
    if kind == "ip":
        return lookup_ip(v, vt)
    if kind == "domain":
        return lookup_domain(v, vt)
    if kind == "cidr":
        return lookup_cidr(v)
    return {"type": "unknown", "query": str(text), "error": "not an IP address, domain or CIDR"}
