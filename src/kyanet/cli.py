"""kyanet command line: IP, domain and CIDR lookups from free public sources."""
import argparse
import csv
import io
import json
import os
import re
import sys

from . import __version__
from .sources import classify, lookup

PINK = "\x1b[38;2;240;166;255m"
DIM = "\x1b[2m"
RED = "\x1b[38;2;255;92;122m"
RST = "\x1b[0m"
IP4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOM = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.I)


def extract(text):
    """Unique IPv4 addresses and domains found in free text, in order of appearance."""
    seen, out = set(), []
    for m in sorted([(m.start(), m.group()) for m in IP4.finditer(text)] + [(m.start(), m.group().lower()) for m in DOM.finditer(text)]):
        k, v = classify(m[1])
        if k in ("ip", "domain") and v not in seen:
            seen.add(v)
            out.append(v)
    return out


def _c(on, code, s):
    return (code + s + RST) if on else s


def render(r, color=True):
    h = lambda s: _c(color, PINK, s)
    d = lambda s: _c(color, DIM, s)
    L = []
    t = r.get("type")
    L.append(h("%s  %s" % (t.upper(), r.get("query"))))
    if r.get("error"):
        L.append("  " + _c(color, RED, r["error"]))
        return "\n".join(L)
    if r.get("note"):
        L.append("  " + r["note"])
    row = lambda k, v: L.append("  %-12s %s" % (k, v)) if v not in (None, "", [], {}) else None
    if t == "ip":
        n = r.get("network") or {}
        row("network", " ".join(x for x in [n.get("prefix"), ",".join(n.get("asn") or []), n.get("holder")] if x))
        row("rpki", n.get("rpki"))
        g = r.get("geo") or {}
        row("location", ", ".join(x for x in [g.get("city"), g.get("region"), g.get("country")] if x))
        row("isp", g.get("isp"))
        row("rdns", ", ".join(r.get("rdns") or []))
        row("abuse", r.get("abuse_contact"))
        for hit in r.get("lists") or []:
            row("listed", "%s (%s) %s" % (hit["list"], hit["kind"], hit["note"]))
        gn = r.get("greynoise")
        if gn:
            row("greynoise", ("%s%s" % (gn.get("classification") or "seen", " (common service)" if gn.get("riot") else "")) if gn.get("seen") else "not seen")
        if r.get("otx") is not None:
            row("otx", "%d pulse%s" % (r["otx"]["pulses"], "" if r["otx"]["pulses"] == 1 else "s"))
    elif t == "domain":
        for k, v in (r.get("dns") or {}).items():
            row(k, ", ".join(v) if k != "TXT" else "%d record%s" % (len(v), "" if len(v) == 1 else "s"))
        g = r.get("registration") or {}
        row("registrar", g.get("registrar"))
        row("created", g.get("created"))
        row("expires", g.get("expires"))
        row("status", ", ".join(g.get("status") or []))
        row("spf", "yes" if (r.get("email_auth") or {}).get("spf") else "no")
        if r.get("otx") is not None:
            row("otx", "%d pulse%s" % (r["otx"]["pulses"], "" if r["otx"]["pulses"] == 1 else "s"))
    elif t == "cidr":
        for k in ("network", "last", "netmask", "wildcard", "addresses", "usable_hosts"):
            row(k, r.get(k))
        row("scope", "private" if r.get("private") else "global" if r.get("global") else "reserved")
        rt = r.get("routing") or {}
        row("routing", " ".join(x for x in [rt.get("announced_as"), ",".join(rt.get("asn") or []), rt.get("holder")] if x))
    v = r.get("virustotal")
    if v:
        row("virustotal", "%d malicious, %d suspicious, %d harmless" % (v["malicious"], v["suspicious"], v["harmless"]))
    th = r.get("threat")
    if th:
        row("threat", "%s (estimate)%s" % (th["label"], ": " + ", ".join(th["reasons"]) if th["reasons"] else ""))
    for k, e in (r.get("errors") or {}).items():
        L.append(d("  ! %s: %s" % (k, e)))
    return "\n".join(L)


def flat(r):
    """One CSV-friendly row."""
    n, g, th = r.get("network") or {}, r.get("geo") or {}, r.get("threat") or {}
    return {"query": r.get("query"), "type": r.get("type"), "asn": ",".join(n.get("asn") or (r.get("routing") or {}).get("asn") or []), "holder": n.get("holder") or (r.get("routing") or {}).get("holder") or "",
            "prefix": n.get("prefix") or "", "country": g.get("cc") or "", "city": g.get("city") or "", "rdns": ",".join(r.get("rdns") or []), "listed": ";".join(x["list"] for x in r.get("lists") or []),
            "threat": th.get("label", ""), "registrar": (r.get("registration") or {}).get("registrar") or "", "expires": (r.get("registration") or {}).get("expires") or ""}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="kyanet", description="IP, domain and CIDR lookups from free public sources. No API keys needed.")
    ap.add_argument("targets", nargs="*", help="IP, domain or CIDR. Use - to read targets from stdin (one per line).")
    ap.add_argument("--extract", action="store_true", help="read free text on stdin and look up every IPv4 address and domain in it")
    ap.add_argument("--vt", action="store_true", help="also ask VirusTotal (needs your own KYANET_VT_KEY, on demand only)")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--csv", action="store_true", help="print one CSV row per target")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--max", type=int, default=50, help="most targets per run (default 50)")
    ap.add_argument("--version", action="version", version="kyanet " + __version__)
    a = ap.parse_args(argv)
    targets = list(a.targets)
    if a.extract:
        targets = extract(sys.stdin.read())
    elif targets == ["-"]:
        targets = [x.strip() for x in sys.stdin.read().splitlines() if x.strip() and not x.startswith("#")]
    if not targets:
        ap.print_help()
        return 2
    if len(targets) > a.max:
        print("kyanet: %d targets, looking up the first %d (change with --max)" % (len(targets), a.max), file=sys.stderr)
        targets = targets[: a.max]
    color = sys.stdout.isatty() and not a.no_color and not os.environ.get("NO_COLOR")
    results = [lookup(t, vt=a.vt) for t in targets]
    if a.json:
        print(json.dumps(results if len(results) != 1 else results[0], indent=2, ensure_ascii=False))
    elif a.csv:
        buf = io.StringIO()
        rows = [flat(r) for r in results]
        w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
        sys.stdout.write(buf.getvalue())
    else:
        print("\n\n".join(render(r, color) for r in results))
    return 1 if any(r.get("type") == "unknown" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
