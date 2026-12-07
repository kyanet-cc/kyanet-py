# kyanet

IP, domain and CIDR lookups from free public sources. One command, no API keys, no dependencies beyond Python 3.8+.

```
$ kyanet 185.220.101.1
IP  185.220.101.1
  network      185.220.101.0/24 AS60729 TORSERVERS-NET Stiftung Erneuerbare Freiheit
  rpki         valid
  location     Hennigsdorf, Brandenburg, Germany
  rdns         berlin01.tor-exit.artikel10.org
  abuse        abuse@artikel10.org
  listed       Tor exit nodes (proxy) published by the Tor Project
  greynoise    malicious
  threat       high (estimate): Tor exit nodes, GreyNoise: malicious scanner
```

## Install

```
pip install git+https://github.com/kyanet-cc/kyanet-py
```

## Use

```
kyanet 1.1.1.1                    # IP: network, ASN, RPKI, location, rDNS, abuse contact, blocklists
kyanet example.com                # domain: DNS, registration (RDAP), SPF
kyanet 10.0.0.0/22                # CIDR: mask, range, usable hosts, routing for public ranges
kyanet 8.8.8.8 github.com --json  # several targets, JSON out
kyanet - < targets.txt --csv      # one target per line, CSV out
cat auth.log | kyanet --extract   # look up every IPv4 and domain found in text
kyanet 203.0.113.7 --vt           # add VirusTotal (your own key, on demand only)
```

As a library:

```python
import kyanet
r = kyanet.lookup("185.220.101.1")
print(r["threat"]["label"], r["network"]["asn"])
```

Every lookup returns a plain dict. If one source is down, its message appears under `errors` and everything else still comes back.

## Sources

All free and public. Nothing is scraped.

| Data | Source |
| --- | --- |
| ASN, prefix, holder, RPKI, abuse contact | [RIPEstat](https://stat.ripe.net/docs/data_api) |
| Location, ISP | [ipwho.is](https://ipwho.is) |
| DNS, reverse DNS | Cloudflare DNS over HTTPS |
| Domain registration | RDAP through [rdap.org](https://about.rdap.org) |
| Tor exit nodes | Tor Project bulk exit list |
| Botnet C2 | abuse.ch Feodo Tracker |
| Scanner and common-service tags | GreyNoise Community API (an optional key in `KYANET_GREYNOISE_KEY` raises the limit) |
| Pulse counts | AlienVault OTX, unauthenticated read |
| Engine verdicts | VirusTotal, only with `--vt` and your own `KYANET_VT_KEY` |

The threat label is an estimate built from those sources. A clean result does not mean an address is safe.

## Being polite

Answers are cached on disk (`~/.cache/kyanet`, override with `KYANET_CACHE`, disable with `KYANET_NO_CACHE=1`) for between 15 minutes and 24 hours, depending on the source. Runs are capped at 50 targets by default. VirusTotal is never called unless you pass `--vt`, because its free key has tight limits (4 requests a minute, 500 a day) and its terms do not allow bulk use. Respect each source's terms and rate limits when you script this.

## Develop

```
python -m unittest discover -s tests
```

The tests run offline. MIT licensed.
