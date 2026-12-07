import io
import unittest
from unittest import mock

from kyanet import sources
from kyanet.cli import extract, flat, render


class Offline(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(sources.classify("1.1.1.1"), ("ip", "1.1.1.1"))
        self.assertEqual(sources.classify("[2001:DB8::1]"), ("ip", "2001:db8::1"))
        self.assertEqual(sources.classify("10.0.0.5/8"), ("cidr", "10.0.0.0/8"))
        self.assertEqual(sources.classify("https://Example.com/path?x=1"), ("domain", "example.com"))
        self.assertEqual(sources.classify("not a thing")[0], None)
        self.assertEqual(sources.classify("999.1.1.1")[0], None)

    def test_cidr(self):
        r = sources.lookup_cidr("10.0.0.0/22")
        self.assertEqual((r["last"], r["netmask"], r["usable_hosts"], r["addresses"]), ("10.0.3.255", "255.255.252.0", 1022, 1024))
        self.assertTrue(r["private"])
        self.assertEqual(sources.lookup_cidr("10.0.0.0/31")["usable_hosts"], 2)

    def test_private_ip_skips_network(self):
        r = sources.lookup_ip("192.168.1.1")
        self.assertIn("note", r)
        self.assertNotIn("geo", r)

    def test_extract(self):
        t = "bad host 185.220.101.1 talked to evil.example.com and 185.220.101.1 again, mail a@foo.org 999.1.1.1"
        self.assertEqual(extract(t), ["185.220.101.1", "evil.example.com", "foo.org"])

    def test_verdict_and_failure_isolation(self):
        def boom(*a, **k):
            raise sources.Fetch("down")
        with mock.patch.object(sources, "get", boom):
            r = sources.lookup_ip("8.8.8.8")
        self.assertEqual(set(r["errors"]), {"network", "geo", "rdns", "abuse", "lists", "greynoise", "otx"})
        self.assertEqual(r["threat"]["label"], "clean")
        out = {"lists": [{"list": "x", "kind": "malware C2", "note": ""}], "greynoise": {"classification": "malicious"}}
        self.assertEqual(sources.verdict(out)["label"], "high")

    def test_render_and_flat(self):
        r = {"type": "ip", "query": "1.1.1.1", "network": {"prefix": "1.1.1.0/24", "asn": ["AS13335"], "holder": "CLOUDFLARENET"}, "rdns": ["one.one.one.one"], "threat": {"label": "clean", "score": 0, "reasons": []}}
        s = render(r, color=False)
        self.assertIn("AS13335", s)
        self.assertIn("one.one.one.one", s)
        self.assertEqual(flat(r)["asn"], "AS13335")


if __name__ == "__main__":
    unittest.main()
