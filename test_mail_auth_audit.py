import unittest

import mail_auth_audit as ma


STRONG_DKIM_KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + ("A" * 240)


class TestMailAuthAudit(unittest.TestCase):
    def test_hardened_domain_scores_a_plus(self):
        rep = ma.audit_domain_records(
            domain="secure.example",
            spf_records=["v=spf1 include:_spf.mail.example -all"],
            dmarc_records=["v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@secure.example"],
            dkim_selectors={"sel1": f"v=DKIM1; k=rsa; p={STRONG_DKIM_KEY}"},
        )
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A+")
        self.assertEqual(rep.spf_dns_lookups, 1)

    def test_spoofable_domain_scores_f(self):
        rep = ma.audit_domain_records(
            domain="weak.example",
            spf_records=["v=spf1 +all"],
            dmarc_records=[],
            dkim_selectors={},
        )
        self.assertEqual(rep.score, 10)
        self.assertEqual(rep.grade, "F")
        self.assertTrue(any(c.status == "FAIL" and c.control == "SPF" for c in rep.checks))
        self.assertTrue(any(c.status == "FAIL" and c.control == "DMARC" for c in rep.checks))

    def test_spf_lookup_limit_and_multiple_records(self):
        many = "v=spf1 " + " ".join(f"include:s{i}.example" for i in range(12)) + " -all"
        checks, lookups = ma.audit_spf("big.example", [many])
        self.assertEqual(lookups, 12)
        self.assertTrue(any("10-DNS-lookup" in c.finding for c in checks))

        multi, _ = ma.audit_spf("dup.example", ["v=spf1 -all", "v=spf1 ~all"])
        self.assertTrue(any("Multiple SPF records" in c.finding for c in multi))

    def test_dmarc_monitor_only_and_dkim_revoked(self):
        dmarc = ma.audit_dmarc("mon.example", ["v=DMARC1; p=none"])
        self.assertTrue(any("monitor-only" in c.finding for c in dmarc))
        dkim = ma.audit_dkim("mon.example", {"old": "v=DKIM1; k=rsa; p="})
        self.assertTrue(any("revoked" in c.finding for c in dkim))

    def test_markdown_report(self):
        rep = ma.audit_domain_records("a.example", ["v=spf1 ~all"], ["v=DMARC1; p=quarantine; rua=mailto:a@a.example"], {})
        md = ma.format_markdown([rep])
        self.assertIn("## `a.example`", md)
        self.assertIn("DMARC", md)


if __name__ == "__main__":
    unittest.main()
