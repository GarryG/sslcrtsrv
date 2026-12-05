"""Tests for crtrequest.py's wildcard DNS-01 delegation check.

Let's Encrypt requires proof of control over a domain's base name in
addition to its wildcard form - for *.example.com, both
*._acme-challenge.example.com AND _acme-challenge.example.com must be
delegated, even when example.com itself isn't a separate SAN on the
certificate being requested. This exists because crtrequest.py's DNS
delegation check previously only verified the wildcard-specific name,
letting a wildcard-only certificate request pass its pre-flight DNS check
and then fail at Let's Encrypt regardless.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import unittest
from unittest import mock

from sslcrtsrv.crtrequest import _required_challenge_dns_names, check_dns_delegation


class TestRequiredChallengeDnsNames(unittest.TestCase):
    def test_normal_domain_needs_only_its_own_name(self):
        self.assertEqual(_required_challenge_dns_names("example.com"), ["_acme-challenge.example.com"])

    def test_subdomain_needs_only_its_own_name(self):
        self.assertEqual(_required_challenge_dns_names("mail.example.com"),
                         ["_acme-challenge.mail.example.com"])

    def test_wildcard_needs_both_its_own_name_and_the_base_domains(self):
        self.assertEqual(_required_challenge_dns_names("*.example.com"),
                         ["*._acme-challenge.example.com", "_acme-challenge.example.com"])


class TestCheckDnsDelegation(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch("sslcrtsrv.crtrequest.load_crtrequest_config",
                              return_value={"CHALLENGE_ALIAS": "dns.example.net"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _patch_resolve(self, targets):
        return mock.patch("sslcrtsrv.crtrequest._resolve_cname", side_effect=lambda name: targets.get(name))

    def test_wildcard_only_request_checks_both_names(self):
        targets = {
            "*._acme-challenge.example.com": "_acme-challenge.dns.example.net",
            "_acme-challenge.example.com": "_acme-challenge.dns.example.net",
        }
        with self._patch_resolve(targets) as mocked:
            self.assertTrue(check_dns_delegation("*.example.com"))
        checked_names = [call.args[0] for call in mocked.call_args_list]
        self.assertIn("*._acme-challenge.example.com", checked_names)
        self.assertIn("_acme-challenge.example.com", checked_names)

    def test_wildcard_fails_if_only_the_wildcard_name_is_delegated(self):
        targets = {"*._acme-challenge.example.com": "_acme-challenge.dns.example.net"}
        with self._patch_resolve(targets):
            self.assertFalse(check_dns_delegation("*.example.com"))

    def test_wildcard_fails_if_only_the_base_name_is_delegated(self):
        targets = {"_acme-challenge.example.com": "_acme-challenge.dns.example.net"}
        with self._patch_resolve(targets):
            self.assertFalse(check_dns_delegation("*.example.com"))

    def test_base_domain_already_present_separately_is_not_checked_twice(self):
        targets = {
            "*._acme-challenge.example.com": "_acme-challenge.dns.example.net",
            "_acme-challenge.example.com": "_acme-challenge.dns.example.net",
        }
        with self._patch_resolve(targets) as mocked:
            self.assertTrue(check_dns_delegation("example.com,*.example.com"))
        checked_names = [call.args[0] for call in mocked.call_args_list]
        self.assertEqual(checked_names.count("_acme-challenge.example.com"), 1)

    def test_normal_domain_is_unaffected(self):
        targets = {"_acme-challenge.example.com": "_acme-challenge.dns.example.net"}
        with self._patch_resolve(targets) as mocked:
            self.assertTrue(check_dns_delegation("example.com"))
        self.assertEqual(len(mocked.call_args_list), 1)


if __name__ == "__main__":
    unittest.main()
