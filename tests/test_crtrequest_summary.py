"""Tests for crtrequest.py's --summary flag and process_certificates()'s
optional `counts` bookkeeping (total/renewed/not_due/errors) it's built on.

The one acme.sh-invoking boundary (_attempt_issue_or_renew) is mocked
throughout, matching tests/test_acme_traditional_coexistence.py's existing
pattern - these tests are about process_certificates()'s branching/counting
logic, not acme.sh itself.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import datetime
import secrets
import shutil
import tempfile
import unittest
from unittest import mock

from sslcrtsrv import crtrequest
from sslcrtsrv.common import database


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


class CountsTestCase(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="crtrequest-summary-test-")
        database.configure_database({"data_dir": self.data_dir})
        database.init_database()

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def _fresh_counts(self):
        return {'total': 0, 'renewed': 0, 'not_due': 0, 'errors': 0}


class TestSingleCertNamePath(CountsTestCase):
    def test_successful_attempt_counts_as_renewed(self):
        fqdns = f"renew-{secrets.token_hex(4)}.test"
        counts = self._fresh_counts()
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew", return_value=True):
            result = crtrequest.process_certificates(cert_name=fqdns, counts=counts)
        self.assertTrue(result)
        self.assertEqual(counts, {'total': 1, 'renewed': 1, 'not_due': 0, 'errors': 0})

    def test_failed_attempt_counts_as_error(self):
        fqdns = f"fail-{secrets.token_hex(4)}.test"
        counts = self._fresh_counts()
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew", return_value=False):
            result = crtrequest.process_certificates(cert_name=fqdns, counts=counts)
        self.assertFalse(result)
        self.assertEqual(counts, {'total': 1, 'renewed': 0, 'not_due': 0, 'errors': 1})

    def test_manually_managed_certificate_counts_as_not_due(self):
        fqdns = f"manual-{secrets.token_hex(4)}.test"
        database.create_certificate_entry(fqdns, acme_provider=crtrequest.MANUAL_ACME_PROVIDER)
        counts = self._fresh_counts()
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew") as stub:
            result = crtrequest.process_certificates(cert_name=fqdns, counts=counts)
        stub.assert_not_called()
        self.assertTrue(result)
        self.assertEqual(counts, {'total': 1, 'renewed': 0, 'not_due': 1, 'errors': 0})

    def test_counts_none_does_not_raise(self):
        fqdns = f"nocounts-{secrets.token_hex(4)}.test"
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew", return_value=True):
            result = crtrequest.process_certificates(cert_name=fqdns)
        self.assertTrue(result)


class TestBatchModePath(CountsTestCase):
    def _add_relation(self, fqdns):
        client_id = f"client-{secrets.token_hex(4)}"
        database.save_client(client_id, "fake-public-key-pem", status="confirmed")
        database.add_client_certificate_relation(client_id, fqdns, status=1)
        return client_id

    def test_new_domain_counts_as_renewed(self):
        fqdns = f"new-{secrets.token_hex(4)}.test"
        self._add_relation(fqdns)
        counts = self._fresh_counts()
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew", return_value=True):
            result = crtrequest.process_certificates(counts=counts)
        self.assertTrue(result)
        self.assertGreaterEqual(counts['total'], 1)
        self.assertEqual(counts['renewed'], counts['total'])
        self.assertEqual(counts['errors'], 0)

    def test_acme_account_relation_is_not_issued_traditionally(self):
        fqdns = f"acme-only-{secrets.token_hex(4)}.test"
        account = database.create_acme_account(jwk_json="{}", thumbprint=secrets.token_hex(16))
        database.add_client_certificate_relation(account.id, fqdns, status=1)
        counts = self._fresh_counts()
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew") as stub:
            result = crtrequest.process_certificates(counts=counts)
        stub.assert_not_called()
        self.assertTrue(result)
        self.assertEqual(counts['total'], 0)

    def test_fqdns_shared_with_traditional_client_is_still_issued_once(self):
        fqdns = f"shared-{secrets.token_hex(4)}.test"
        account = database.create_acme_account(jwk_json="{}", thumbprint=secrets.token_hex(16))
        database.add_client_certificate_relation(account.id, fqdns, status=1)
        self._add_relation(fqdns)
        counts = self._fresh_counts()
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew", return_value=True) as stub:
            crtrequest.process_certificates(counts=counts)
        self.assertEqual([c.args[0] for c in stub.call_args_list], [fqdns])

    def test_still_valid_certificate_counts_as_not_due(self):
        fqdns = f"valid-{secrets.token_hex(4)}.test"
        self._add_relation(fqdns)
        database.create_certificate_entry(fqdns)
        database.update_certificate(
            fqdns=fqdns, public_key="CERT-PEM", private_key="KEY-PEM", intermediates="",
            validity_end_date=_utcnow() + datetime.timedelta(days=60))
        counts = self._fresh_counts()
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew") as stub:
            result = crtrequest.process_certificates(counts=counts)
        stub.assert_not_called()
        self.assertTrue(result)
        self.assertEqual(counts, {'total': 1, 'renewed': 0, 'not_due': 1, 'errors': 0})

    def test_due_for_renewal_counts_as_renewed_or_error(self):
        fqdns = f"due-{secrets.token_hex(4)}.test"
        self._add_relation(fqdns)
        database.create_certificate_entry(fqdns)
        database.update_certificate(
            fqdns=fqdns, public_key="CERT-PEM", private_key="KEY-PEM", intermediates="",
            validity_end_date=_utcnow() + datetime.timedelta(days=5))

        counts = self._fresh_counts()
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew", return_value=True):
            crtrequest.process_certificates(counts=counts)
        self.assertEqual(counts, {'total': 1, 'renewed': 1, 'not_due': 0, 'errors': 0})

        counts = self._fresh_counts()
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew", return_value=False):
            result = crtrequest.process_certificates(counts=counts)
        self.assertFalse(result)
        self.assertEqual(counts, {'total': 1, 'renewed': 0, 'not_due': 0, 'errors': 1})

    def test_manually_managed_counts_as_not_due_and_is_not_attempted(self):
        fqdns = f"manual-batch-{secrets.token_hex(4)}.test"
        self._add_relation(fqdns)
        database.create_certificate_entry(fqdns, acme_provider=crtrequest.MANUAL_ACME_PROVIDER)
        counts = self._fresh_counts()
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew") as stub:
            result = crtrequest.process_certificates(counts=counts)
        stub.assert_not_called()
        self.assertTrue(result)
        self.assertEqual(counts, {'total': 1, 'renewed': 0, 'not_due': 1, 'errors': 0})

    def test_total_equals_sum_of_the_other_three_across_a_mixed_batch(self):
        not_due_fqdns = f"mixed-notdue-{secrets.token_hex(4)}.test"
        self._add_relation(not_due_fqdns)
        database.create_certificate_entry(not_due_fqdns)
        database.update_certificate(
            fqdns=not_due_fqdns, public_key="CERT-PEM", private_key="KEY-PEM", intermediates="",
            validity_end_date=_utcnow() + datetime.timedelta(days=60))

        renewed_fqdns = f"mixed-renewed-{secrets.token_hex(4)}.test"
        self._add_relation(renewed_fqdns)

        error_fqdns = f"mixed-error-{secrets.token_hex(4)}.test"
        self._add_relation(error_fqdns)
        database.create_certificate_entry(error_fqdns)
        database.update_certificate(
            fqdns=error_fqdns, public_key="CERT-PEM", private_key="KEY-PEM", intermediates="",
            validity_end_date=_utcnow() + datetime.timedelta(days=5))

        counts = self._fresh_counts()

        def fake_attempt(fqdns, *args, **kwargs):
            return fqdns != error_fqdns

        with mock.patch.object(crtrequest, "_attempt_issue_or_renew", side_effect=fake_attempt):
            result = crtrequest.process_certificates(counts=counts)

        self.assertFalse(result)
        self.assertEqual(counts['total'], 3)
        self.assertEqual(counts['total'], counts['renewed'] + counts['not_due'] + counts['errors'])
        self.assertEqual(counts['not_due'], 1)
        self.assertEqual(counts['renewed'], 1)
        self.assertEqual(counts['errors'], 1)


class TestSummaryArgument(unittest.TestCase):
    def test_defaults_to_false(self):
        with mock.patch("sys.argv", ["crtrequest.py"]):
            args = crtrequest.parse_arguments()
        self.assertFalse(args.summary)

    def test_flag_sets_it(self):
        with mock.patch("sys.argv", ["crtrequest.py", "--summary"]):
            args = crtrequest.parse_arguments()
        self.assertTrue(args.summary)


if __name__ == "__main__":
    unittest.main()
