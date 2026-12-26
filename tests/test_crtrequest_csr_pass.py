"""Tests for crtrequest.py's client-held-key (CSR mode) issuance pass
(process_csr_relations()) and the separate acme.sh homes every CSR-based
issuance uses.

Only the acme.sh boundary (request_new_certificate_from_csr()) is mocked: the
mock writes the certificate file acme.sh would have written into the home
directory it was asked to use.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import datetime
import os
import shutil
import tempfile
import unittest
from unittest import mock

from sslcrtsrv import crtrequest
from sslcrtsrv.common import database, csr_utils

from csr_test_helpers import make_identity_keypair, make_cert_for_key

FQDNS = "csr.example.com"


class CsrPassTestCase(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="crtrequest-csr-pass-test-")
        self.cert_home = os.path.join(self.data_dir, "certs")
        os.makedirs(self.cert_home)
        database.configure_database({"data_dir": self.data_dir})
        database.init_database()

        _, identity_pem = make_identity_keypair()
        database.save_client("csr-client", identity_pem, status="confirmed")
        self.client = database.get_client("csr-client")
        self.cert_key = csr_utils.generate_private_key()
        self._store_csr(self.cert_key)
        database.update_client_certificate_status(self.client.id, FQDNS, 1)

        self.acme_calls = []
        self.issue_key = None  # key the mocked acme.sh signs; None = the CSR's key

        patcher = mock.patch.object(crtrequest, "request_new_certificate_from_csr", side_effect=self._fake_acme)
        patcher.start()
        self.addCleanup(patcher.stop)
        config_patcher = mock.patch.object(crtrequest, "load_server_config",
                                           return_value={"cert_home_dir": self.cert_home})
        config_patcher.start()
        self.addCleanup(config_patcher.stop)

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def _store_csr(self, key):
        csr = csr_utils.build_csr(key, FQDNS)
        normalized, fingerprint = csr_utils.validate_client_csr(csr, FQDNS)
        database.set_relation_csr(self.client.id, FQDNS, normalized, fingerprint)

    def _fake_acme(self, order_id, fqdns, cert_id, csr_pem, **kwargs):
        self.acme_calls.append(dict(fqdns=fqdns, cert_id=cert_id, csr_pem=csr_pem, **kwargs))
        cert_dir = crtrequest.create_certificate_directory(self.cert_home, cert_id, kwargs.get("home_suffix"))
        key = self.issue_key or self.csr_key_for_call(csr_pem)
        with open(os.path.join(cert_dir, "ssl.cer"), "w") as f:
            f.write(make_cert_for_key(key, fqdns))
        return True, None

    def csr_key_for_call(self, csr_pem):
        return self.cert_key

    def _relation(self):
        return database.get_client_certificate_relation(self.client.id, FQDNS)

    def _run(self, **kwargs):
        return crtrequest.process_csr_relations(self.cert_home, "letsencrypt", False, False,
                                                check_dns=False, **kwargs)


class TestCsrPass(CsrPassTestCase):
    def test_issues_into_its_own_home_and_stores_on_the_relation(self):
        self.assertTrue(self._run())
        self.assertEqual(len(self.acme_calls), 1)
        call = self.acme_calls[0]
        self.assertEqual(call["home_suffix"], f"c{self.client.id}")
        self.assertTrue(call["force_reissue"])
        cert_id = database.get_certificate_id(FQDNS)
        self.assertTrue(os.path.isdir(os.path.join(self.cert_home, f"cert-{cert_id}-c{self.client.id}")))
        self.assertFalse(os.path.exists(os.path.join(self.cert_home, f"cert-{cert_id}")),
                         "the server-key issuance's home must not be touched")

        relation = self._relation()
        self.assertIsNotNone(relation.cert_pem)
        self.assertEqual(relation.cert_key_fingerprint, relation.csr_key_fingerprint)
        self.assertFalse(database.get_certificate(FQDNS).private_key)

    def test_valid_certificate_is_not_reissued(self):
        self._run()
        self.acme_calls.clear()
        self.assertTrue(self._run())
        self.assertEqual(self.acme_calls, [])

    def test_explicit_run_reissues_anyway(self):
        self._run()
        self.acme_calls.clear()
        self._run(fqdns=FQDNS, explicit=True)
        self.assertEqual(len(self.acme_calls), 1)

    def test_rekey_reissues_immediately_with_the_new_csr(self):
        self._run()
        self.acme_calls.clear()
        self.cert_key = csr_utils.generate_private_key()
        self._store_csr(self.cert_key)
        self.assertTrue(self._relation().csr_reissue_pending)

        self.assertTrue(self._run())
        self.assertEqual(len(self.acme_calls), 1)
        relation = self._relation()
        self.assertFalse(relation.csr_reissue_pending)
        self.assertEqual(relation.cert_key_fingerprint,
                         csr_utils.public_key_fingerprint(self.cert_key.public_key()))

    def test_certificate_for_a_different_key_is_discarded(self):
        self.issue_key = csr_utils.generate_private_key()
        self.assertFalse(self._run())
        relation = self._relation()
        self.assertIsNone(relation.cert_pem)
        self.assertIn("not the CSR's key", relation.last_issuance_error)

    def test_failure_is_recorded_and_retried_only_after_the_delay(self):
        self.issue_key = csr_utils.generate_private_key()
        self._run()
        self.acme_calls.clear()
        self.issue_key = None
        self._run()
        self.assertEqual(self.acme_calls, [], "a failed relation waits CSR_RETRY_AFTER_FAILURE")
        self._run(fqdns=FQDNS, explicit=True)
        self.assertEqual(len(self.acme_calls), 1)
        self.assertIsNone(self._relation().last_issuance_error)

    def test_pending_and_expired_permissions_are_skipped(self):
        database.update_client_certificate_status(self.client.id, FQDNS, 0)
        self._run()
        database.update_client_certificate_status(self.client.id, FQDNS, 1)
        database.set_permission_valid_until(self.client.id, FQDNS,
                                            datetime.datetime(2020, 1, 1))
        self._run()
        self.assertEqual(self.acme_calls, [])


class TestTraditionalPassLeavesCsrRelationsAlone(CsrPassTestCase):
    def test_batch_run_never_issues_a_server_key_certificate_for_csr_relations(self):
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew") as traditional:
            self.assertTrue(crtrequest.process_certificates(check_dns=False))
        traditional.assert_not_called()
        self.assertEqual(len(self.acme_calls), 1)

    def test_cert_name_with_only_csr_clients_skips_server_key_issuance(self):
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew") as traditional:
            self.assertTrue(crtrequest.process_certificates(cert_name=FQDNS, check_dns=False))
        traditional.assert_not_called()
        self.assertEqual(len(self.acme_calls), 1)

    def test_cert_name_with_a_server_key_client_issues_both(self):
        _, other_pem = make_identity_keypair()
        database.save_client("server-key-client", other_pem, status="confirmed")
        database.add_client_certificate_relation(database.get_client("server-key-client").id, FQDNS, status=1)
        with mock.patch.object(crtrequest, "_attempt_issue_or_renew", return_value=True) as traditional:
            self.assertTrue(crtrequest.process_certificates(cert_name=FQDNS, check_dns=False))
        traditional.assert_called_once()
        self.assertEqual(len(self.acme_calls), 1)


class TestIssuanceDirectories(CsrPassTestCase):
    def test_directory_names(self):
        self.assertEqual(crtrequest.certificate_directory_path("/x", 7), "/x/cert-7")
        self.assertEqual(crtrequest.certificate_directory_path("/x", 7, crtrequest.csr_home_suffix(3)),
                         "/x/cert-7-c3")
        self.assertEqual(crtrequest.certificate_directory_path("/x", 7, crtrequest.acme_home_suffix(4)),
                         "/x/cert-7-acme-a4")

    def test_cleanup_removes_only_unused_csr_and_acme_homes(self):
        self._run()
        cert_id = database.get_certificate_id(FQDNS)
        keep = [f"cert-{cert_id}", f"cert-{cert_id}-c{self.client.id}", "unrelated"]
        drop = [f"cert-{cert_id}-c999", f"cert-{cert_id}-acme-a999"]
        for name in keep + drop:
            os.makedirs(os.path.join(self.cert_home, name), exist_ok=True)

        crtrequest.cleanup_orphaned_issuance_dirs(self.cert_home)
        remaining = set(os.listdir(self.cert_home))
        self.assertTrue(set(keep) <= remaining)
        self.assertFalse(set(drop) & remaining)

        database.delete_client_certificate_relation(self.client.id, FQDNS)
        crtrequest.cleanup_orphaned_issuance_dirs(self.cert_home)
        self.assertNotIn(f"cert-{cert_id}-c{self.client.id}", os.listdir(self.cert_home))


if __name__ == "__main__":
    unittest.main()
