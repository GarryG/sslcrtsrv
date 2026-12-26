"""Tests for the native protocol's client-held-key mode ("CSR mode") on the
server side: a client's `certificates` request carrying a CSR
(common/server_utils.py's handle_certificates_request()), the per-relation
storage in common/database.py, and retrieve/info/listcerts serving the
relation's own certificate without any key.

In-process: messages go through Server.process_message() against a scratch
SQLite database, no socket.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import datetime
import json
import shutil
import tempfile
import unittest

from sslcrtsrv.common import database, csr_utils
from sslcrtsrv.common.message_utils import create_request_message
from sslcrtsrv.common.server_utils import Server

from csr_test_helpers import make_identity_keypair, make_cert_for_key

FQDNS = "a.example.com,b.example.com"


class CsrModeServerTestCase(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="server-csr-mode-test-")
        config_path = f"{self.data_dir}/server_config.json"
        with open(config_path, "w") as f:
            json.dump({"data_dir": self.data_dir, "registration_secret": "s3cr3t"}, f)
        self.server = Server(host="127.0.0.1", port=0, config_file_path=config_path)
        database.configure_database({"data_dir": self.data_dir})
        database.init_database()

        self.identity_key, identity_pem = make_identity_keypair()
        database.save_client("csr-client", identity_pem, status="confirmed")
        self.client = database.get_client("csr-client")
        self.cert_key = csr_utils.generate_private_key()

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def _request(self, request_type, **data):
        message = create_request_message(request_type, dict(client_id="csr-client", **data))
        return self.server.process_message(message, ("127.0.0.1", 1))

    def _request_with_csr(self, key=None, fqdns=FQDNS):
        csr = csr_utils.build_csr(key or self.cert_key, fqdns)
        return self._request("certificates", domains=fqdns, csr=csr)

    def _relation(self, fqdns=FQDNS):
        return database.get_client_certificate_relation(self.client.id, fqdns)

    def _issue(self, key=None, days=90):
        """What crtrequest.py's CSR pass stores after a successful issuance."""
        key = key or self.cert_key
        cert_pem = make_cert_for_key(key, FQDNS, days=days)
        end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)
        return cert_pem, database.store_relation_certificate(
            self.client.id, FQDNS, cert_pem, None, end,
            csr_utils.certificate_public_key_fingerprint(cert_pem))


class TestCsrRequest(CsrModeServerTestCase):
    def test_request_with_csr_creates_pending_csr_relation(self):
        response = self._request_with_csr()
        self.assertTrue(response["success"], response)
        self.assertEqual(response["data"]["key_mode"], "client")

        relation = self._relation()
        self.assertEqual(relation.status, 0, "a new request still needs admin approval")
        self.assertIn("BEGIN CERTIFICATE REQUEST", relation.csr_pem)
        self.assertEqual(relation.csr_key_fingerprint,
                         csr_utils.public_key_fingerprint(self.cert_key.public_key()))
        self.assertEqual(database.relation_key_mode(relation), "client")
        self.assertFalse(database.get_certificate(FQDNS).private_key, "the server must never hold a key")

    def test_csr_with_wrong_names_is_rejected_and_nothing_stored(self):
        csr = csr_utils.build_csr(self.cert_key, "other.example.com")
        response = self._request("certificates", domains=FQDNS, csr=csr)
        self.assertFalse(response["success"])
        self.assertIn("Invalid CSR", response["data"]["message"])
        self.assertIsNone(self._relation())

    def test_csr_with_identity_key_is_rejected(self):
        response = self._request_with_csr(key=self.identity_key)
        self.assertFalse(response["success"])
        self.assertIsNone(self._relation())

    def test_unconfirmed_client_cannot_send_csr(self):
        database.update_client_status("csr-client", "registered")
        self.assertFalse(self._request_with_csr()["success"])

    def test_existing_server_key_relation_switches_to_csr_mode_keeping_approval(self):
        database.create_certificate_entry(FQDNS)
        database.add_client_certificate_relation(self.client.id, FQDNS, status=1)
        self.assertTrue(self._request_with_csr()["success"])
        relation = self._relation()
        self.assertEqual(relation.status, 1)
        self.assertEqual(database.relation_key_mode(relation), "client")

    def test_new_key_after_issuance_marks_reissue_pending(self):
        self._request_with_csr()
        database.update_client_certificate_status(self.client.id, FQDNS, 1)
        _, stored = self._issue()
        self.assertTrue(stored)
        self.assertFalse(self._relation().csr_reissue_pending)

        new_key = csr_utils.generate_private_key()
        self.assertTrue(self._request_with_csr(key=new_key)["success"])
        relation = self._relation()
        self.assertTrue(relation.csr_reissue_pending)
        self.assertEqual(relation.csr_key_fingerprint, csr_utils.public_key_fingerprint(new_key.public_key()))
        self.assertIsNotNone(relation.cert_pem, "the old certificate stays until the new one is issued")

    def test_same_csr_again_is_not_a_rekey(self):
        csr = csr_utils.build_csr(self.cert_key, FQDNS)
        self._request("certificates", domains=FQDNS, csr=csr)
        database.update_client_certificate_status(self.client.id, FQDNS, 1)
        self._issue()
        self._request("certificates", domains=FQDNS, csr=csr)
        self.assertFalse(self._relation().csr_reissue_pending)


    def _issued_then_new_csr(self, **extra):
        self._request_with_csr()
        database.update_client_certificate_status(self.client.id, FQDNS, 1)
        self._issue()
        new_key = csr_utils.generate_private_key()
        csr = csr_utils.build_csr(new_key, FQDNS)
        return new_key, self._request("certificates", domains=FQDNS, csr=csr, **extra)

    def test_new_key_at_renewal_replaces_csr_without_reissue(self):
        new_key, response = self._issued_then_new_csr(reissue="at_renewal")
        self.assertTrue(response["success"], response)
        self.assertEqual(response["data"]["reissue"], "at_renewal")
        relation = self._relation()
        self.assertFalse(relation.csr_reissue_pending, "the new CSR waits for the scheduled renewal")
        self.assertEqual(relation.csr_key_fingerprint, csr_utils.public_key_fingerprint(new_key.public_key()))
        self.assertIsNotNone(relation.cert_pem)

    def test_explicit_reissue_now_marks_pending(self):
        _, response = self._issued_then_new_csr(reissue="now")
        self.assertTrue(response["success"], response)
        self.assertTrue(self._relation().csr_reissue_pending)

    def test_at_renewal_keeps_an_already_pending_reissue(self):
        self._issued_then_new_csr()
        self.assertTrue(self._relation().csr_reissue_pending)
        csr = csr_utils.build_csr(csr_utils.generate_private_key(), FQDNS)
        self._request("certificates", domains=FQDNS, csr=csr, reissue="at_renewal")
        self.assertTrue(self._relation().csr_reissue_pending)

    def test_invalid_reissue_value_is_rejected_and_nothing_stored(self):
        csr = csr_utils.build_csr(self.cert_key, FQDNS)
        response = self._request("certificates", domains=FQDNS, csr=csr, reissue="later")
        self.assertFalse(response["success"])
        self.assertIn("reissue", response["data"]["message"])
        self.assertIsNone(self._relation())


class TestCsrRelationStorage(CsrModeServerTestCase):
    def test_certificate_for_another_key_is_never_stored(self):
        self._request_with_csr()
        _, stored = self._issue(key=csr_utils.generate_private_key())
        self.assertFalse(stored)
        self.assertIsNone(self._relation().cert_pem)

    def test_requested_rows_until_issued(self):
        self._request_with_csr()
        database.update_client_certificate_status(self.client.id, FQDNS, 1)
        rows = [r for r in database.get_requested_certificate_rows() if r['fqdns'] == FQDNS]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['key_mode'], 'client')
        self._issue()
        self.assertFalse([r for r in database.get_requested_certificate_rows() if r['fqdns'] == FQDNS])

    def test_stale_download_report_uses_the_relations_own_certificate(self):
        self._request_with_csr()
        database.update_client_certificate_status(self.client.id, FQDNS, 1)
        self._issue(days=5)
        rows = [r for r in database.get_stale_certificate_downloads(days=21) if r['fqdns'] == FQDNS]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['key_mode'], 'client')
        self.assertIsNotNone(rows[0]['current_validity_end_date'])


class TestCsrRetrieveAndInfo(CsrModeServerTestCase):
    def setUp(self):
        super().setUp()
        self._request_with_csr()
        database.update_client_certificate_status(self.client.id, FQDNS, 1)

    def test_retrieve_before_issuance_is_not_available(self):
        response = self._request("retrieve", fqdns=FQDNS)
        self.assertFalse(response["success"])
        self.assertIn("not yet available", response["data"]["message"])

    def test_retrieve_returns_own_certificate_without_key(self):
        cert_pem, _ = self._issue()
        response = self._request("retrieve", fqdns=FQDNS)
        self.assertTrue(response["success"], response)
        data = response["data"]
        self.assertEqual(data["key_mode"], "client")
        self.assertIsNone(data["key"])
        self.assertEqual(data["cert"], cert_pem)
        self.assertIsNotNone(self._relation().last_download_at)

    def test_info_and_listcerts_report_client_key_mode(self):
        self._issue()
        info = self._request("info", fqdns=FQDNS)
        self.assertTrue(info["success"], info)
        self.assertEqual(info["data"]["certificate"]["key_mode"], "client")
        self.assertFalse(info["data"]["certificate"]["key_present"])

        listing = self._request("listcerts")
        self.assertTrue(listing["success"], listing)
        entry = [c for c in listing["data"]["certificates"] if c["name"] == FQDNS][0]
        self.assertEqual(entry["key_mode"], "client")
        self.assertIsNotNone(entry["valid_to"])


if __name__ == "__main__":
    unittest.main()
