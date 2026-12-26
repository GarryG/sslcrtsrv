"""Tests for ACME order handling over real HTTP requests through the real
AcmeRequestHandler (same harness as test_acme_renewal_permission.py):
- new-order hands back the account's still-open order for the same fqdns
  instead of creating a new one per client retry;
- a repeated finalize of an already finalized order with the same key
  returns the order's current state instead of 403 orderNotReady;
- the optional crtrequest trigger on finalize
  (acme_trigger_crtrequest_on_finalize) writes <data_dir>/crtrequest.trigger,
  which the sslcrtsrv-crtrequest.path unit watches.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import base64
import http.client
import json
import os
import secrets
import shutil
import tempfile
import threading
import unittest
from datetime import timedelta
from http.server import ThreadingHTTPServer
from unittest import mock

import josepy as jose
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from sslcrtsrv.common import constants as common_constants
from sslcrtsrv.common import database
from sslcrtsrv.common.acme_server_utils import AcmeRequestHandler, build_routes


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def _csr_der(fqdns: str, key=None) -> bytes:
    """CSR for exactly the order's identifier, signed by a key that is not the account key."""
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, fqdns)]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(fqdns)]), critical=False)
           .sign(key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.DER)


class _AcmeHarness(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="acme-order-test-")
        database.configure_database({"data_dir": self.data_dir})
        database.init_database()
        self.trigger_path = os.path.join(self.data_dir, common_constants.CRTREQUEST_TRIGGER_FILENAME)

        self.priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = jose.JWKRSA(key=self.priv.public_key())
        client = database.create_acme_account(jwk_json=self.jwk.json_dumps(), thumbprint=secrets.token_hex(16))
        database.update_client_status(client.client_id, 'confirmed')
        self.client_id = client.id

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), AcmeRequestHandler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.config = {"acme_external_url": f"http://127.0.0.1:{self.port}/acme"}
        self.httpd.acme_config = self.config
        self.httpd.acme_routes = build_routes("/acme")
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

        self.base = f"http://127.0.0.1:{self.port}/acme"
        self.account_url = f"{self.base}/account/{self.client_id}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def _get_nonce(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        conn.request("HEAD", "/acme/new-nonce")
        resp = conn.getresponse()
        resp.read()
        nonce = resp.getheader("Replay-Nonce")
        conn.close()
        return nonce

    def _post(self, url, payload_bytes):
        protected = {"alg": "RS256", "nonce": self._get_nonce(), "url": url, "kid": self.account_url}
        protected_b64 = _b64url(json.dumps(protected).encode())
        payload_b64 = _b64url(payload_bytes)
        signature = self.priv.sign(f"{protected_b64}.{payload_b64}".encode(), padding.PKCS1v15(), hashes.SHA256())
        envelope = json.dumps({"protected": protected_b64, "payload": payload_b64,
                               "signature": _b64url(signature)}).encode()
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        conn.request("POST", url[len(f"http://127.0.0.1:{self.port}"):], body=envelope,
                     headers={"Content-Type": "application/jose+json"})
        resp = conn.getresponse()
        status, body = resp.status, json.loads(resp.read())
        conn.close()
        return status, body

    def _new_order(self, *names):
        return self._post(f"{self.base}/new-order", json.dumps(
            {"identifiers": [{"type": "dns", "value": n} for n in names]}).encode())

    def _finalize_url(self, order_body, fqdns, key=None):
        return self._post(order_body["finalize"], json.dumps({"csr": _b64url(_csr_der(fqdns, key))}).encode())


class TestNewOrderReuse(_AcmeHarness):
    def setUp(self):
        super().setUp()
        self.fqdns = f"reuse-{secrets.token_hex(4)}.test"

    def _order_count(self):
        session = database.get_db_session()
        try:
            return session.query(database.AcmeOrder).filter_by(fqdns=self.fqdns).count()
        finally:
            session.close()

    def test_pending_order_is_reused(self):
        status1, order1 = self._new_order(self.fqdns)
        status2, order2 = self._new_order(self.fqdns.upper())
        self.assertEqual((status1, status2), (201, 201))
        self.assertEqual(order1["finalize"], order2["finalize"])
        self.assertEqual(order2["status"], "pending")
        self.assertEqual(self._order_count(), 1)

    def test_ready_order_is_reused_and_finalizable(self):
        self.assertTrue(database.add_client_certificate_relation(self.client_id, self.fqdns, status=1))
        _, order1 = self._new_order(self.fqdns)
        status, order2 = self._new_order(self.fqdns)
        self.assertEqual(status, 201)
        self.assertEqual(order2["status"], "ready")
        self.assertEqual(order1["finalize"], order2["finalize"])
        status, body = self._finalize_url(order2, self.fqdns)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "processing")

    def test_finalized_order_is_not_reused(self):
        self.assertTrue(database.add_client_certificate_relation(self.client_id, self.fqdns, status=1))
        _, order1 = self._new_order(self.fqdns)
        self.assertEqual(self._finalize_url(order1, self.fqdns)[0], 200)
        status, order2 = self._new_order(self.fqdns)
        self.assertEqual(status, 201)
        self.assertNotEqual(order1["finalize"], order2["finalize"])
        self.assertEqual(self._order_count(), 2)
        # Still exactly one processing order per fqdns: the new one's finalize conflicts.
        status, body = self._finalize_url(order2, self.fqdns)
        self.assertEqual(status, 400, body)
        self.assertTrue(body["type"].endswith("orderConflict"), body)

    def test_expired_order_is_not_reused(self):
        _, order1 = self._new_order(self.fqdns)
        session = database.get_db_session()
        try:
            session.query(database.AcmeOrder).filter_by(fqdns=self.fqdns).update(
                {"expires_at": database._utcnow() - timedelta(minutes=1)})
            session.commit()
        finally:
            session.close()
        _, order2 = self._new_order(self.fqdns)
        self.assertNotEqual(order1["finalize"], order2["finalize"])

    def test_different_fqdns_set_or_account_gets_own_order(self):
        _, order1 = self._new_order(self.fqdns)
        _, order2 = self._new_order(self.fqdns, f"www.{self.fqdns}")
        self.assertNotEqual(order1["finalize"], order2["finalize"])
        other = database.create_acme_account(jwk_json=jose.JWKRSA(
            key=rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()).json_dumps(),
            thumbprint=secrets.token_hex(16))
        session = database.get_db_session()
        try:
            session.add(database.AcmeOrder(account_client_id=other.id, fqdns=self.fqdns,
                                           identifiers_json="[]", status="pending",
                                           expires_at=database._utcnow() + timedelta(days=1)))
            session.commit()
        finally:
            session.close()
        _, order3 = self._new_order(self.fqdns)
        self.assertEqual(order1["finalize"], order3["finalize"])


class TestRepeatedFinalize(_AcmeHarness):
    """A client that gave up polling resumes its stored order and finalizes it
    again (FortiOS): same key -> the order's current state, other key -> 403."""
    def setUp(self):
        super().setUp()
        self.fqdns = f"refinalize-{secrets.token_hex(4)}.test"
        self.csr_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.assertTrue(database.add_client_certificate_relation(self.client_id, self.fqdns, status=1))
        _, self.order = self._new_order(self.fqdns)
        status, body = self._finalize_url(self.order, self.fqdns, self.csr_key)
        self.assertEqual(status, 200, body)
        self.order_id = int(self.order["finalize"].rstrip("/").split("/")[-2])

    def _mark_valid(self):
        self.assertTrue(database.mark_acme_order_valid(self.order_id))

    def test_same_key_on_processing_order_returns_processing(self):
        status, body = self._finalize_url(self.order, self.fqdns, self.csr_key)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "processing")

    def test_same_key_on_valid_order_returns_certificate_url(self):
        self._mark_valid()
        status, body = self._finalize_url(self.order, self.fqdns, self.csr_key)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "valid")
        self.assertTrue(body["certificate"].endswith(f"/cert/{self.order_id}"))
        order = database.get_acme_order(self.order_id)
        self.assertEqual(order.status, "valid")

    def test_other_key_on_valid_order_is_rejected(self):
        self._mark_valid()
        status, body = self._finalize_url(self.order, self.fqdns)
        self.assertEqual(status, 403, body)
        self.assertTrue(body["type"].endswith("orderNotReady"), body)

    def test_garbage_payload_on_valid_order_is_rejected(self):
        self._mark_valid()
        status, body = self._post(self.order["finalize"], json.dumps({"csr": "AAAA"}).encode())
        self.assertEqual(status, 403, body)


class TestFinalizeTrigger(_AcmeHarness):
    def _finalize(self):
        fqdns = f"trigger-{secrets.token_hex(4)}.test"
        self.assertTrue(database.add_client_certificate_relation(self.client_id, fqdns, status=1))
        status, order = self._new_order(fqdns)
        self.assertEqual(status, 201, order)
        return self._finalize_url(order, fqdns)

    def test_default_writes_trigger(self):
        status, body = self._finalize()
        self.assertEqual(status, 200, body)
        self.assertTrue(os.path.exists(self.trigger_path))

    def test_option_off_writes_no_trigger(self):
        self.config["acme_trigger_crtrequest_on_finalize"] = False
        status, body = self._finalize()
        self.assertEqual(status, 200, body)
        self.assertEqual(body.get("status"), "processing")
        self.assertFalse(os.path.exists(self.trigger_path))

    def test_option_on_writes_trigger_in_data_dir(self):
        self.config["acme_trigger_crtrequest_on_finalize"] = True
        status, body = self._finalize()
        self.assertEqual(status, 200, body)
        self.assertTrue(os.path.exists(self.trigger_path))

    def test_unwritable_trigger_location_does_not_fail_finalize(self):
        self.config["acme_trigger_crtrequest_on_finalize"] = True
        with mock.patch.object(common_constants, "DATA_DIR", os.path.join(self.data_dir, "missing", "dir")):
            status, body = self._finalize()
        self.assertEqual(status, 200, body)
        self.assertEqual(body.get("status"), "processing")


if __name__ == "__main__":
    unittest.main()
