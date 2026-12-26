"""Tests for ACME certificate download tracking (migration
0012_acme_download_tracking): downloads mark acme_certificates.downloaded_at,
finalize is refused (429 rateLimited) once an account has too many
undownloaded certificates for the same names, and an issued but never
downloaded replacement doesn't count for RFC 9773 alreadyReplaced.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import datetime
import http.client
import json
import secrets
import unittest
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from sslcrtsrv.common import database

from test_acme_order_handling import _AcmeHarness, _b64url
from test_acme_renewal_info import _issue


class _InlineThread:
    def __init__(self, target, args=(), daemon=None):
        self._target, self._args = target, args

    def start(self):
        self._target(*self._args)


class DownloadHarness(_AcmeHarness):
    def setUp(self):
        super().setUp()
        self.fqdns = f"dl-{secrets.token_hex(4)}.test"
        self.assertTrue(database.add_client_certificate_relation(self.client_id, self.fqdns, status=1))
        notify = mock.patch("sslcrtsrv.common.notify_utils.notify_error")
        self.notify_error = notify.start()
        self.addCleanup(notify.stop)
        # Run the notification thread inline so the test can see the call.
        inline = mock.patch("sslcrtsrv.common.acme_server_utils.threading.Thread", _InlineThread)
        inline.start()
        self.addCleanup(inline.stop)

    def _post_raw(self, url):
        protected = {"alg": "RS256", "nonce": self._get_nonce(), "url": url, "kid": self.account_url}
        protected_b64 = _b64url(json.dumps(protected).encode())
        signature = self.priv.sign(f"{protected_b64}.".encode(), padding.PKCS1v15(), hashes.SHA256())
        envelope = json.dumps({"protected": protected_b64, "payload": "",
                               "signature": _b64url(signature)}).encode()
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        conn.request("POST", url[len(f"http://127.0.0.1:{self.port}"):], body=envelope,
                     headers={"Content-Type": "application/jose+json"})
        resp = conn.getresponse()
        result = resp.status, resp.read(), resp.getheader("Retry-After")
        conn.close()
        return result

    def _cert_row(self, order_id):
        return database.get_acme_certificate_by_order_id(order_id)

    def _age(self, order_id, days):
        session = database.get_db_session()
        try:
            row = session.query(database.AcmeCertificate).filter_by(order_id=order_id).first()
            row.created_at = database._utcnow() - datetime.timedelta(days=days)
            session.commit()
        finally:
            session.close()

    def _finalize_new_order(self):
        status, order = self._new_order(self.fqdns)
        self.assertEqual(status, 201, order)
        return self._finalize_url(order, self.fqdns)


class TestDownloadMarker(DownloadHarness):
    def test_first_download_is_recorded_and_kept(self):
        order, _, _ = _issue(self.client_id, self.fqdns)
        self.assertIsNone(self._cert_row(order.id).downloaded_at)
        status, body, _ = self._post_raw(f"{self.base}/cert/{order.id}")
        self.assertEqual(status, 200, body)
        first = self._cert_row(order.id).downloaded_at
        self.assertIsNotNone(first)
        self._post_raw(f"{self.base}/cert/{order.id}")
        self.assertEqual(self._cert_row(order.id).downloaded_at, first)
        rows = {r['order_id']: r for r in database.get_acme_order_rows(account_client_id=self.client_id)}
        self.assertEqual(rows[order.id]['downloaded_at'], first)


class TestUndownloadedThrottle(DownloadHarness):
    def test_finalize_refused_at_the_limit(self):
        for _ in range(2):
            _issue(self.client_id, self.fqdns)
        status, body = self._finalize_new_order()
        self.assertEqual(status, 429, body)
        self.assertEqual(body["type"], "urn:ietf:params:acme:error:rateLimited")
        self.notify_error.assert_called_once()
        self.assertIn(self.fqdns, self.notify_error.call_args[0][2])

    def test_below_the_limit_is_allowed(self):
        _issue(self.client_id, self.fqdns)
        status, body = self._finalize_new_order()
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "processing")

    def test_downloaded_and_old_certificates_do_not_count(self):
        downloaded, _, _ = _issue(self.client_id, self.fqdns)
        database.mark_acme_certificate_downloaded(self._cert_row(downloaded.id).id)
        old, _, _ = _issue(self.client_id, self.fqdns)
        self._age(old.id, 8)
        _issue(self.client_id, self.fqdns)
        status, body = self._finalize_new_order()
        self.assertEqual(status, 200, body)

    def test_limit_zero_turns_the_check_off(self):
        for _ in range(3):
            _issue(self.client_id, self.fqdns)
        self.config["acme_undownloaded_limit"] = 0
        status, body = self._finalize_new_order()
        self.assertEqual(status, 200, body)

    def test_configured_limit_and_window(self):
        old, _, _ = _issue(self.client_id, self.fqdns)
        self._age(old.id, 3)
        self.config["acme_undownloaded_limit"] = 1
        self.config["acme_undownloaded_window_days"] = 2
        self.assertEqual(self._finalize_new_order()[0], 200)


class TestAlreadyReplacedNeedsDownload(DownloadHarness):
    def _replacement(self, cert_id):
        order, _, _ = _issue(self.client_id, self.fqdns)
        session = database.get_db_session()
        try:
            row = session.query(database.AcmeOrder).filter_by(id=order.id).first()
            row.replaces = cert_id
            session.commit()
        finally:
            session.close()
        return order

    def _new_order_replacing(self, cert_id):
        return self._post(f"{self.base}/new-order", json.dumps(
            {"identifiers": [{"type": "dns", "value": self.fqdns}], "replaces": cert_id}).encode())

    def test_undownloaded_replacement_does_not_block(self):
        _, cert_id, _ = _issue(self.client_id, self.fqdns)
        self._replacement(cert_id)
        status, body = self._new_order_replacing(cert_id)
        self.assertEqual(status, 201, body)

    def test_downloaded_replacement_blocks(self):
        _, cert_id, _ = _issue(self.client_id, self.fqdns)
        replacement = self._replacement(cert_id)
        database.mark_acme_certificate_downloaded(self._cert_row(replacement.id).id)
        status, body = self._new_order_replacing(cert_id)
        self.assertEqual(status, 409, body)
        self.assertEqual(body["type"], "urn:ietf:params:acme:error:alreadyReplaced")


if __name__ == "__main__":
    unittest.main()
