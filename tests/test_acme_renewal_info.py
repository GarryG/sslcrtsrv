"""Tests for RFC 9773 support in scs-acme-server and the issuer side:
- the directory advertises renewalInfo;
- GET renewal-info/<CertID> serves the stored upstream window, or a computed
  one, with Retry-After;
- newOrder's `replaces` is checked (other account, no shared identifier,
  alreadyReplaced) and stored;
- crtrequest.py's refresh_acme_certificate_windows() fetches the upstream
  window for current, non-superseded relayed certificates.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import datetime
import http.client
import json
import os
import secrets
import shutil
import tempfile
import unittest
from unittest import mock

import josepy as jose
from cryptography.hazmat.primitives.asymmetric import rsa

from sslcrtsrv import crtrequest
from sslcrtsrv.common import ari, database

from test_acme_order_handling import _AcmeHarness
from test_ari import _cert_with_aki

UTC = datetime.timezone.utc


def _issue(account_client_id, fqdns, aki=None, serial=None):
    """An order of `account_client_id` with an issued AcmeCertificate;
    returns (order, CertID, certificate PEM)."""
    database.create_certificate_entry(fqdns)
    order = database.create_acme_order(account_client_id, fqdns, json.dumps([{"type": "dns", "value": fqdns}]),
                                       database._utcnow() + datetime.timedelta(days=7))
    pem = _cert_with_aki(aki=aki or secrets.token_bytes(20), serial=serial or secrets.randbits(63) + 1)
    session = database.get_db_session()
    try:
        row = session.query(database.AcmeOrder).filter_by(id=order.id).first()
        row.status, row.finalized_at = 'valid', database._utcnow()
        session.commit()
    finally:
        session.close()
    database.insert_acme_certificate(order.id, pem, "", secrets.token_hex(32),
                                     database._utcnow() + datetime.timedelta(days=90))
    return order, ari.ari_cert_id(pem), pem


class RenewalInfoHarness(_AcmeHarness):
    def _get(self, path):
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, (json.loads(body) if body else None), resp

    def _new_order_with(self, fqdns, replaces):
        return self._post(f"{self.base}/new-order", json.dumps(
            {"identifiers": [{"type": "dns", "value": fqdns}], "replaces": replaces}).encode())


class TestRenewalInfoEndpoint(RenewalInfoHarness):
    def test_directory_advertises_renewal_info(self):
        status, body, _ = self._get("/acme/directory")
        self.assertEqual(status, 200)
        self.assertEqual(body["renewalInfo"], f"{self.base}/renewal-info")

    def test_unknown_certificate_is_404(self):
        status, _, _ = self._get("/acme/renewal-info/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")
        self.assertEqual(status, 404)

    def test_computed_window_without_upstream_data(self):
        _, cert_id, pem = _issue(self.client_id, "computed.test")
        status, body, resp = self._get(f"/acme/renewal-info/{cert_id}")
        self.assertEqual(status, 200)
        self.assertEqual(resp.getheader("Retry-After"), "21600")
        start, end = ari.default_renewal_window(pem)
        self.assertEqual(body["suggestedWindow"],
                         {"start": start.strftime('%Y-%m-%dT%H:%M:%SZ'), "end": end.strftime('%Y-%m-%dT%H:%M:%SZ')})

    def test_stored_upstream_window_is_served(self):
        order, cert_id, _ = _issue(self.client_id, "stored.test")
        acme_cert = database.get_acme_certificate_by_order_id(order.id)
        database.set_acme_certificate_ari(acme_cert.id,
                                          ari_window_start=datetime.datetime(2027, 3, 1, 10, tzinfo=UTC),
                                          ari_window_end=datetime.datetime(2027, 3, 3, 10, tzinfo=UTC))
        status, body, _ = self._get(f"/acme/renewal-info/{cert_id}")
        self.assertEqual(status, 200)
        self.assertEqual(body["suggestedWindow"], {"start": "2027-03-01T10:00:00Z", "end": "2027-03-03T10:00:00Z"})


class TestReplaces(RenewalInfoHarness):
    def setUp(self):
        super().setUp()
        self.fqdns = f"replace-{secrets.token_hex(4)}.test"
        _, self.cert_id, _ = _issue(self.client_id, self.fqdns)

    def _latest_order(self):
        session = database.get_db_session()
        try:
            return (session.query(database.AcmeOrder).filter_by(fqdns=self.fqdns, status='pending')
                    .order_by(database.AcmeOrder.id.desc()).first())
        finally:
            session.close()

    def test_own_certificate_is_stored(self):
        status, _ = self._new_order_with(self.fqdns, self.cert_id)
        self.assertEqual(status, 201)
        self.assertEqual(self._latest_order().replaces, self.cert_id)

    def test_unknown_certificate_is_ignored(self):
        status, _ = self._new_order_with(self.fqdns, "AAAA.AQ")
        self.assertEqual(status, 201)
        self.assertIsNone(self._latest_order().replaces)

    def test_malformed_replaces(self):
        status, body = self._new_order_with(self.fqdns, "not a cert id")
        self.assertEqual(status, 400)
        self.assertEqual(body["type"], "urn:ietf:params:acme:error:malformed")

    def test_other_accounts_certificate_is_rejected(self):
        other = database.create_acme_account(
            jwk_json=jose.JWKRSA(key=rsa.generate_private_key(65537, 2048).public_key()).json_dumps(),
            thumbprint=secrets.token_hex(16))
        _, foreign_id, _ = _issue(other.id, "foreign-" + self.fqdns)
        status, _ = self._new_order_with("foreign-" + self.fqdns, foreign_id)
        self.assertEqual(status, 403)

    def test_no_shared_identifier_is_rejected(self):
        status, _ = self._new_order_with("other-" + self.fqdns, self.cert_id)
        self.assertEqual(status, 400)

    def _finalized_replacement(self, status):
        session = database.get_db_session()
        try:
            session.add(database.AcmeOrder(account_client_id=self.client_id, fqdns=self.fqdns,
                                           identifiers_json="[]", status=status,
                                           expires_at=database._utcnow() + datetime.timedelta(days=1),
                                           finalized_at=database._utcnow(), replaces=self.cert_id))
            session.commit()
        finally:
            session.close()

    def _assert_already_replaced(self):
        code, body = self._new_order_with(self.fqdns, self.cert_id)
        self.assertEqual(code, 409)
        self.assertEqual(body["type"], "urn:ietf:params:acme:error:alreadyReplaced")

    def test_already_replaced_while_processing(self):
        self._finalized_replacement('processing')
        self._assert_already_replaced()

    def test_already_replaced_when_issued_and_downloaded(self):
        self._finalized_replacement('valid')
        session = database.get_db_session()
        try:
            order = (session.query(database.AcmeOrder).filter_by(replaces=self.cert_id)
                     .order_by(database.AcmeOrder.id.desc()).first())
            order_id = order.id
        finally:
            session.close()
        database.insert_acme_certificate(order_id, _cert_with_aki(), "", secrets.token_hex(32),
                                         database._utcnow() + datetime.timedelta(days=90))
        database.mark_acme_certificate_downloaded(database.get_acme_certificate_by_order_id(order_id).id)
        self._assert_already_replaced()

    def test_failed_replacement_does_not_block_the_next_one(self):
        self._finalized_replacement('invalid')
        status, _ = self._new_order_with(self.fqdns, self.cert_id)
        self.assertEqual(status, 201)
        self.assertEqual(self._latest_order().replaces, self.cert_id)


class TestRefreshAcmeWindows(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="acme-ari-refresh-test-")
        self.cert_home = os.path.join(self.data_dir, "certs")
        os.makedirs(self.cert_home)
        database.configure_database({"data_dir": self.data_dir})
        database.init_database()
        account = database.create_acme_account(jwk_json="{}", thumbprint=secrets.token_hex(16))
        self.account_id = account.id
        self.fqdns = "relay.test"
        self.old_order, _, _ = _issue(self.account_id, self.fqdns)
        self.order, _, self.pem = _issue(self.account_id, self.fqdns)
        home = crtrequest.create_certificate_directory(
            self.cert_home, database.get_certificate_id(self.fqdns), crtrequest.acme_home_suffix(self.account_id))
        os.makedirs(os.path.join(home, "relay.test_ecc"))
        with open(os.path.join(home, "relay.test_ecc", "relay.test.conf"), "w") as f:
            f.write("Le_API='https://acme.example/directory'\nLe_NextRenewTime='1800000000'\n")

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def test_fetches_window_for_current_certificate_only(self):
        start = datetime.datetime(2027, 3, 1, tzinfo=UTC)
        end = datetime.datetime(2027, 3, 3, tzinfo=UTC)
        with mock.patch.object(crtrequest.ari, "fetch_renewal_info", return_value=(start, end, 3600)) as fetch:
            crtrequest.refresh_acme_certificate_windows(self.cert_home)
        fetch.assert_called_once()
        self.assertEqual(fetch.call_args.args[:2], ("https://acme.example/directory", self.pem))
        current = database.get_acme_certificate_by_order_id(self.order.id)
        self.assertEqual(current.ari_window_start, start.replace(tzinfo=None))
        self.assertIsNone(database.get_acme_certificate_by_order_id(self.old_order.id).ari_window_start)

        with mock.patch.object(crtrequest.ari, "fetch_renewal_info") as fetch:
            crtrequest.refresh_acme_certificate_windows(self.cert_home)
        fetch.assert_not_called()  # next check not due yet

    def test_failed_fetch_retries_later(self):
        with mock.patch.object(crtrequest.ari, "fetch_renewal_info", return_value=None):
            crtrequest.refresh_acme_certificate_windows(self.cert_home)
        current = database.get_acme_certificate_by_order_id(self.order.id)
        self.assertIsNone(current.ari_window_start)
        self.assertIsNotNone(current.ari_next_check_at)


if __name__ == "__main__":
    unittest.main()
