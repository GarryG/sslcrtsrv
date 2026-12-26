"""Tests for the client side of client-held-key mode ("CSR mode"):
common/client_keystore.py's key store (shared vs. named keys, rekey,
pruning) and Client.retrieve_certificate() installing a certificate with the
matching local key when the server sends none.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import json
import os
import shutil
import stat
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from cryptography.x509.oid import NameOID

from sslcrtsrv.common import client_utils, csr_utils
from sslcrtsrv import client as client_cli
from sslcrtsrv.common.client_keystore import ClientKeyStore, KeyStoreError, DEFAULT_KEY_NAME, add_months

from csr_test_helpers import make_cert_for_key

FQDNS = "host.example.com"


class KeyStoreTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="client-keystore-test-")
        self.config_path = os.path.join(self.tmp_dir, "client_config.json")
        self.config = {"client_id": "c1", "csr_defaults": {"subject": {"O": "Example GmbH"}}}
        with open(self.config_path, "w") as f:
            json.dump(self.config, f)
        self.store = ClientKeyStore(self.config_path, self.config)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _saved_config(self):
        with open(self.config_path) as f:
            return json.load(f)

    def _key_files(self, name=DEFAULT_KEY_NAME):
        d = os.path.join(self.store.key_dir, name)
        return sorted(os.listdir(d)) if os.path.isdir(d) else []


class TestKeyStore(KeyStoreTestCase):
    def test_default_key_is_shared_ec256_and_owner_only(self):
        fp1 = self.store.ensure_key(DEFAULT_KEY_NAME)
        fp2 = self.store.ensure_key(DEFAULT_KEY_NAME)
        self.assertEqual(fp1, fp2, "the shared key is reused, not regenerated")
        self.assertEqual(self.store.key_info(DEFAULT_KEY_NAME)["key_type"], "ec-256")
        path = os.path.join(self.store.key_dir, DEFAULT_KEY_NAME, f"{fp1}.key")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)
        self.assertEqual(self._saved_config()["csr_keys"][DEFAULT_KEY_NAME]["current"], fp1)

    def test_key_dir_defaults_next_to_the_config(self):
        self.assertEqual(self.store.key_dir, os.path.join(self.tmp_dir, "keys"))
        store = ClientKeyStore(self.config_path, {"csr_key_dir": "/elsewhere"})
        self.assertEqual(store.key_dir, "/elsewhere")

    def test_named_keys_are_independent(self):
        fp_default = self.store.ensure_key(DEFAULT_KEY_NAME)
        fp_dmz = self.store.ensure_key("dmz", "rsa-2048")
        self.assertNotEqual(fp_default, fp_dmz)
        self.assertEqual(self.store.key_info("dmz")["key_type"], "rsa-2048")

    def test_changing_type_of_existing_key_needs_rekey(self):
        self.store.ensure_key(DEFAULT_KEY_NAME)
        with self.assertRaises(KeyStoreError):
            self.store.ensure_key(DEFAULT_KEY_NAME, "rsa-3072")

    def test_invalid_key_names_rejected(self):
        for name in ("", "../x", "a/b", ".hidden"):
            with self.subTest(name=name), self.assertRaises(KeyStoreError):
                self.store.ensure_key(name)

    def test_csr_uses_current_key_and_configured_subject(self):
        fp = self.store.ensure_key(DEFAULT_KEY_NAME)
        csr = csr_utils.parse_and_validate_csr_pem(self.store.build_csr(FQDNS, DEFAULT_KEY_NAME))
        self.assertEqual(csr_utils.csr_public_key_fingerprint(csr), fp)
        self.assertEqual(csr.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value, "Example GmbH")

    def test_rekey_keeps_old_key_until_new_certificate_is_active(self):
        old_fp = self.store.ensure_key(DEFAULT_KEY_NAME)
        self.store.record_certificate(FQDNS, DEFAULT_KEY_NAME)
        self.store.mark_active(FQDNS, old_fp)

        new_fp = self.store.create_key(DEFAULT_KEY_NAME)
        self.assertEqual(self._key_files(), sorted([f"{old_fp}.key", f"{new_fp}.key"]))
        self.assertIsNotNone(self.store.find_key_pem(old_fp), "old certificate still installed")

        self.store.mark_active(FQDNS, new_fp)
        self.assertEqual(self._key_files(), [f"{new_fp}.key"], "old key pruned once unused")

    def test_shared_key_is_kept_while_another_certificate_uses_it(self):
        old_fp = self.store.ensure_key(DEFAULT_KEY_NAME)
        for fqdns in ("a.example.com", "b.example.com"):
            self.store.record_certificate(fqdns, DEFAULT_KEY_NAME)
            self.store.mark_active(fqdns, old_fp)
        new_fp = self.store.create_key(DEFAULT_KEY_NAME)
        self.store.mark_active("a.example.com", new_fp)
        self.assertIn(f"{old_fp}.key", self._key_files(), "b.example.com still uses the old key")
        self.store.mark_active("b.example.com", new_fp)
        self.assertEqual(self._key_files(), [f"{new_fp}.key"])


class TestRetrieveInCsrMode(KeyStoreTestCase):
    def setUp(self):
        super().setUp()
        self.fp = self.store.ensure_key(DEFAULT_KEY_NAME)
        self.store.record_certificate(FQDNS, DEFAULT_KEY_NAME)
        self.local_key_pem = self.store.current_key_pem(DEFAULT_KEY_NAME)
        self.client = client_utils.Client("c1")
        self.client.socket = object()
        self.client.private_key = object()
        self.client.server_public_key = object()
        self.key_path = os.path.join(self.tmp_dir, "service.key")
        self.cert_path = os.path.join(self.tmp_dir, "service.crt")

    def _retrieve(self, cert_pem):
        response = {"response_type": "retrieve", "success": True,
                    "data": {"key_mode": "client", "key": None, "cert": cert_pem, "intermediate": None}}
        with mock.patch("sslcrtsrv.common.client_utils.send_secure_message", return_value=True), \
             mock.patch("sslcrtsrv.common.client_utils.receive_secure_message", return_value=response):
            return self.client.retrieve_certificate(FQDNS, key_path=self.key_path, cert_path=self.cert_path,
                                                    keystore=self.store)

    def test_installs_certificate_with_the_matching_local_key(self):
        local_key = csr_utils.load_private_key_pem(self.local_key_pem)
        cert_pem = make_cert_for_key(local_key, FQDNS)
        result = self._retrieve(cert_pem)
        self.assertIsNotNone(result)
        self.assertTrue(result["data"]["certificate_replaced"])
        self.assertNotIn("key", result["data"], "the local key must not be handed back in the reply")
        with open(self.key_path) as f:
            self.assertEqual(f.read(), self.local_key_pem)
        self.assertEqual(stat.S_IMODE(os.stat(self.key_path).st_mode), 0o600)
        with open(self.cert_path) as f:
            self.assertEqual(f.read(), cert_pem)
        self.assertEqual(self._saved_config()["csr_certificates"][FQDNS]["active_fp"], self.fp)

    def test_certificate_for_an_unknown_key_is_refused(self):
        cert_pem = make_cert_for_key(csr_utils.generate_private_key(), FQDNS)
        self.assertIsNone(self._retrieve(cert_pem))
        self.assertFalse(os.path.exists(self.key_path))
        self.assertFalse(os.path.exists(self.cert_path))

    def test_after_rekey_the_new_certificate_gets_the_new_key(self):
        new_fp = self.store.create_key(DEFAULT_KEY_NAME)
        new_key_pem = self.store.current_key_pem(DEFAULT_KEY_NAME)
        cert_pem = make_cert_for_key(csr_utils.load_private_key_pem(new_key_pem), FQDNS)
        self.assertIsNotNone(self._retrieve(cert_pem))
        with open(self.key_path) as f:
            self.assertEqual(f.read(), new_key_pem)
        self.assertEqual(self._key_files(), [f"{new_fp}.key"])


class TestKeyLifetime(KeyStoreTestCase):
    def _age_key(self, name=DEFAULT_KEY_NAME, **delta):
        info = self.store.key_info(name)
        created = datetime.now(timezone.utc) - timedelta(**delta)
        info["created_at"] = created.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.store.save()

    def test_default_lifetime_is_12_months_from_creation(self):
        self.store.ensure_key(DEFAULT_KEY_NAME)
        info = self._saved_config()["csr_keys"][DEFAULT_KEY_NAME]
        self.assertEqual(info["lifetime_months"], 12)
        created = self.store.key_created_at(DEFAULT_KEY_NAME)
        self.assertLess(abs((datetime.now(timezone.utc) - created).total_seconds()), 60)
        self.assertEqual(self.store.key_expires_at(DEFAULT_KEY_NAME), add_months(created, 12))

    def test_configured_and_explicit_lifetime(self):
        self.config["csr_defaults"]["key_lifetime_months"] = 24
        self.store.ensure_key(DEFAULT_KEY_NAME)
        self.assertEqual(self.store.key_lifetime(DEFAULT_KEY_NAME), 24)
        self.store.ensure_key("dmz", lifetime_months=36)
        self.assertEqual(self.store.key_lifetime("dmz"), 36)

    def test_lifetime_out_of_range_is_rejected(self):
        for months in (0, 37, "x", "1.5"):
            with self.subTest(months=months), self.assertRaises(KeyStoreError):
                self.store.ensure_key("k", lifetime_months=months)
        self.config["csr_defaults"]["key_lifetime_months"] = 48
        with self.assertRaises(KeyStoreError):
            self.store.ensure_key(DEFAULT_KEY_NAME)

    def test_add_months_clamps_to_month_end(self):
        self.assertEqual(add_months(datetime(2027, 1, 31), 1), datetime(2027, 2, 28))
        self.assertEqual(add_months(datetime(2026, 12, 26), 36), datetime(2029, 12, 26))

    def test_expired_key_is_replaced_keeping_type_and_lifetime(self):
        old_fp = self.store.ensure_key(DEFAULT_KEY_NAME, "rsa-2048", lifetime_months=6)
        self.store.record_certificate(FQDNS, DEFAULT_KEY_NAME, old_fp)
        self.store.mark_active(FQDNS, old_fp)
        self.assertEqual(self.store.rotate_expired_keys(), [])
        self._age_key(days=200)
        self.assertEqual(self.store.rotate_expired_keys(), [DEFAULT_KEY_NAME])
        info = self.store.key_info(DEFAULT_KEY_NAME)
        self.assertNotEqual(info["current"], old_fp)
        self.assertEqual((info["key_type"], info["lifetime_months"]), ("rsa-2048", 6))
        self.assertFalse(self.store.key_expired(DEFAULT_KEY_NAME), "the timer restarts")
        self.assertIsNotNone(self.store.find_key_pem(old_fp), "kept while its certificate is installed")
        self.assertEqual(self.store.certificates_needing_csr(), [(FQDNS, DEFAULT_KEY_NAME)])

    def test_unused_expired_key_is_not_rotated_but_renewed_on_next_use(self):
        old_fp = self.store.ensure_key(DEFAULT_KEY_NAME)
        self._age_key(days=400)
        self.assertEqual(self.store.rotate_expired_keys(), [])
        self.assertNotEqual(self.store.ensure_key(DEFAULT_KEY_NAME), old_fp)

    def test_key_without_created_at_uses_the_file_time(self):
        fp = self.store.ensure_key(DEFAULT_KEY_NAME)
        del self.store.key_info(DEFAULT_KEY_NAME)["created_at"]
        path = os.path.join(self.store.key_dir, DEFAULT_KEY_NAME, f"{fp}.key")
        old = (datetime.now(timezone.utc) - timedelta(days=400)).timestamp()
        os.utime(path, (old, old))
        self.assertTrue(self.store.key_expired(DEFAULT_KEY_NAME))

    def test_csr_sent_for_the_current_key_is_not_pending(self):
        fp = self.store.ensure_key(DEFAULT_KEY_NAME)
        self.store.record_certificate(FQDNS, DEFAULT_KEY_NAME, fp)
        self.assertEqual(self.store.certificates_needing_csr(), [])
        self.store.create_key(DEFAULT_KEY_NAME)
        self.assertEqual(self.store.certificates_needing_csr(), [(FQDNS, DEFAULT_KEY_NAME)])


class _FakeClient:
    def __init__(self, fail=False):
        self.sent = []
        self.fail = fail
        self.closed = False

    def request_certificates(self, fqdns, csr_pem=None, reissue=None):
        self.sent.append((fqdns, reissue, csr_utils.csr_public_key_fingerprint(
            csr_utils.parse_and_validate_csr_pem(csr_pem))))
        if self.fail:
            return {"success": False, "data": {"message": "boom"}}
        return {"success": True, "data": {"key_mode": "client"}}

    def close_connection(self):
        self.closed = True


class TestClientKeyRotation(KeyStoreTestCase):
    def setUp(self):
        super().setUp()
        self.old_fp = self.store.ensure_key(DEFAULT_KEY_NAME)
        self.store.record_certificate(FQDNS, DEFAULT_KEY_NAME, self.old_fp)
        self.store.mark_active(FQDNS, self.old_fp)

    def _expire(self):
        self.store.key_info(DEFAULT_KEY_NAME)["created_at"] = "2020-01-01T00:00:00Z"
        self.store.save()

    def _rotate(self, client):
        with mock.patch("sys.stdout"):
            client_cli._rotate_keys(self.config_path, self.config, client)

    def test_retrieve_rotation_sends_csr_for_next_renewal(self):
        self._expire()
        client = _FakeClient()
        self._rotate(client)
        new_fp = self.store.key_info(DEFAULT_KEY_NAME)["current"]
        self.assertNotEqual(new_fp, self.old_fp)
        self.assertEqual(client.sent, [(FQDNS, "at_renewal", new_fp)])
        self.assertEqual(self._saved_config()["csr_certificates"][FQDNS]["csr_fp"], new_fp)
        self._rotate(client)
        self.assertEqual(len(client.sent), 1, "nothing to do once the CSR is accepted")

    def test_nothing_happens_before_the_lifetime_has_passed(self):
        client = _FakeClient()
        self._rotate(client)
        self.assertEqual(client.sent, [])

    def test_failed_send_is_retried_on_next_retrieve_without_another_key(self):
        self._expire()
        self._rotate(_FakeClient(fail=True))
        new_fp = self.store.key_info(DEFAULT_KEY_NAME)["current"]
        client = _FakeClient()
        self._rotate(client)
        self.assertEqual(client.sent, [(FQDNS, "at_renewal", new_fp)])

    def _rekey(self, **kwargs):
        args = types.SimpleNamespace(config=self.config_path, all=False, key_name=None, key_type=None,
                                     key_lifetime=None, at_renewal=False)
        for k, v in kwargs.items():
            setattr(args, k, v)
        client, outcome = _FakeClient(), types.SimpleNamespace(event=None)
        with mock.patch("sys.stdout"):
            code = client_cli._rekey(args, self.config, client, outcome)
        return code, client, outcome

    def test_rekey_is_immediate_and_restarts_the_timer(self):
        self._expire()
        code, client, outcome = self._rekey(key_lifetime=24)
        self.assertEqual(code, 0)
        new_fp = self.store.key_info(DEFAULT_KEY_NAME)["current"]
        self.assertEqual(client.sent, [(FQDNS, "now", new_fp)])
        self.assertEqual(self.store.key_lifetime(DEFAULT_KEY_NAME), 24)
        self.assertFalse(self.store.key_expired(DEFAULT_KEY_NAME))
        self.assertEqual(outcome.event, "client_key_rotated")

    def test_rekey_at_renewal(self):
        code, client, _ = self._rekey(at_renewal=True)
        self.assertEqual(code, 0)
        self.assertEqual(client.sent[0][1], "at_renewal")


if __name__ == "__main__":
    unittest.main()
