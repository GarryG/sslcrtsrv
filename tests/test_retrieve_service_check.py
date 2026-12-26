"""Tests for `scs-client retrieve --service-check`: Client.retrieve_certificate()
handing the install to common/service_check.py (server-key and CSR mode),
and client.py's exit codes and failure notification.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import io
import json
import os
import shutil
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

from sslcrtsrv import client as client_cli
from sslcrtsrv.common import client_utils, csr_utils, service_check as sc
from sslcrtsrv.common.client_keystore import ClientKeyStore, DEFAULT_KEY_NAME

from csr_test_helpers import make_cert_for_key
from service_check_helpers import FakeService, make_key_and_cert

FQDNS = "svc.example.com"


class RetrieveTestCase(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(sc, "POLL_INTERVAL", 0.1)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.dir = tempfile.mkdtemp(prefix="retrieve-service-check-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.key_path = os.path.join(self.dir, "svc.key")
        self.cert_path = os.path.join(self.dir, "svc.crt")
        self.client = client_utils.Client("c1")
        self.client.socket = object()
        self.client.private_key = object()
        self.client.server_public_key = object()

    def _write(self, key_pem, cert_pem):
        with open(self.key_path, "w") as f:
            f.write(key_pem)
        with open(self.cert_path, "w") as f:
            f.write(cert_pem)

    def _service(self, mode="ok"):
        service = FakeService(self.key_path, self.cert_path, mode=mode)
        self.addCleanup(service.close)
        return service

    def _retrieve(self, data, service, keystore=None):
        response = {"response_type": "retrieve", "success": True, "data": data}
        with mock.patch("sslcrtsrv.common.client_utils.send_secure_message", return_value=True), \
             mock.patch("sslcrtsrv.common.client_utils.receive_secure_message", return_value=response), \
             redirect_stdout(io.StringIO()):
            return self.client.retrieve_certificate(
                FQDNS, key_path=self.key_path, cert_path=self.cert_path, exec=service.restart_command(),
                keystore=keystore, service_checks=[sc.Target("127.0.0.1", service.port)],
                service_sni=FQDNS, service_timeout=1.5)


class TestRetrieveServerKey(RetrieveTestCase):
    def test_installed(self):
        old, new = make_key_and_cert(days=30), make_key_and_cert()
        self._write(*old)
        service = self._service()
        result = self._retrieve({"key": new[0], "cert": new[1], "intermediate": None}, service)
        self.assertEqual(result["data"]["service_check"], sc.INSTALLED)
        self.assertTrue(result["data"]["certificate_replaced"])
        with open(self.cert_path) as f:
            self.assertEqual(f.read(), new[1])

    def test_rolled_back(self):
        old, new = make_key_and_cert(days=30), make_key_and_cert()
        self._write(*old)
        service = self._service(mode="stale")
        result = self._retrieve({"key": new[0], "cert": new[1], "intermediate": None}, service)
        self.assertEqual(result["data"]["service_check"], sc.ROLLED_BACK)
        self.assertFalse(result["data"]["certificate_replaced"])
        with open(self.cert_path) as f:
            self.assertEqual(f.read(), old[1])


class TestRetrieveCsrMode(RetrieveTestCase):
    def setUp(self):
        super().setUp()
        config_path = os.path.join(self.dir, "client_config.json")
        self.config = {"client_id": "c1"}
        with open(config_path, "w") as f:
            json.dump(self.config, f)
        self.store = ClientKeyStore(config_path, self.config)
        self.old_fp = self.store.ensure_key(DEFAULT_KEY_NAME)
        self.store.record_certificate(FQDNS, DEFAULT_KEY_NAME, self.old_fp)
        old_key_pem = self.store.current_key_pem(DEFAULT_KEY_NAME)
        self._write(old_key_pem, make_cert_for_key(csr_utils.load_private_key_pem(old_key_pem), FQDNS, days=30))
        self.store.mark_active(FQDNS, self.old_fp)
        self.new_fp = self.store.create_key(DEFAULT_KEY_NAME)
        new_key = csr_utils.load_private_key_pem(self.store.current_key_pem(DEFAULT_KEY_NAME))
        self.new_cert = make_cert_for_key(new_key, FQDNS)

    def _data(self):
        return {"key_mode": "client", "key": None, "cert": self.new_cert, "intermediate": None}

    def test_rollback_keeps_the_old_key_active(self):
        result = self._retrieve(self._data(), self._service(mode="stale"), keystore=self.store)
        self.assertEqual(result["data"]["service_check"], sc.ROLLED_BACK)
        self.assertNotIn("key", result["data"])
        self.assertEqual(self.config["csr_certificates"][FQDNS]["active_fp"], self.old_fp)
        self.assertIsNotNone(self.store.find_key_pem(self.old_fp), "old key must not be pruned")

    def test_success_activates_the_new_key(self):
        result = self._retrieve(self._data(), self._service(), keystore=self.store)
        self.assertEqual(result["data"]["service_check"], sc.INSTALLED)
        self.assertEqual(self.config["csr_certificates"][FQDNS]["active_fp"], self.new_fp)


class TestCliNotification(unittest.TestCase):
    def _run(self, exit_code, subject):
        def fake_dispatch(args, parser, outcome):
            outcome.subject = subject
            raise SystemExit(exit_code)
        args = types.SimpleNamespace(command="retrieve", config="/nonexistent/client_config.json")
        with mock.patch.object(client_cli, "_dispatch", fake_dispatch), \
             mock.patch("sslcrtsrv.common.notify_utils.notify_error") as notify_error, \
             self.assertRaises(SystemExit) as ctx, redirect_stdout(io.StringIO()):
            client_cli._run_dispatch_and_notify(args, None)
        return ctx.exception.code, notify_error

    def test_rollback_exit_code_sends_specific_error_subject(self):
        code, notify_error = self._run(client_cli.EXIT_CERTIFICATE_ROLLED_BACK, "[sslcrtsrv] rolled back")
        self.assertEqual(code, 11)
        self.assertEqual(notify_error.call_args[0][2], "[sslcrtsrv] rolled back")

    def test_service_failed_exit_code_is_12(self):
        self.assertEqual(client_cli.EXIT_SERVICE_FAILED, 12)
        code, notify_error = self._run(12, None)
        self.assertEqual(code, 12)
        self.assertEqual(notify_error.call_args[0][2], "[sslcrtsrv] client.py retrieve failed")


if __name__ == "__main__":
    unittest.main()
