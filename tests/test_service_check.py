"""Tests for common/service_check.py: target parsing, fetching the served
certificate (direct TLS and STARTTLS) and the transactional install with
rollback behind `scs-client retrieve --service-check`.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import io
import os
import shutil
import socket
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from sslcrtsrv.common import service_check as sc

from service_check_helpers import FakeService, make_key_and_cert
from platform_test_helpers import assert_owner_only


class TestParseTarget(unittest.TestCase):
    def test_valid_targets(self):
        self.assertEqual(str(sc.parse_target("192.0.2.1:443")), "192.0.2.1:443")
        t = sc.parse_target("[2001:db8::1]:25/SMTP")
        self.assertEqual((t.host, t.port, t.proto), ("2001:db8::1", 25, "smtp"))
        self.assertEqual(str(t), "[2001:db8::1]:25/smtp")
        self.assertEqual(sc.parse_target("mail.example.com:143/imap").proto, "imap")

    def test_invalid_targets(self):
        for value in ("", "host", "host:", ":443", "host:0", "host:70000", "host:443/http", "2001:db8::1:443"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                sc.parse_target(value)

    def test_default_sni(self):
        self.assertEqual(sc.default_sni("*.example.com,example.com"), "example.com")
        self.assertIsNone(sc.default_sni("*.example.com"))


class ServiceTestCase(unittest.TestCase):
    def setUp(self):
        sc_interval = mock.patch.object(sc, "POLL_INTERVAL", 0.1)
        sc_interval.start()
        self.addCleanup(sc_interval.stop)
        self.dir = tempfile.mkdtemp(prefix="service-check-test-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.key_path = os.path.join(self.dir, "svc.key")
        self.cert_path = os.path.join(self.dir, "svc.crt")
        self.old = make_key_and_cert()
        self.new = make_key_and_cert()

    def _install_old(self):
        for path, content in ((self.key_path, self.old[0]), (self.cert_path, self.old[1])):
            with open(path, "w") as f:
                f.write(content)
        os.chmod(self.key_path, 0o600)

    def _service(self, **kwargs):
        service = FakeService(self.key_path, self.cert_path, **kwargs)
        self.addCleanup(service.close)
        return service

    def _target(self, service):
        return sc.Target("127.0.0.1", service.port, service.proto)

    def _files(self, bundle=None):
        key_pem, cert_pem = bundle or self.new
        return [(self.key_path, key_pem, True), (self.cert_path, cert_pem, False)]

    def _read(self, path):
        with open(path) as f:
            return f.read()


class TestFetch(ServiceTestCase):
    def test_direct_tls_and_every_starttls_protocol(self):
        expected = sc.pem_certificate_fingerprint(self.old[1])
        for proto in (None,) + sc.STARTTLS_PROTOCOLS:
            with self.subTest(proto=proto):
                service = self._service(proto=proto, loaded=self.old)
                der = sc.fetch_served_certificate(self._target(service), "svc.example.com", 5)
                self.assertEqual(sc.certificate_fingerprint(der), expected)
                self.assertIn("svc.example.com", service.sni_seen)

    def test_refused_connection(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        with self.assertRaises(sc.ServiceCheckError) as ctx:
            sc.fetch_served_certificate(sc.Target("127.0.0.1", port), None, 2)
        self.assertIn("cannot connect", str(ctx.exception))

    def test_wrong_starttls_dialog(self):
        service = self._service(proto="imap", loaded=self.old)
        with self.assertRaises(sc.ServiceCheckError):
            sc.fetch_served_certificate(sc.Target("127.0.0.1", service.port, "smtp"), None, 2)

    def test_wait_times_out_on_another_certificate(self):
        service = self._service(loaded=self.old)
        target = self._target(service)
        ok, status = sc.wait_for_certificate([target], None, {target: "00" * 32}, timeout=0.5)
        self.assertFalse(ok)
        self.assertIn("another certificate", status[target])


class TestInstall(ServiceTestCase):
    def _install(self, service, bundle=None, timeout=1.5):
        with redirect_stdout(io.StringIO()) as out:
            status = sc.install_with_service_check(
                self._files(bundle), service.restart_command(), [self._target(service)],
                "svc.example.com", (bundle or self.new)[1], timeout)
        self.output = out.getvalue()
        return status

    def _backups(self):
        return [f for f in os.listdir(self.dir) if f.endswith(sc.BACKUP_SUFFIX)]

    def test_success_installs_and_removes_backups(self):
        self._install_old()
        service = self._service()
        self.assertEqual(self._install(service), sc.INSTALLED)
        self.assertEqual(self._read(self.cert_path), self.new[1])
        self.assertEqual(self._backups(), [])
        assert_owner_only(self, self.key_path)

    def test_service_keeps_old_certificate_rolls_back(self):
        self._install_old()
        service = self._service(mode="stale")
        self.assertEqual(self._install(service), sc.ROLLED_BACK)
        self.assertEqual(self._read(self.cert_path), self.old[1])
        self.assertEqual(self._read(self.key_path), self.old[0])
        self.assertEqual(self._backups(), [])
        self.assertIn("restoring the previous files", self.output)

    def test_broken_new_files_roll_back_and_old_ones_work_again(self):
        self._install_old()
        service = self._service()
        mismatched = (self.old[0], self.new[1])  # key doesn't fit -> the service can't load it
        self.assertEqual(self._install(service, bundle=mismatched), sc.ROLLED_BACK)
        self.assertEqual(self._read(self.cert_path), self.old[1])

    def test_dead_service_is_service_failed(self):
        self._install_old()
        service = self._service(mode="dead")
        self.assertEqual(self._install(service), sc.SERVICE_FAILED)
        self.assertEqual(self._read(self.cert_path), self.old[1], "files are restored anyway")

    def test_failed_precheck_changes_nothing(self):
        self._install_old()
        service = self._service()
        service.dead = True
        self.assertEqual(self._install(service), sc.PRECHECK_FAILED)
        self.assertEqual(self._read(self.cert_path), self.old[1])
        self.assertFalse(os.path.exists(service.marker), "--exec must not run")
        self.assertEqual(self._backups(), [])

    def test_failing_exec_rolls_back(self):
        self._install_old()
        service = self._service()
        with redirect_stdout(io.StringIO()):
            status = sc.install_with_service_check(
                self._files(), "false", [self._target(service)], None, self.new[1], 1)
        self.assertEqual(status, sc.ROLLED_BACK)
        self.assertEqual(self._read(self.cert_path), self.old[1])

    def test_first_install_skips_precheck(self):
        service = self._service()  # nothing loaded, nothing on disk
        self.assertEqual(self._install(service), sc.INSTALLED)
        self.assertIn("skipping the service check before installing", self.output)

    def test_first_install_that_fails_removes_the_new_files(self):
        service = self._service(mode="dead")
        self.assertEqual(self._install(service), sc.SERVICE_FAILED)
        self.assertFalse(os.path.exists(self.cert_path))
        self.assertFalse(os.path.exists(self.key_path))


if __name__ == "__main__":
    unittest.main()
