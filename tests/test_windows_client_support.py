"""Windows support of the client: platform paths, ACL protection, PFX output,
the --exec thumbprint, and the config watcher without inotify.

Runs on Linux (Windows calls mocked) and on the Windows runner of the
release workflow (real icacls). From the repository root:
    PYTHONPATH=src:tests python3 -m unittest tests.test_windows_client_support
"""
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from sslcrtsrv.common import client_utils, config_watcher, platform_paths, system_utils
from sslcrtsrv.common import service_check as sc

from platform_test_helpers import IS_WINDOWS, assert_owner_only
from service_check_helpers import FakeService, make_key_and_cert

FQDNS = "svc.example.com"


def _thumbprint(cert_pem):
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    return hashlib.sha1(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()


class TestPlatformPaths(unittest.TestCase):
    def test_posix_defaults(self):
        self.assertEqual(platform_paths.config_dir(windows=False), "/etc/sslcrtsrv")
        self.assertEqual(platform_paths.data_dir(windows=False), "/opt/sslcrtsrv")
        self.assertEqual(platform_paths.default_client_config(windows=False),
                         os.path.join("/etc/sslcrtsrv", "client_config.json"))

    def test_windows_defaults_follow_programdata(self):
        with mock.patch.dict(os.environ, {"ProgramData": "D:\\PD"}):
            config_dir = platform_paths.config_dir(windows=True)
            self.assertEqual(config_dir, os.path.join("D:\\PD", "sslcrtsrv"))
            self.assertEqual(platform_paths.data_dir(windows=True), os.path.join(config_dir, "data"))
            self.assertEqual(platform_paths.default_client_config(windows=True),
                             os.path.join(config_dir, "client_config.json"))


class TestWindowsAcl(unittest.TestCase):
    """icacls/whoami mocked - checks what is asked of them."""

    def setUp(self):
        patcher = mock.patch.object(platform_paths, "IS_WINDOWS", True)
        patcher.start()
        self.addCleanup(patcher.stop)
        sid = mock.patch.object(system_utils, "_current_user_sid", None)
        sid.start()
        self.addCleanup(sid.stop)
        self.calls = []

    def _run(self, icacls_rc=0):
        def run(args, **kwargs):
            self.calls.append(args)
            if args[0] == "whoami":
                return subprocess.CompletedProcess(args, 0, stdout='"HOST\\admin","S-1-5-21-1-2-3-500"\r\n')
            return subprocess.CompletedProcess(args, icacls_rc, stdout="", stderr="Access is denied.")
        return mock.patch.object(system_utils.subprocess, "run", side_effect=run)

    def test_file_gets_explicit_grants_and_no_broad_groups(self):
        with self._run():
            system_utils.restrict_path("C:\\x\\key.pem", 0o600)
        icacls = [c for c in self.calls if c[0] == "icacls"]
        self.assertEqual(icacls[0][:3], ["icacls", "C:\\x\\key.pem", "/inheritance:r"])
        grants = icacls[0][3:]
        self.assertEqual(grants, ["/grant:r", "*S-1-5-18:F", "/grant:r", "*S-1-5-32-544:F",
                                  "/grant:r", "*S-1-5-21-1-2-3-500:F"])
        self.assertEqual(icacls[1][2], "/remove:g")
        self.assertIn("*S-1-1-0", icacls[1])
        self.assertIn("*S-1-5-32-545", icacls[1])

    def test_directory_grants_are_inherited(self):
        with self._run(), mock.patch.object(system_utils.os, "makedirs"):
            system_utils.ensure_secure_dir("C:\\ProgramData\\sslcrtsrv")
        grants = [a for a in self.calls[1] if a.startswith("*S-")]
        self.assertTrue(all(g.endswith(":(OI)(CI)F") for g in grants), grants)

    def test_icacls_failure_raises(self):
        with self._run(icacls_rc=5):
            with self.assertRaises(OSError) as ctx:
                system_utils.restrict_path("C:\\x\\key.pem", 0o600)
        self.assertIn("Access is denied", str(ctx.exception))


class TestSecureWrite(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="secure-write-")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_bytes_are_written_unchanged_and_owner_only(self):
        path = os.path.join(self.dir, "blob.pfx")
        data = bytes(range(256)) + b"\n\r\n"
        system_utils.write_secure_text(path, data)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), data)
        assert_owner_only(self, path)

    def test_secure_dir(self):
        path = os.path.join(self.dir, "conf")
        system_utils.ensure_secure_dir(path)
        assert_owner_only(self, path, 0o700)


class TestBuildPfx(unittest.TestCase):
    def setUp(self):
        self.key_pem, self.cert_pem = make_key_and_cert()
        self.inter_pem = make_key_and_cert(fqdns="Intermediate CA")[1]

    def test_unencrypted_round_trip_with_chain(self):
        data = client_utils.build_pfx(self.key_pem, self.cert_pem, self.inter_pem)
        bundle = pkcs12.load_pkcs12(data, None)
        self.assertEqual(bundle.cert.certificate.public_bytes(serialization.Encoding.PEM).decode(), self.cert_pem)
        self.assertEqual(len(bundle.additional_certs), 1)
        self.assertEqual(bundle.cert.friendly_name, FQDNS.encode())
        self.assertIsNotNone(bundle.key)

    def test_password_is_required_to_open(self):
        data = client_utils.build_pfx(self.key_pem, self.cert_pem, None, "s3cret")
        with self.assertRaises(ValueError):
            pkcs12.load_pkcs12(data, None)
        self.assertIsNotNone(pkcs12.load_pkcs12(data, b"s3cret").key)

    def test_password_sources(self):
        path = os.path.join(tempfile.mkdtemp(prefix="pfx-pw-"), "pw")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        with open(path, "w") as f:
            f.write("from-file\nsecond line\n")
        with mock.patch.dict(os.environ, {"SSLCRTSRV_PFX_PASSWORD": "from-env"}):
            self.assertEqual(client_utils.read_pfx_password(path), "from-file")
            self.assertEqual(client_utils.read_pfx_password(None), "from-env")
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(client_utils.read_pfx_password(None))


class TestRetrievePfx(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(sc, "POLL_INTERVAL", 0.1)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.dir = tempfile.mkdtemp(prefix="retrieve-pfx-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.key_path = os.path.join(self.dir, "svc.key")
        self.cert_path = os.path.join(self.dir, "svc.crt")
        self.pfx_path = os.path.join(self.dir, "svc.pfx")
        self.env_file = os.path.join(self.dir, "thumbprint")
        self.client = client_utils.Client("c1")
        self.client.socket = object()
        self.client.private_key = object()
        self.client.server_public_key = object()

    def _exec_recording_thumbprint(self):
        script = os.path.join(self.dir, "record.py")
        with open(script, "w") as f:
            f.write("import os, sys\n"
                    "open(sys.argv[1], 'a').write(os.environ.get('SSLCRTSRV_CERT_THUMBPRINT', '-') + '\\n')\n")
        return f'"{sys.executable}" "{script}" "{self.env_file}"'

    def _recorded(self):
        with open(self.env_file) as f:
            return f.read().split()

    def _retrieve(self, bundle, password=None, **kwargs):
        data = {"key": bundle[0], "cert": bundle[1], "intermediate": None}
        response = {"response_type": "retrieve", "success": True, "data": data}
        with mock.patch("sslcrtsrv.common.client_utils.send_secure_message", return_value=True), \
             mock.patch("sslcrtsrv.common.client_utils.receive_secure_message", return_value=response), \
             redirect_stdout(io.StringIO()):
            return self.client.retrieve_certificate(FQDNS, pfx_path=self.pfx_path, pfx_password=password, **kwargs)

    def _pfx_cert_pem(self, password=None):
        with open(self.pfx_path, "rb") as f:
            bundle = pkcs12.load_pkcs12(f.read(), password.encode() if password else None)
        return bundle.cert.certificate.public_bytes(serialization.Encoding.PEM).decode()

    def test_pfx_written_owner_only_and_exec_gets_thumbprint(self):
        bundle = make_key_and_cert()
        result = self._retrieve(bundle, password="pw", exec=self._exec_recording_thumbprint())
        self.assertTrue(result["data"]["certificate_replaced"])
        self.assertEqual(self._pfx_cert_pem("pw"), bundle[1])
        assert_owner_only(self, self.pfx_path)
        self.assertEqual(self._recorded(), [_thumbprint(bundle[1])])

    def test_current_pfx_is_not_replaced(self):
        self._retrieve(make_key_and_cert(days=90), password="pw")
        result = self._retrieve(make_key_and_cert(days=30), password="pw")
        self.assertFalse(result["data"]["certificate_replaced"])

    def test_service_check_rollback_restores_pfx_and_passes_old_thumbprint(self):
        old, new = make_key_and_cert(days=30), make_key_and_cert()
        for path, content in ((self.key_path, old[0]), (self.cert_path, old[1])):
            with open(path, "w") as f:
                f.write(content)
        with open(self.pfx_path, "wb") as f:
            f.write(client_utils.build_pfx(old[0], old[1]))
        service = FakeService(self.key_path, self.cert_path, mode="stale")
        self.addCleanup(service.close)
        result = self._retrieve(new, key_path=self.key_path, cert_path=self.cert_path,
                                exec=self._exec_recording_thumbprint(),
                                service_checks=[sc.Target("127.0.0.1", service.port)],
                                service_sni=FQDNS, service_timeout=1.5)
        self.assertEqual(result["data"]["service_check"], sc.ROLLED_BACK)
        self.assertEqual(self._pfx_cert_pem(), old[1])
        self.assertEqual(self._recorded(), [_thumbprint(new[1]), _thumbprint(old[1])])
        self.assertEqual([f for f in os.listdir(self.dir) if f.endswith(sc.BACKUP_SUFFIX)], [])


class TestOutputEncoding(unittest.TestCase):
    """client.py's _Tee must not crash table output on a non-UTF-8 stream
    (a redirected/piped stdout on Windows is cp1252)."""

    def _print(self, encoding, cells=("sslcrtsrv-client-windows", "1.0.3")):
        from sslcrtsrv import client as client_cli
        raw = io.BytesIO()
        real = io.TextIOWrapper(raw, encoding=encoding, errors="strict")
        buf = io.StringIO()
        with redirect_stdout(client_cli._Tee(real, buf)):
            client_cli._print_table("Packages", [("Name", "cyan"), ("Version", "green")], [cells])
        real.flush()
        return raw.getvalue().decode(encoding), buf.getvalue()

    def test_cp1252_pipe_gets_plain_characters(self):
        text, captured = self._print("cp1252")
        self.assertIn("sslcrtsrv-client-windows", text)
        self.assertIn("sslcrtsrv-client-windows", captured)

    def test_unencodable_text_is_replaced_not_fatal(self):
        text, captured = self._print("cp1252", cells=("caf\u00e9 \u2714", "x"))
        self.assertIn("caf\u00e9 ?", text)
        self.assertIn("\u2714", captured, "the notification copy keeps the original text")

    def test_utf8_stream_unchanged(self):
        text, _ = self._print("utf-8")
        self.assertIn("sslcrtsrv-client-windows", text)


class TestConfigWatcherWithoutInotify(unittest.TestCase):
    def test_reports_and_returns(self):
        errors = []
        watcher = config_watcher.ConfigFileWatcher("/nonexistent/config.json", lambda: None,
                                                   on_error=errors.append)
        with mock.patch.object(config_watcher, "_libc", None), \
             mock.patch("sys.stderr", new_callable=io.StringIO):
            watcher._run()
        self.assertEqual(len(errors), 1)
        self.assertIn("not available on this platform", errors[0])


if __name__ == "__main__":
    unittest.main()
