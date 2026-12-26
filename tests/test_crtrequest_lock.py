"""Tests for crtrequest.py's run lock (<data_dir>/crtrequest.lock): a batch pass
skips while another pass runs, a targeted run (--cert-name/--force-dns-refresh)
waits for it up to a timeout, and --check-dns-only never takes the lock.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import contextlib
import fcntl
import io
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from sslcrtsrv import crtrequest
from sslcrtsrv.common import constants as common_constants


class RunLockTestCase(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="crtrequest-lock-test-")
        patcher = mock.patch.object(common_constants, "DATA_DIR", self.data_dir)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.lock_path = os.path.join(self.data_dir, common_constants.CRTREQUEST_LOCK_FILENAME)

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)

    @contextlib.contextmanager
    def _held_lock(self):
        """Hold the lock the way a running pass would (a separate open file
        description, so flock conflicts even within this one process)."""
        f = open(self.lock_path, "a")
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield f
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
            f.close()


class TestAcquireRunLock(RunLockTestCase):
    def test_free_lock_is_acquired(self):
        lock_file = crtrequest._acquire_run_lock()
        self.assertIsNotNone(lock_file)
        crtrequest._release_run_lock(lock_file)

    def test_held_lock_without_wait_returns_none(self):
        with self._held_lock():
            self.assertIsNone(crtrequest._acquire_run_lock(0))

    def test_wait_mode_acquires_after_release(self):
        holder = open(self.lock_path, "a")
        fcntl.flock(holder, fcntl.LOCK_EX)
        threading.Timer(0.5, lambda: (fcntl.flock(holder, fcntl.LOCK_UN), holder.close())).start()
        start = time.monotonic()
        lock_file = crtrequest._acquire_run_lock(10)
        self.assertIsNotNone(lock_file)
        self.assertLess(time.monotonic() - start, 5)
        crtrequest._release_run_lock(lock_file)

    def test_wait_mode_times_out(self):
        with self._held_lock():
            self.assertIsNone(crtrequest._acquire_run_lock(0.3))


class TestMainUsesRunLock(RunLockTestCase):
    def _run_main(self, *argv):
        config = {"data_dir": self.data_dir, "log_dir": ""}
        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", ["crtrequest.py", *argv]), \
             mock.patch.object(crtrequest, "_drop_privileges_if_root", return_value=None), \
             mock.patch.object(crtrequest, "load_server_config", return_value=config), \
             mock.patch.object(crtrequest, "configure_database"), \
             mock.patch.object(crtrequest, "process_certificates", return_value=True) as process, \
             mock.patch.object(crtrequest, "check_dns_for_certificates", return_value=True) as check_dns, \
             mock.patch.object(crtrequest, "CRTREQUEST_LOCK_WAIT_SECONDS", 0.3), \
             contextlib.redirect_stdout(stdout):
            exit_code = 0
            try:
                crtrequest.main()
            except SystemExit as e:
                exit_code = e.code
        return exit_code, process, check_dns, stdout.getvalue()

    def test_batch_run_skips_while_another_pass_runs(self):
        with self._held_lock():
            exit_code, process, _, _ = self._run_main()
        self.assertEqual(exit_code, 0)
        process.assert_not_called()

    def test_batch_run_summary_reports_the_skip(self):
        with self._held_lock():
            _, _, _, out = self._run_main("--summary")
        self.assertIn("Summary: skipped - another pass is running", out)

    def test_targeted_run_fails_after_wait_timeout(self):
        with self._held_lock():
            exit_code, process, _, _ = self._run_main("--cert-name", "example.com")
        self.assertEqual(exit_code, 1)
        process.assert_not_called()

    def test_check_dns_only_ignores_the_lock(self):
        with self._held_lock():
            exit_code, _, check_dns, _ = self._run_main("--check-dns-only")
        self.assertEqual(exit_code, 0)
        check_dns.assert_called_once()

    def test_free_lock_runs_and_releases(self):
        exit_code, process, _, _ = self._run_main()
        self.assertEqual(exit_code, 0)
        process.assert_called_once()
        lock_file = crtrequest._acquire_run_lock(0)
        self.assertIsNotNone(lock_file, "main() must release the lock when it finishes")
        crtrequest._release_run_lock(lock_file)


if __name__ == "__main__":
    unittest.main()
