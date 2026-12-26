"""Tests for crtrequest.py running as the dedicated issuer user: started as
root it drops to ISSUER_USER before doing anything else, and the shared-
directory permission helpers tolerate files owned by the other service user.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import os
import pwd
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from sslcrtsrv import crtrequest
from sslcrtsrv.common import database
from sslcrtsrv.common.constants import ISSUER_USER, SHARED_DATA_DIR_MODE, SHARED_FILE_MODE
from sslcrtsrv.common.system_utils import ensure_secure_dir


class TestDropPrivilegesIfRoot(unittest.TestCase):
    def setUp(self):
        self.old_umask = os.umask(0o022)
        self.addCleanup(os.umask, self.old_umask)
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)

    def _issuer_pw(self):
        return pwd.struct_passwd((ISSUER_USER, "x", 997, 996, "", "/opt/sslcrtsrv/certs", "/usr/sbin/nologin"))

    def test_root_with_issuer_user_drops_in_order(self):
        calls = mock.Mock()
        with mock.patch.object(crtrequest.os, "geteuid", return_value=0), \
             mock.patch.object(crtrequest.pwd, "getpwnam", return_value=self._issuer_pw()), \
             mock.patch.object(crtrequest.os, "initgroups", calls.initgroups), \
             mock.patch.object(crtrequest.os, "setgid", calls.setgid), \
             mock.patch.object(crtrequest.os, "setuid", calls.setuid):
            self.assertIsNone(crtrequest._drop_privileges_if_root())
        self.assertEqual(calls.mock_calls, [mock.call.initgroups(ISSUER_USER, 996),
                                            mock.call.setgid(996), mock.call.setuid(997)])
        self.assertEqual(os.environ["HOME"], "/opt/sslcrtsrv/certs")
        self.assertEqual(os.environ["USER"], ISSUER_USER)
        self.assertEqual(os.umask(0o007), 0o007)

    def test_root_without_issuer_user_stays_root_and_warns(self):
        with mock.patch.object(crtrequest.os, "geteuid", return_value=0), \
             mock.patch.object(crtrequest.pwd, "getpwnam", side_effect=KeyError(ISSUER_USER)), \
             mock.patch.object(crtrequest.os, "setuid") as setuid:
            warning = crtrequest._drop_privileges_if_root()
        setuid.assert_not_called()
        self.assertIn(ISSUER_USER, warning)

    def test_non_root_does_not_drop(self):
        with mock.patch.object(crtrequest.os, "geteuid", return_value=1000), \
             mock.patch.object(crtrequest.os, "setuid") as setuid:
            self.assertIsNone(crtrequest._drop_privileges_if_root())
        setuid.assert_not_called()
        self.assertEqual(os.umask(0o007), 0o007)


class TestSharedPermissionHelpers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shared-perm-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_ensure_secure_dir_keeps_setgid(self):
        d = os.path.join(self.tmp, "data")
        os.mkdir(d)
        os.chmod(d, 0o2750)
        ensure_secure_dir(d, mode=SHARED_DATA_DIR_MODE)
        mode = os.stat(d).st_mode
        self.assertEqual(mode & 0o777, SHARED_DATA_DIR_MODE)
        self.assertTrue(mode & stat.S_ISGID, "the setgid bit must survive a permission fix")

    def test_init_database_tolerates_db_owned_by_other_user(self):
        database.configure_database({"data_dir": self.tmp})
        database.init_database()
        db_file = os.path.join(self.tmp, "keysrv.db")
        os.chmod(db_file, 0o640)
        with mock.patch("sslcrtsrv.common.database.os.chmod", side_effect=PermissionError):
            database.init_database()  # must not raise
        os.chmod(db_file, 0o640)
        database.init_database()
        self.assertEqual(stat.S_IMODE(os.stat(db_file).st_mode), SHARED_FILE_MODE)


class TestDbKeypairOwnership(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="db-keypair-owner-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.priv = os.path.join(self.tmp, "db_encryption_private.pem")
        self.pub = os.path.join(self.tmp, "db_encryption_public.pem")

    def test_as_root_hands_keys_to_config_dir_owner(self):
        from sslcrtsrv.common import db_crypto
        dir_stat = os.stat(self.tmp)
        with mock.patch.object(db_crypto.os, "geteuid", return_value=0), \
             mock.patch.object(db_crypto.os, "chown") as chown:
            db_crypto.generate_db_keypair(private_key_path=self.priv, public_key_path=self.pub)
        chown.assert_has_calls([mock.call(self.priv, dir_stat.st_uid, dir_stat.st_gid),
                                mock.call(self.pub, dir_stat.st_uid, dir_stat.st_gid)])

    def test_as_non_root_leaves_ownership_alone(self):
        from sslcrtsrv.common import db_crypto
        with mock.patch.object(db_crypto.os, "chown") as chown:
            db_crypto.generate_db_keypair(private_key_path=self.priv, public_key_path=self.pub)
        chown.assert_not_called()


if __name__ == "__main__":
    unittest.main()
