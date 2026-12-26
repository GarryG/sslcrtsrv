"""Platform-neutral checks for the client tests that also run on Windows
(the release workflow's build-windows job)."""
import os
import stat
import subprocess
import sys

IS_WINDOWS = sys.platform == "win32"

# Groups that must not appear in the ACL of a protected file on Windows
# (English names: the GitHub Windows runners are English).
_BROAD_GROUPS = ("Everyone", "BUILTIN\\Users", "Authenticated Users", "CREATOR OWNER")


def assert_owner_only(testcase, path, mode=0o600):
    """POSIX: the file has exactly `mode`. Windows: no inherited ACEs and no
    grant to a broad group."""
    if not IS_WINDOWS:
        testcase.assertEqual(stat.S_IMODE(os.stat(path).st_mode), mode)
        return
    acl = subprocess.run(["icacls", path], capture_output=True, text=True, check=True).stdout
    for group in _BROAD_GROUPS:
        testcase.assertNotIn(group, acl, f"{path} is accessible to {group}:\n{acl}")
    testcase.assertNotIn("(I)", acl, f"{path} still has inherited ACEs:\n{acl}")


def touch_command(path):
    """A shell command (sh or cmd.exe) that creates/updates `path`."""
    return f'"{sys.executable}" -c "open(r\'{path}\', \'a\').close()"'
