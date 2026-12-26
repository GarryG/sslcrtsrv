# System utilities for the SSL Key Repository application

import json
import socket
import os
import subprocess

from . import platform_paths

# Well-known SIDs (language-independent, unlike group names).
_SID_SYSTEM = "S-1-5-18"
_SID_ADMINISTRATORS = "S-1-5-32-544"
# Broad groups removed from explicit ACEs a file may already carry.
_SID_BROAD_GROUPS = ("S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-3-0")  # Everyone, Users, Authenticated Users, CREATOR OWNER

_current_user_sid = None


def _windows_current_user_sid() -> str:
    """SID of the user this process runs as (`whoami /user`)."""
    global _current_user_sid
    if _current_user_sid is None:
        result = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                                capture_output=True, text=True, check=True)
        sid = result.stdout.strip().rsplit(",", 1)[-1].strip().strip('"')
        if not sid.startswith("S-1-"):
            raise OSError(f"cannot determine the current user's SID from: {result.stdout.strip()!r}")
        _current_user_sid = sid
    return _current_user_sid


def restrict_windows_acl(path: str, is_dir: bool) -> None:
    """Windows: limit `path` to SYSTEM, Administrators and the current user
    (full control), dropping inherited ACEs and explicit grants to broad
    groups. Directories pass the ACL on to new files and subdirectories.
    Raises OSError if icacls fails - a key must never be left readable."""
    inherit = "(OI)(CI)" if is_dir else ""
    sids = [_SID_SYSTEM, _SID_ADMINISTRATORS, _windows_current_user_sid()]
    grants = []
    for sid in dict.fromkeys(sids):
        grants += ["/grant:r", f"*{sid}:{inherit}F"]
    for args in (["/inheritance:r"] + grants,
                 ["/remove:g"] + [f"*{sid}" for sid in _SID_BROAD_GROUPS]):
        result = subprocess.run(["icacls", path] + args, capture_output=True, text=True)
        if result.returncode != 0:
            raise OSError(f"icacls failed to restrict access to {path}: "
                          f"{(result.stderr or result.stdout).strip()}")


def restrict_path(path: str, mode: int, is_dir: bool = False) -> None:
    """Owner-only protection for a file or directory: chmod(mode) on POSIX,
    a restricted ACL on Windows (where chmod only toggles read-only and the
    mode is not used - the Windows build is client-only, so the shared
    group modes of the server don't apply)."""
    if platform_paths.IS_WINDOWS:
        restrict_windows_acl(path, is_dir)
    else:
        os.chmod(path, mode)


def ensure_secure_dir(dir_path: str, mode: int = 0o700) -> None:
    """Create a directory (if missing) and restrict its permissions.

    Defaults to owner-only access. server.py/common/database.py/db_crypto.py
    pass mode=SHARED_DIR_MODE (see common/constants.py) for the handful of
    directories web_admin's PHP process - which runs as a different OS user -
    needs to read/write; every other caller (notably client.py's own config
    directory, which must never be group-readable) keeps this strict default.

    Called on every startup (this is where server.py's database directory
    gets (re-)secured), so this is deliberately cheap and non-destructive
    when there's nothing to do: skips the chmod entirely once the directory
    already has the requested mode, rather than reasserting it every time
    unconditionally. That mattered in practice - chmod(2) requires owning
    the target (or being root), and re-attempting it on every single
    invocation, even when the mode already matched, turned a one-time
    ownership mismatch (e.g. a directory pre-created by a package's postinst
    before this process's own user actually owned it) into a permanent
    crash loop instead of a one-time, correctable warning.
    """
    os.makedirs(dir_path, mode=mode, exist_ok=True)
    if platform_paths.IS_WINDOWS:
        restrict_windows_acl(dir_path, is_dir=True)
        return
    st_mode = os.stat(dir_path).st_mode
    current_mode = st_mode & 0o777
    if current_mode == mode:
        return
    try:
        # Keep setuid/setgid/sticky bits: packaging sets setgid on the shared
        # directories so new files inherit the sslcrtsrv group.
        os.chmod(dir_path, mode | (st_mode & 0o7000))  # mode above is subject to umask, so re-assert it
    except PermissionError:
        print(f"Warning: could not set permissions {oct(mode)} on {dir_path} (currently "
              f"{oct(current_mode)}, and not owned by this process) - leaving it as-is.")


def write_secure_json(file_path: str, data: dict, indent: int = 2, mode: int = 0o600) -> None:
    """Write JSON data to a file and restrict its permissions.

    Defaults to owner-only read/write. See ensure_secure_dir()'s docstring -
    the same mode=SHARED_FILE_MODE opt-in applies here, for the same reason.
    """
    with open(file_path, 'w') as f:
        json.dump(data, f, indent=indent)
    restrict_path(file_path, mode)


def write_secure_text(file_path: str, content: str, mode: int = 0o600) -> None:
    """Write text to a file with restricted permissions (owner-only by default).

    The file is created with `mode` from the start, so new key material is never
    briefly readable under the process umask; the chmod afterwards also tightens
    an already-existing file, whose mode os.open() leaves untouched. `content`
    may be str or bytes (bytes are written unchanged, e.g. a PKCS#12 file)."""
    binary = isinstance(content, (bytes, bytearray))
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(file_path, flags, mode)
    with os.fdopen(fd, 'wb' if binary else 'w') as f:
        f.write(content)
    restrict_path(file_path, mode)


def get_fqdn() -> str:
    """Get the system's Fully Qualified Domain Name"""
    try:
        # Try to get FQDN using socket.getfqdn()
        fqdn = socket.getfqdn()
        
        # If we got a result and it contains a dot, assume it's FQDN
        if fqdn and '.' in fqdn:
            return fqdn
            
        # If not, try to get hostname and resolve it
        hostname = socket.gethostname()
        if hostname:
            # Try to resolve the hostname to get FQDN
            fqdn = socket.getfqdn(hostname)
            if fqdn and '.' in fqdn:
                return fqdn
                
    except Exception:
        pass
    
    # If all else fails, return the hostname
    try:
        return socket.gethostname()
    except Exception:
        # If we can't get hostname either, return a default
        return "unknown-client"


def get_system_info() -> dict:
    """Get comprehensive system information"""
    info = {
        "fqdn": get_fqdn(),
        "hostname": socket.gethostname(),
        "platform": os.name,
        "machine": os.uname().machine if hasattr(os, 'uname') else "unknown"
    }
    return info
