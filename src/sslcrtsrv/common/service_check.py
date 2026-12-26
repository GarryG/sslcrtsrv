"""Verified certificate installation for `scs-client retrieve --service-check`.

install_with_service_check() installs retrieved files as a transaction:
check that the service answers with TLS (pre-check), back up the files
about to be replaced, write the new ones, run --exec, and wait until every
checked service serves the new certificate. If that doesn't happen, the
backups are restored, --exec runs again, and the services must serve the
certificate they served before.

A service counts as serving a certificate when its TLS handshake presents
exactly that leaf certificate (SHA-256 of the DER encoding). The chain is
not verified against a trust store, so expired, self-signed and staging
certificates can be checked too. STARTTLS (smtp, imap, pop3, ftp) is spoken
by hand over the raw socket so that SNI and timeouts stay under control.

Standard library plus `cryptography` only (client package).
"""
import hashlib
import os
import re
import shutil
import socket
import ssl
import subprocess
import time
from typing import Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .platform_paths import IS_WINDOWS
from .system_utils import restrict_windows_acl

STARTTLS_PROTOCOLS = ("smtp", "imap", "pop3", "ftp")
CONNECT_TIMEOUT = 10.0
POLL_INTERVAL = 2.0
PRECHECK_ATTEMPTS = 3
BACKUP_SUFFIX = ".sslcrtsrv-bak"
THUMBPRINT_ENV = "SSLCRTSRV_CERT_THUMBPRINT"

# install_with_service_check() results
INSTALLED = "installed"
PRECHECK_FAILED = "precheck_failed"
ROLLED_BACK = "rolled_back"
SERVICE_FAILED = "service_failed"

_TARGET_RE = re.compile(r'^(?:\[(?P<ip6>[0-9A-Fa-f:.]+)\]|(?P<host>[A-Za-z0-9._-]+))'
                        r':(?P<port>\d{1,5})(?:/(?P<proto>[A-Za-z0-9]+))?$')


class ServiceCheckError(Exception):
    pass


class Target:
    def __init__(self, host: str, port: int, proto: Optional[str] = None):
        self.host, self.port, self.proto = host, port, proto

    def __str__(self):
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}" + (f"/{self.proto}" if self.proto else "")

    def __repr__(self):
        return f"Target({self})"

    def __eq__(self, other):
        return isinstance(other, Target) and str(self) == str(other)

    def __hash__(self):
        return hash(str(self))


def parse_target(value: str) -> Target:
    """'host:port', '[ipv6]:port', optionally with '/smtp|imap|pop3|ftp'
    for STARTTLS. Raises ValueError."""
    match = _TARGET_RE.match((value or "").strip())
    if not match:
        raise ValueError(f"invalid service check '{value}' - expected HOST:PORT[/PROTO]")
    port = int(match.group("port"))
    if not 1 <= port <= 65535:
        raise ValueError(f"invalid port in service check '{value}'")
    proto = match.group("proto")
    if proto is not None:
        proto = proto.lower()
        if proto not in STARTTLS_PROTOCOLS:
            raise ValueError(f"unknown STARTTLS protocol '{proto}' in '{value}' - expected one of: "
                             f"{', '.join(STARTTLS_PROTOCOLS)}")
    return Target(match.group("ip6") or match.group("host"), port, proto)


def default_sni(fqdns: str) -> Optional[str]:
    """First non-wildcard name of a comma-separated FQDNs set, else None."""
    for name in (fqdns or "").split(","):
        name = name.strip()
        if name and not name.startswith("*"):
            return name
    return None


def certificate_fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def pem_certificate_fingerprint(cert_pem: str) -> str:
    """Fingerprint of the first certificate in cert_pem."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    return certificate_fingerprint(cert.public_bytes(serialization.Encoding.DER))


def pem_certificate_thumbprint(cert_pem: str) -> str:
    """Windows-style thumbprint (SHA-1, upper-case hex) of the first
    certificate in cert_pem."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    return hashlib.sha1(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()


# --- fetching the served certificate -----------------------------------------

def _read_line(reader) -> str:
    line = reader.readline(4096)
    if not line:
        raise ServiceCheckError("connection closed by the server")
    return line.decode("utf-8", "replace").rstrip("\r\n")


def _read_reply(reader) -> Tuple[str, str]:
    """SMTP/FTP-style reply: '123-...' continuation lines up to '123 ...'."""
    line = _read_line(reader)
    while len(line) >= 4 and line[3] == "-":
        line = _read_line(reader)
    return line[:3], line


def _expect_code(reply: Tuple[str, str], code: str, step: str) -> None:
    if reply[0] != code:
        raise ServiceCheckError(f"STARTTLS failed at {step}: {reply[1][:200]}")


def _starttls(sock: socket.socket, proto: str) -> None:
    reader = sock.makefile("rb")
    try:
        if proto == "smtp":
            _expect_code(_read_reply(reader), "220", "greeting")
            sock.sendall(f"EHLO {socket.getfqdn() or 'localhost'}\r\n".encode())
            _expect_code(_read_reply(reader), "250", "EHLO")
            sock.sendall(b"STARTTLS\r\n")
            _expect_code(_read_reply(reader), "220", "STARTTLS")
        elif proto == "ftp":
            _expect_code(_read_reply(reader), "220", "greeting")
            sock.sendall(b"AUTH TLS\r\n")
            _expect_code(_read_reply(reader), "234", "AUTH TLS")
        elif proto == "pop3":
            line = _read_line(reader)
            if not line.startswith("+OK"):
                raise ServiceCheckError(f"STARTTLS failed at greeting: {line[:200]}")
            sock.sendall(b"STLS\r\n")
            line = _read_line(reader)
            if not line.startswith("+OK"):
                raise ServiceCheckError(f"STARTTLS failed at STLS: {line[:200]}")
        elif proto == "imap":
            line = _read_line(reader)
            if not line.startswith("* OK"):
                raise ServiceCheckError(f"STARTTLS failed at greeting: {line[:200]}")
            sock.sendall(b"a1 STARTTLS\r\n")
            while True:
                line = _read_line(reader)
                if line.startswith("a1 "):
                    break
            if not line.upper().startswith("A1 OK"):
                raise ServiceCheckError(f"STARTTLS failed at STARTTLS: {line[:200]}")
        else:
            raise ServiceCheckError(f"unknown STARTTLS protocol '{proto}'")
    finally:
        reader.close()


def fetch_served_certificate(target: Target, sni: Optional[str], timeout: float = CONNECT_TIMEOUT) -> bytes:
    """The leaf certificate (DER) the service presents. Raises
    ServiceCheckError with a readable reason."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        sock = socket.create_connection((target.host, target.port), timeout=timeout)
    except OSError as e:
        raise ServiceCheckError(f"cannot connect: {e}")
    try:
        if target.proto:
            _starttls(sock, target.proto)
        with context.wrap_socket(sock, server_hostname=sni) as tls:
            der = tls.getpeercert(binary_form=True)
        if not der:
            raise ServiceCheckError("the server presented no certificate")
        return der
    except ServiceCheckError:
        raise
    except (OSError, ssl.SSLError) as e:
        raise ServiceCheckError(f"TLS handshake failed: {e}")
    finally:
        sock.close()


def wait_for_certificate(targets: List[Target], sni: Optional[str], expected_fps: Dict[Target, str],
                         timeout: float, interval: float = None) -> Tuple[bool, Dict[Target, str]]:
    """Poll every target until it serves its expected fingerprint or
    `timeout` seconds have passed. Returns (all ok, {target: description})."""
    interval = POLL_INTERVAL if interval is None else interval
    deadline = time.monotonic() + timeout
    status = {target: "not checked" for target in targets}
    pending = list(targets)
    while True:
        for target in list(pending):
            remaining = max(deadline - time.monotonic(), 1.0)
            try:
                fp = certificate_fingerprint(fetch_served_certificate(target, sni, min(CONNECT_TIMEOUT, remaining)))
            except ServiceCheckError as e:
                status[target] = str(e)
                continue
            if fp == expected_fps[target]:
                status[target] = f"serves the expected certificate ({fp[:16]}...)"
                pending.remove(target)
            else:
                status[target] = f"serves another certificate ({fp[:16]}..., expected {expected_fps[target][:16]}...)"
        if not pending or time.monotonic() + interval > deadline:
            return not pending, status
        time.sleep(interval)


def precheck(targets: List[Target], sni: Optional[str], timeout: float,
             attempts: int = PRECHECK_ATTEMPTS, interval: float = None):
    """Every target must complete a TLS handshake (up to `attempts` tries
    each, within `timeout`). Returns ({target: fingerprint}, {target: error})."""
    interval = POLL_INTERVAL if interval is None else interval
    deadline = time.monotonic() + timeout
    served, errors = {}, {}
    for target in targets:
        for attempt in range(attempts):
            remaining = max(deadline - time.monotonic(), 1.0)
            try:
                served[target] = certificate_fingerprint(
                    fetch_served_certificate(target, sni, min(CONNECT_TIMEOUT, remaining)))
                errors.pop(target, None)
                break
            except ServiceCheckError as e:
                errors[target] = str(e)
            if attempt + 1 < attempts and time.monotonic() + interval < deadline:
                time.sleep(interval)
            else:
                break
    return served, errors


# --- files and exec ------------------------------------------------------------

def write_files(files) -> Optional[str]:
    """Write [(path, content, is_key)]; keys owner-only (content may be
    bytes, e.g. a PFX). Returns an error message or None."""
    from .system_utils import write_secure_text
    for path, content, is_key in files:
        try:
            if is_key:
                write_secure_text(path, content)
            else:
                with open(path, "w") as f:
                    f.write(content)
        except Exception as e:
            return f"Error saving {path}: {e}"
    return None


def exec_environment(thumbprint: Optional[str]) -> Optional[Dict[str, str]]:
    """Environment for --exec: SSLCRTSRV_CERT_THUMBPRINT is the installed
    certificate's SHA-1 (upper-case hex, as Windows tools expect it)."""
    if not thumbprint:
        return None
    env = dict(os.environ)
    env[THUMBPRINT_ENV] = thumbprint
    return env


def run_exec(command: str, thumbprint: Optional[str] = None) -> Tuple[bool, str]:
    try:
        result = subprocess.run(command, shell=True, check=True, capture_output=True, text=True,
                                env=exec_environment(thumbprint))
        return True, result.stdout
    except subprocess.CalledProcessError as e:
        return False, (e.stderr or e.stdout or f"exit code {e.returncode}").strip()
    except Exception as e:
        return False, str(e)


def _report(title: str, status: Dict[Target, str]) -> None:
    print(title)
    for target, text in status.items():
        print(f"  {target}: {text}")


def install_with_service_check(files, exec_command: str, targets: List[Target], sni: Optional[str],
                               new_cert_pem: str, timeout: float,
                               previous_thumbprint: Optional[str] = None) -> str:
    """See the module docstring. `files` is [(path, content, is_key)].
    `previous_thumbprint` (the certificate in place before, if known) is
    handed to --exec after a rollback. Returns INSTALLED, PRECHECK_FAILED,
    ROLLED_BACK or SERVICE_FAILED."""
    paths = [path for path, _, _ in files]
    existing = [path for path in paths if os.path.exists(path)]
    new_fp = pem_certificate_fingerprint(new_cert_pem)
    new_thumbprint = pem_certificate_thumbprint(new_cert_pem)

    previous = {}
    if existing:
        previous, errors = precheck(targets, sni, timeout)
        if errors:
            _report("Service check before installing failed - nothing was changed:",
                    {t: errors.get(t, "ok") for t in targets})
            return PRECHECK_FAILED
        _report("Service check before installing:",
                {t: f"serves certificate {fp[:16]}..." for t, fp in previous.items()})
    else:
        print("No previous certificate files - skipping the service check before installing.")

    backups = {}
    key_paths = {path for path, _, is_key in files if is_key}
    for path in existing:
        backup = path + BACKUP_SUFFIX
        try:
            shutil.copy2(path, backup)  # keeps the mode on POSIX
            if path in key_paths and IS_WINDOWS:
                restrict_windows_acl(backup, is_dir=False)  # copies don't keep the ACL
        except OSError as e:
            for done in backups.values():
                _remove(done)
            print(f"Cannot back up {path}: {e} - nothing was changed.")
            return PRECHECK_FAILED
        backups[path] = backup

    error = write_files(files)
    if error:
        print(error)
        ok = False
    else:
        exec_ok, output = run_exec(exec_command, new_thumbprint)
        if exec_ok:
            print(f"Command executed successfully: {output}")
            ok, status = wait_for_certificate(targets, sni, {t: new_fp for t in targets}, timeout)
            _report("Service check after installing:", status)
        else:
            print(f"Command failed with error: {output}")
            ok = False

    if ok:
        for backup in backups.values():
            _remove(backup)
        return INSTALLED

    # Rollback: put the previous files back, drop files that didn't exist.
    print("The new certificate failed the service check - restoring the previous files.")
    for path in paths:
        if path in backups:
            try:
                os.replace(backups[path], path)
            except OSError as e:
                print(f"Cannot restore {path} from {backups[path]}: {e}")
        else:
            _remove(path)
    exec_ok, output = run_exec(exec_command, previous_thumbprint)
    if not exec_ok:
        print(f"Command failed with error after restoring: {output}")
    if not previous:
        print("There was no previous certificate to return to.")
        return SERVICE_FAILED
    ok, status = wait_for_certificate(targets, sni, previous, timeout)
    _report("Service check after restoring:", status)
    return ROLLED_BACK if ok else SERVICE_FAILED


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except OSError as e:
        print(f"Cannot remove {path}: {e}")
