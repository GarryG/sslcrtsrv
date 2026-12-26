#!/usr/bin/env python3
"""
Certificate Request and Renewal Script
This script handles initial certificate requests and renewals using acme.sh
"""

import collections
import fcntl
import os
import pwd
import shutil
import sys
import subprocess
import json
import datetime
import logging
import argparse
import threading
import time
from pathlib import Path
from typing import List, Dict, Optional

from . import __version__
# Import database functions
from .common.database import (
    init_database, get_db_session, get_certificate, create_certificate_entry, configure_database
)
from .common import database
from .common import csr_utils
from .common import ari
from .common import constants as common_constants
from .common.constants import (
    BASE_CONFIG_DIR, ACME_PROVIDERS, MANUAL_ACME_PROVIDER, DEFAULT_ACME_PROVIDER,
    ACME_BASE_RETRY_SECONDS, ACME_MAX_RETRY_SECONDS, ACME_DEFAULT_MAX_ISSUANCE_ATTEMPTS,
    ACME_DEFAULT_UNCONFIRMED_ACCOUNT_RETENTION_DAYS, ACME_DEFAULT_NONCE_TTL_SECONDS,
    ISSUER_USER, CRTREQUEST_LOCK_FILENAME, CRTREQUEST_LOCK_WAIT_SECONDS,
)

# Logging is configured in main() via common/logging_utils.py's
# setup_tool_logging(), once server_config.json is loaded - not here at
# import time. This module's own logger starts unconfigured (no handlers)
# and picks up console/file/syslog handlers via propagation to the shared
# "sslcrtsrv" ancestor logger the moment setup_tool_logging() runs. This
# replaced a self-contained logging.basicConfig() that wrote a fixed,
# relative 'crtrequest.log' - resolved against whatever the process's
# current working directory happened to be, scattering log files across
# cron/admintui-subprocess/manual-shell invocations with no rotation at
# all (see the 2026-09-20 issue.md entry this was written to close).
#
# Explicit name, not logging.getLogger(__name__): this module can be run
# directly via `python3 -m sslcrtsrv.crtrequest`, under which __name__
# becomes "__main__" rather than "sslcrtsrv.crtrequest" - a logger named
# "__main__" would not be a descendant of "sslcrtsrv" and would never reach
# the handlers setup_tool_logging() configures there (see server.py's
# identical note for its own logger - discovered here the hard way, by
# testing this exact invocation and finding every logger.info()/.warning()
# call silently going nowhere despite setup_tool_logging() itself working
# correctly).
logger = logging.getLogger("sslcrtsrv.crtrequest")


class _ErrorCollectingHandler(logging.Handler):
    """Attached to `logger` only for the duration of a run started with
    --notify, so a summary of everything that went wrong can be included in
    one admin notification without threading notify_error(...) through the
    dozens of individual logger.error() call sites in this file - every one
    of them already goes through `logger`, so capturing at the handler level
    gets all of them for free."""

    def __init__(self):
        super().__init__(level=logging.ERROR)
        self.records: List[str] = []

    def emit(self, record):
        self.records.append(record.getMessage())


def _drop_privileges_if_root() -> Optional[str]:
    """Run as ISSUER_USER even when started as root (the documented cron line,
    admintui via sudo), so certificate directories, the log file and the DB
    journal are never created root-owned. Must run before logging is set up,
    so the log file is opened as the issuer. Returns a warning to log once
    logging is up, or None. The umask keeps created files group-writable for
    the shared sslcrtsrv group (DB journal, lock file, log)."""
    os.umask(0o007)
    if os.geteuid() != 0:
        return None
    try:
        pw = pwd.getpwnam(ISSUER_USER)
    except KeyError:
        return (f"Running as root: system user '{ISSUER_USER}' doesn't exist, so certificate "
                f"directories and logs are created root-owned (see Manual.MD Section 4.1.1).")
    os.initgroups(pw.pw_name, pw.pw_gid)
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    os.environ.update(HOME=pw.pw_dir, USER=pw.pw_name, LOGNAME=pw.pw_name)
    return None


def _acquire_run_lock(wait_seconds: float = 0):
    """Exclusive lock on <DATA_DIR>/crtrequest.lock, so two passes (timer/cron,
    the ACME finalize trigger, admintui's "Issue now") never run at once.
    Returns the open lock file - keep it open to hold the lock - or None if it
    wasn't acquired within wait_seconds (0 = don't wait). The file is opened in
    append mode and never deleted: truncating or unlinking a file another
    process holds a lock on would let two processes each "hold" the lock."""
    os.makedirs(common_constants.DATA_DIR, exist_ok=True)
    lock_file = open(os.path.join(common_constants.DATA_DIR, CRTREQUEST_LOCK_FILENAME), 'a')
    deadline = time.monotonic() + wait_seconds
    announced = False
    while True:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return lock_file
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                lock_file.close()
                return None
            if not announced:
                logger.info("Waiting for a running crtrequest.py pass to finish...")
                announced = True
            time.sleep(min(2, remaining))


def _release_run_lock(lock_file) -> None:
    fcntl.flock(lock_file, fcntl.LOCK_UN)
    lock_file.close()


def resolve_acme_server(acme_provider: str, staging: bool) -> str:
    """Map a Certificate.acme_provider value to the acme.sh --server value to use.

    Raises ValueError if staging is requested for a provider with no known
    staging/test server (including unrecognized providers, which are passed
    through as raw acme.sh --server values, e.g. a custom ACME directory URL).
    """
    entry = ACME_PROVIDERS.get(acme_provider)
    if entry:
        if staging:
            if not entry['staging']:
                raise ValueError(f"ACME provider '{acme_provider}' has no known staging server")
            return entry['staging']
        return entry['live']
    if staging:
        raise ValueError(f"Cannot request a staging certificate for unrecognized ACME provider '{acme_provider}'")
    return acme_provider

def resolve_acme_sh_path(crtrequest_config: dict) -> str:
    """Return the acme.sh command/path to invoke, from ACME_SH_PATH in
    crtrequest_config.json. Defaults to the bare command 'acme.sh' (looked up
    on PATH) if unset, preserving prior behavior.

    Raises FileNotFoundError if ACME_SH_PATH is set to something that looks
    like a path (contains a '/') but isn't an executable file - a bare
    command name is left to PATH lookup at exec time instead, since checking
    it here would require duplicating PATH resolution.
    """
    acme_sh_path = crtrequest_config.get('ACME_SH_PATH') or 'acme.sh'
    acme_sh_path = os.path.expanduser(os.path.expandvars(acme_sh_path))
    if '/' in acme_sh_path and not os.access(acme_sh_path, os.X_OK):
        raise FileNotFoundError(
            f"ACME_SH_PATH is set to '{acme_sh_path}' in crtrequest_config.json, but that "
            f"file doesn't exist or isn't executable"
        )
    return acme_sh_path

def certificate_directory_path(cert_home_dir: str, cert_id: int, suffix: Optional[str] = None) -> str:
    """Path of an acme.sh --home directory for one certificate.

    Without suffix: cert-<id>, used by the server-key issuance
    (request_new_certificate()). Every CSR-based issuance gets its own
    directory, cert-<id>-<suffix> (acme_home_suffix()/csr_home_suffix()):
    acme.sh keeps per-domain state (domain key, CSR) in its home and
    `--signcsr` only signs the supplied CSR when no domain key exists there,
    so a shared home would sign the wrong key. Nothing else reads or writes
    these directories; see crtmanager.delete_certificate_and_directory() and
    cleanup_orphaned_issuance_dirs() for their removal.
    """
    name = f"cert-{cert_id}" if not suffix else f"cert-{cert_id}-{suffix}"
    return os.path.join(cert_home_dir, name)

def acme_home_suffix(account_client_id: int) -> str:
    """Home-directory suffix for an ACME account's CSR-relay issuance."""
    return f"acme-a{account_client_id}"

def csr_home_suffix(client_db_id: int) -> str:
    """Home-directory suffix for a native client's CSR-mode issuance."""
    return f"c{client_db_id}"

def create_certificate_directory(cert_home_dir: str, cert_id: int, suffix: Optional[str] = None) -> str:
    """Create certificate directory structure"""
    cert_dir = certificate_directory_path(cert_home_dir, cert_id, suffix)
    Path(cert_dir).mkdir(parents=True, exist_ok=True)
    return cert_dir

def get_domains_from_fqdns(fqdns: str) -> List[str]:
    """Split fqdns string into individual domain entries"""
    domains = fqdns.split(',')
    # Escape domains that start with "*" to prevent shell interpretation issues
    escaped_domains = []
    for domain in domains:
        domain = domain.strip()
        escaped_domains.append(domain)
    return escaped_domains

# acme.sh's own RENEW_SKIP exit code (see its `RENEW_SKIP=2` and every `return
# $RENEW_SKIP` in acme.sh's source) - it means "nothing to do", not a failure:
# the certificate in this --home directory is already valid and its domain
# list hasn't changed, so acme.sh deliberately declined to touch anything.
ACME_RENEW_SKIP_CODE = 2

# Wall-clock cap on one acme.sh invocation (ACME_SERVER_DESIGN.md §6.1) -
# opt-in via execute_acme_command()'s timeout_seconds parameter, used only
# by the ACME CSR-relay path for now. That path runs on a much tighter cron
# cadence than the traditional one (every 5-15 minutes, vs. once daily), so
# a single hung acme.sh invocation is far more consequential: it can delay
# every other pending ACME order's much tighter latency expectations, not
# just push a daily renewal to the next day.
ACME_SH_TIMEOUT_SECONDS = 600

def execute_acme_command(command: List[str], env_vars: Dict[str, str] = None,
                          timeout_seconds: Optional[float] = None, capture_tail_lines: int = 0):
    """Execute acme.sh command with proper environment.

    Returns True on success, False on a genuine failure, or None if acme.sh
    exited with its RENEW_SKIP code (2) - meaning it already has a valid,
    unchanged certificate for this --home directory and intentionally did
    nothing, which callers should treat as "read the existing files", not
    an error.

    timeout_seconds: if given, a watchdog thread kills the process (and this
    returns False) if it hasn't exited within this many seconds. Armed
    before the output-reading loop starts, not just around the final wait(),
    so it also catches a process that's gone silently unresponsive rather
    than only one still producing output right up until it hangs. None (the
    default) preserves this function's original, unbounded-wait behavior for
    existing callers - the traditional --issue path is unaffected unless it
    explicitly opts in.

    capture_tail_lines: if > 0, also collects the last N lines of acme.sh's
    own combined stdout/stderr and returns (status, tail_text) instead of a
    bare status - used by the ACME CSR-relay path to surface a real failure
    reason into an AcmeOrder's own last_issuance_error field, rather than
    nothing (0, the default, preserves the original bare-status return).
    """
    tail = collections.deque(maxlen=capture_tail_lines) if capture_tail_lines else None

    def _result(status, message=None):
        if tail is None:
            return status
        return status, (message if message is not None else '\n'.join(tail))

    try:
        # Set environment variables if provided
        env = os.environ.copy()
        if env_vars:
            env.update(env_vars)

        logger.info(f"Executing command: {' '.join(command)}")
        if env_vars:
            # Log which extra env vars are set and whether each has a non-empty
            # value, without ever logging the values themselves (some, like
            # PDNS_Token, are secrets) - useful for diagnosing "DNS hook can't
            # find its credentials" failures without a debug/log build of acme.sh
            env_summary = ', '.join(f"{k}={'set' if v else 'EMPTY'}" for k, v in env_vars.items())
            logger.info(f"Extra environment passed to acme.sh: {env_summary}")

        # Stream acme.sh's combined stdout/stderr line-by-line as it runs,
        # logging each line as it arrives, rather than buffering the whole
        # run (subprocess.run(capture_output=True)) and logging it as one
        # blob only once acme.sh exits. This is what lets a caller tailing
        # this process's own stdout - e.g. admintui's "Issue now" progress
        # window - show real-time progress instead of a long silence
        # followed by a wall of text.
        process = subprocess.Popen(
            command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)

        timed_out = threading.Event()
        watchdog = None
        if timeout_seconds is not None:
            def _kill_on_timeout():
                timed_out.set()
                logger.error(f"Command exceeded {timeout_seconds}s timeout, killing it: {' '.join(command)}")
                process.kill()
            watchdog = threading.Timer(timeout_seconds, _kill_on_timeout)
            watchdog.daemon = True
            watchdog.start()

        try:
            for line in process.stdout:
                logger.info(f"[acme.sh] {line.rstrip()}")
                if tail is not None:
                    tail.append(line.rstrip())
            returncode = process.wait()
        finally:
            if watchdog is not None:
                watchdog.cancel()

        if timed_out.is_set():
            return _result(False, f"acme.sh exceeded its {timeout_seconds}s timeout and was killed")
        if returncode == 0:
            return _result(True)
        if returncode == ACME_RENEW_SKIP_CODE:
            # acme.sh's own diagnostic messages (e.g. "Domains not changed.
            # Skipping.") were already logged line-by-line above via _info(),
            # interleaved with its --debug trace via _debug() - both go
            # through the same merged stdout/stderr stream now.
            logger.info("acme.sh reported nothing to do (already valid/unchanged, RENEW_SKIP)")
            return _result(None)
        logger.error(f"Command failed with return code {returncode}")
        return _result(False)
    except Exception as e:
        logger.error(f"Unexpected error executing command: {e}")
        return _result(False, str(e))

def read_certificate_files(cert_dir: str) -> Dict[str, str]:
    """Read certificate files and return their contents"""
    try:
        # Read certificate file
        cert_file_path = os.path.join(cert_dir, 'ssl.cer')
        if os.path.exists(cert_file_path):
            with open(cert_file_path, 'r') as f:
                cert_content = f.read()
        else:
            cert_content = ""
            
        # Read private key file
        key_file_path = os.path.join(cert_dir, 'ssl.key')
        if os.path.exists(key_file_path):
            with open(key_file_path, 'r') as f:
                key_content = f.read()
        else:
            key_content = ""
            
        # Read intermediate certificate file
        intermediate_file_path = os.path.join(cert_dir, 'intermed.cer')
        if os.path.exists(intermediate_file_path):
            with open(intermediate_file_path, 'r') as f:
                intermediate_content = f.read()
        else:
            intermediate_content = ""
            
        return {
            'cert': cert_content,
            'key': key_content,
            'intermediate': intermediate_content
        }
    except Exception as e:
        logger.error(f"Error reading certificate files: {e}")
        return {
            'cert': "",
            'key': "",
            'intermediate': ""
        }


def request_new_certificate(client_id: int, fqdns: str, cert_id: int, acme_provider: str = DEFAULT_ACME_PROVIDER,
                             staging: bool = False, force_reissue: bool = False, debug: bool = False) -> Optional[bool]:
    """Request a new certificate using acme.sh.

    Returns True/False/None - see execute_acme_command()'s return value,
    which this passes straight through.

    acme_provider/staging select which acme.sh --server to use (see
    resolve_acme_server()). force_reissue adds --force, guaranteeing acme.sh
    actually runs the DNS-01 challenge (add/remove TXT record) instead of
    possibly skipping a domain it doesn't consider due for renewal yet. This
    is what lets a freshly rotated DNS provider token get pushed into
    acme.sh's saved per-certificate state on demand - see
    force_refresh_dns_token().
    """
    try:
        try:
            acme_server = resolve_acme_server(acme_provider, staging)
        except ValueError as e:
            logger.error(str(e))
            return False

        # Load configuration
        config = load_server_config()
        cert_home_dir = config.get('cert_home_dir')
        if not cert_home_dir:
            logger.error("cert_home_dir not found in server config")
            return False

        # Create certificate directory
        cert_dir = create_certificate_directory(cert_home_dir, cert_id)

        # Load DNS provider / ACME challenge configuration
        crtrequest_config = load_crtrequest_config()
        dns_provider_config = crtrequest_config.get('DNS_PROVIDER_CONFIG')
        challenge_alias = crtrequest_config.get('CHALLENGE_ALIAS')
        if not dns_provider_config or not challenge_alias:
            logger.error("DNS_PROVIDER_CONFIG/CHALLENGE_ALIAS not found in certificate request config")
            return False

        missing_fields = [
            field for field in ('PDNS_Url', 'PDNS_ServerId', 'PDNS_Token')
            if not dns_provider_config.get(field)
        ]
        if missing_fields:
            logger.error(
                f"DNS_PROVIDER_CONFIG is missing/empty for: {', '.join(missing_fields)} - "
                f"check crtrequest_config.json"
            )
            return False

        try:
            acme_sh_path = resolve_acme_sh_path(crtrequest_config)
        except FileNotFoundError as e:
            logger.error(str(e))
            return False

        # Prepare domains for acme.sh command
        domains = get_domains_from_fqdns(fqdns)
        domain_args = []
        for domain in domains:
            # Remove quotes around domains to prevent acme.sh from treating them as IDN
            domain_args.extend(['-d', domain.strip()])

        # Set environment variables for DNS provider
        env_vars = {
            'PDNS_Url': dns_provider_config['PDNS_Url'],
            'PDNS_ServerId': dns_provider_config['PDNS_ServerId'],
            'PDNS_Token': dns_provider_config['PDNS_Token']
        }

        # Build acme.sh command for new certificate request
        cmd = [
            acme_sh_path,
            '--issue',
            '--dns', 'dns_pdns'
        ] + domain_args + [
            '--challenge-alias', challenge_alias,
            '--cert-file', f'{cert_dir}/ssl.cer',
            '--key-file', f'{cert_dir}/ssl.key',
            '--ca-file', f'{cert_dir}/intermed.cer',
            '--home', cert_dir,
            '--server', acme_server,
        ]
        if force_reissue:
            cmd.append('--force')
        if debug:
            cmd.append('--debug')

        # Execute the command
        return execute_acme_command(cmd, env_vars)

    except Exception as e:
        logger.error(f"Error requesting new certificate: {e}")
        return False

def request_new_certificate_from_csr(order_id, fqdns: str, cert_id: int, csr_pem: str,
                                      acme_provider: str = DEFAULT_ACME_PROVIDER, staging: bool = False,
                                      force_reissue: bool = False, debug: bool = False,
                                      home_suffix: Optional[str] = None, label: Optional[str] = None):
    """CSR-relay counterpart to request_new_certificate() (ACME_SERVER_DESIGN.md
    §6.1): relays an ACME client's own CSR to the real upstream CA via
    `acme.sh --signcsr`, deliberately with **no `--key-file`** - `--signcsr`
    mode never generates or handles a private key, and this server never
    sees or stores the downstream ACME client's key.

    Returns (success, error_message): error_message is None on success, and
    on failure carries acme.sh's own captured output tail (via
    execute_acme_command()'s capture_tail_lines), which the caller passes
    into record_acme_order_failure()'s last_issuance_error field - the same
    information the traditional path already logs, just also surfaced to
    whoever's looking at the order's own DB row.

    home_suffix selects the acme.sh --home directory (cert-<id>-<suffix>,
    see certificate_directory_path()) - every CSR-based issuance must use a
    directory of its own, never the server-key issuance's cert-<id>. label
    names the requester in log messages (defaults to "ACME order <id>"); the
    native protocol's CSR mode (process_csr_relations()) passes its own.
    """
    label = label or f"ACME order {order_id}"
    try:
        try:
            acme_server = resolve_acme_server(acme_provider, staging)
        except ValueError as e:
            logger.error(str(e))
            return False, str(e)

        config = load_server_config()
        cert_home_dir = config.get('cert_home_dir')
        if not cert_home_dir:
            message = "cert_home_dir not found in server config"
            logger.error(message)
            return False, message

        cert_dir = create_certificate_directory(cert_home_dir, cert_id, home_suffix)

        crtrequest_config = load_crtrequest_config()
        dns_provider_config = crtrequest_config.get('DNS_PROVIDER_CONFIG')
        challenge_alias = crtrequest_config.get('CHALLENGE_ALIAS')
        if not dns_provider_config or not challenge_alias:
            message = "DNS_PROVIDER_CONFIG/CHALLENGE_ALIAS not found in certificate request config"
            logger.error(message)
            return False, message

        missing_fields = [
            field for field in ('PDNS_Url', 'PDNS_ServerId', 'PDNS_Token')
            if not dns_provider_config.get(field)
        ]
        if missing_fields:
            message = (f"DNS_PROVIDER_CONFIG is missing/empty for: {', '.join(missing_fields)} - "
                       f"check crtrequest_config.json")
            logger.error(message)
            return False, message

        try:
            acme_sh_path = resolve_acme_sh_path(crtrequest_config)
        except FileNotFoundError as e:
            logger.error(str(e))
            return False, str(e)

        domains = get_domains_from_fqdns(fqdns)
        domain_args = []
        for domain in domains:
            domain_args.extend(['-d', domain.strip()])

        env_vars = {
            'PDNS_Url': dns_provider_config['PDNS_Url'],
            'PDNS_ServerId': dns_provider_config['PDNS_ServerId'],
            'PDNS_Token': dns_provider_config['PDNS_Token']
        }

        csr_path = os.path.join(cert_dir, 'request.csr')
        with open(csr_path, 'w') as f:
            f.write(csr_pem)

        # Deliberately no --key-file - --signcsr never generates/handles a key.
        cmd = [
            acme_sh_path,
            '--signcsr',
            '--csr', csr_path,
            '--dns', 'dns_pdns',
        ] + domain_args + [
            '--challenge-alias', challenge_alias,
            '--cert-file', f'{cert_dir}/ssl.cer',
            '--ca-file', f'{cert_dir}/intermed.cer',
            '--home', cert_dir,
            '--server', acme_server,
        ]
        if force_reissue:
            cmd.append('--force')
        if debug:
            cmd.append('--debug')

        return execute_acme_command(cmd, env_vars, timeout_seconds=ACME_SH_TIMEOUT_SECONDS, capture_tail_lines=20)

    except Exception as e:
        message = f"Error requesting new certificate from CSR for {label}: {e}"
        logger.error(message)
        return False, message

def _acme_challenge_dns_name(domain: str) -> str:
    """The DNS name that must carry a CNAME delegating this domain's ACME
    DNS-01 challenge to CHALLENGE_ALIAS - see README's "Requesting
    certificates via crtrequest.py and acme.sh" section for the full setup.

    A wildcard domain (*.example.com) uses a literal wildcard record,
    *._acme-challenge.example.com, NOT the RFC 8555 "strip the leading *."
    name (_acme-challenge.example.com) a non-delegated DNS-01 setup would
    use for it - the two would otherwise be indistinguishable from the
    bare/apex domain's own entry, which needs its own, separate CNAME.
    """
    if domain.startswith("*."):
        return f"*._acme-challenge.{domain[2:]}"
    return f"_acme-challenge.{domain}"

def _required_challenge_dns_names(domain: str) -> list:
    """Every DNS name that must carry a CNAME before `domain` can validate -
    usually just _acme_challenge_dns_name()'s one name, but a wildcard
    (*.example.com) needs a second, separate entry: Let's Encrypt (and ACME
    DNS-01 generally) requires proof of control over the base domain itself
    in addition to the wildcard, so the base name's own non-wildcard
    challenge name (_acme-challenge.example.com) must also be delegated,
    even when the base domain isn't itself a SAN on the certificate being
    requested. The wildcard's own entry (*._acme-challenge.example.com) is
    still required too - this adds to that check, it doesn't replace it.
    """
    names = [_acme_challenge_dns_name(domain)]
    if domain.startswith("*."):
        names.append(f"_acme-challenge.{domain[2:]}")
    return names

def _resolve_cname(name: str) -> Optional[str]:
    """The first CNAME hop for `name`, or None if it has no CNAME record at
    all (NXDOMAIN, a different record type, or the lookup simply timed
    out) - all of those mean "not delegated" as far as check_dns_delegation()
    is concerned.

    Shells out to `dig` rather than adding a DNS-library dependency for this
    one lookup - dig (Debian/Ubuntu package dnsutils/bind9-dnsutils) is a
    standard tool already expected on a host set up to manage DNS
    delegation like this, matching how this script already shells out to
    acme.sh itself rather than reimplementing it.

    Raises RuntimeError if `dig` isn't installed at all - that's a DNS-check
    configuration problem, not a "no CNAME configured" result, so it must
    not be silently swallowed the same way.
    """
    try:
        result = subprocess.run(
            ['dig', '+short', '+time=5', '+tries=1', 'CNAME', name],
            capture_output=True, text=True, timeout=10)
    except FileNotFoundError:
        raise RuntimeError(
            "'dig' command not found - install the dnsutils (Debian/Ubuntu: bind9-dnsutils) "
            "package to perform the DNS delegation check (runs by default; pass --no-check-dns "
            "to skip it, or use --check-dns-only)")
    except subprocess.TimeoutExpired:
        return None
    if result.returncode != 0 or not result.stdout.strip():
        return None
    # +short prints one name per line for a CNAME chain - only the first
    # line (this name's own immediate target) matters here: whether
    # delegation exists at all, not where it ultimately leads.
    return result.stdout.strip().splitlines()[0].rstrip(".")

def check_dns_delegation(fqdns: str) -> bool:
    """Verify every domain in `fqdns` (comma-separated) has every CNAME entry
    acme.sh's --challenge-alias needs to complete DNS-01 validation - see
    _required_challenge_dns_names()/README for the exact naming scheme. A
    wildcard domain needs two entries, not one (see that function).

    Logs one line per required DNS name either way (info on success,
    warning/error on failure) so a DNS check run is self-explanatory from
    its log output alone. If a wildcard's required base-domain name
    coincides with that base domain already being its own, separate entry
    in `fqdns`, it's only checked and logged once, not twice. Returns True
    only if every required CNAME is present and points at CHALLENGE_ALIAS;
    callers use a False return to skip calling acme.sh for this certificate
    entirely rather than let a half-configured domain fail there instead.
    """
    crtrequest_config = load_crtrequest_config()
    challenge_alias = crtrequest_config.get('CHALLENGE_ALIAS')
    if not challenge_alias:
        logger.error("CHALLENGE_ALIAS not found in certificate request config - cannot verify DNS delegation")
        return False
    expected_target = f"_acme-challenge.{challenge_alias}".rstrip(".")

    domains_by_challenge_name = {}
    for domain in get_domains_from_fqdns(fqdns):
        for challenge_name in _required_challenge_dns_names(domain):
            domains_by_challenge_name.setdefault(challenge_name, []).append(domain)

    all_ok = True
    for challenge_name, domains in domains_by_challenge_name.items():
        label = ", ".join(domains)
        try:
            target = _resolve_cname(challenge_name)
        except RuntimeError as e:
            logger.error(str(e))
            return False

        if target is None:
            logger.warning(f"DNS check failed for {label}: no CNAME record found at {challenge_name} - "
                           f"add one pointing to {expected_target} before requesting this certificate.")
            all_ok = False
        elif target != expected_target:
            logger.warning(f"DNS check failed for {label}: {challenge_name} is a CNAME, but points to "
                           f"'{target}' instead of the expected '{expected_target}' - DNS-01 validation "
                           f"would fail.")
            all_ok = False
        else:
            logger.info(f"DNS check OK for {label}: {challenge_name} -> {target}")
    return all_ok

def check_dns_for_certificates(cert_name=None) -> bool:
    """Pure DNS diagnostic pass for --check-dns-only: verify check_dns_delegation()
    for --cert-name (or every FQDNs set this server currently tracks, if
    omitted) and report the results. Never touches the database and never
    calls acme.sh, regardless of what it finds - unlike the DNS check that
    now gates the normal issue/renew flow by default (--no-check-dns turns
    that one off), this is meant to be run on its own, e.g. to confirm DNS
    is ready before approving a brand new request or relying on the next
    scheduled renewal.

    Returns True only if every checked certificate's DNS delegation is fully
    in place; per-domain detail is already logged by check_dns_delegation().
    """
    if shutil.which('dig') is None:
        logger.error("'dig' command not found - install the dnsutils (Debian/Ubuntu: bind9-dnsutils) "
                      "package to use --check-dns-only")
        return False

    if cert_name:
        fqdns_list = [cert_name]
    else:
        from sqlalchemy import text
        init_database()
        session = get_db_session()
        try:
            rows = session.execute(
                text('SELECT DISTINCT fqdns FROM client_certificate_relations ORDER BY fqdns')).fetchall()
        finally:
            session.close()
        fqdns_list = [row[0] for row in rows]

    if not fqdns_list:
        logger.warning("No certificates found to check" + (f" for '{cert_name}'" if cert_name else "") + ".")
        return False

    all_ok = True
    for fqdns in fqdns_list:
        logger.info(f"Checking DNS delegation for {fqdns}...")
        if not check_dns_delegation(fqdns):
            all_ok = False

    if all_ok:
        logger.info(f"DNS check passed for all {len(fqdns_list)} certificate(s).")
    else:
        logger.warning("DNS check failed for one or more certificates - see warnings above.")
    return all_ok

def _attempt_issue_or_renew(fqdns, client_id, cert_home_dir, acme_provider, staging, force, debug=False,
                            check_dns=True, renewal_due: bool = False) -> bool:
    """Create/reuse a certificate's DB row and attempt to (re)issue it via acme.sh,
    updating the DB on success or cleaning up a never-succeeded placeholder on failure.

    Returns True if the certificate ends up in a good state, False on a
    genuine failure - callers use this to decide whether the overall run
    succeeded, since a caught/logged failure here must never be silently
    reported as success by the process's exit code.

    acme.sh's own exit code isn't trusted in isolation for this: it exiting
    0 doesn't strictly guarantee a certificate file actually exists (an
    unusual acme.sh version/behavior, a path mismatch, etc.) -
    update_database_with_certificate() verifies a real certificate file is
    present in cert_dir before this counts as success.

    check_dns=True (the default - pass False, or --no-check-dns on the CLI,
    to skip it) verifies the DNS delegation check_dns_delegation() requires
    is in place *before* touching the database or calling acme.sh at all -
    a certificate missing it is skipped (logged, returns False) without
    creating even a placeholder DB row, so it costs nothing to retry once
    the missing DNS entry is added.
    """
    if check_dns and not check_dns_delegation(fqdns):
        logger.warning(f"Skipping {fqdns}: required DNS delegation is not (fully) in place - "
                        f"see the warning(s) above. Not calling acme.sh for this certificate.")
        return False

    logger.info(f"Creating/reusing certificate entry for {fqdns}")
    cert_id = create_certificate_entry(fqdns, acme_provider=acme_provider)
    if cert_id is None:
        logger.error(f"Failed to create certificate entry for {fqdns}")
        return False

    def _cleanup_placeholder():
        # Clean up if this was a fresh placeholder that never got any real data.
        # Uses delete_certificate_placeholder(), NOT delete_certificate() - the
        # latter also deletes client_certificate_relations rows for this fqdns,
        # which is correct when an admin explicitly deletes a real certificate,
        # but wrong here: a certificate that failed to issue must stay visible
        # as a pending request (admintui's Requests tab), not vanish along with
        # the client's actual request/permission just because this attempt
        # failed.
        existing = get_certificate(fqdns)
        if existing and not existing.public_key:
            from .common.database import delete_certificate_placeholder
            if delete_certificate_placeholder(fqdns):
                logger.info(f"Successfully deleted failed certificate entry for {fqdns}")
                # This placeholder's acme.sh --home directory (created just
                # above by create_certificate_directory) is now orphaned too -
                # nothing else uses cert-<cert_id>, so it would otherwise sit
                # there forever holding whatever partial acme.sh state a
                # failed issuance attempt left behind. cert_home_dir may be
                # unconfigured (checked below, same as the success path further
                # down) - nothing to clean up on disk in that case.
                if cert_home_dir:
                    cert_dir = certificate_directory_path(cert_home_dir, cert_id)
                    if os.path.isdir(cert_dir):
                        try:
                            shutil.rmtree(cert_dir)
                            logger.info(f"Removed acme.sh directory {cert_dir} for failed placeholder")
                        except OSError as e:
                            logger.warning(f"Could not remove acme.sh directory {cert_dir}: {e}")
            else:
                logger.warning(f"Failed to delete failed certificate entry for {fqdns}")

    # A request for a production certificate must always actually happen,
    # even if acme.sh's own saved state for this --home directory still has
    # an unexpired certificate on disk - which, if that certificate is our
    # currently-stored staging one, is exactly the case here. Without this,
    # acme.sh's RENEW_SKIP ("nothing changed, not due yet") silently keeps
    # the old staging certificate in place, and it looks - incorrectly -
    # like a production certificate was issued (see the is_staging
    # correction in update_database_with_certificate() below for the other
    # half of this fix).
    existing_cert = get_certificate(fqdns)
    switching_from_staging = not staging and existing_cert is not None and existing_cert.is_staging
    # renewal_due: crtrequest.py's own renewal decision (ARI time or safety
    # net, renewal_due()) is authoritative - acme.sh's stored schedule must
    # not turn it into a RENEW_SKIP. Separate from `force`, which also
    # governs the staging-over-production guard below.
    force_reissue = force or switching_from_staging or renewal_due
    if switching_from_staging and not force:
        logger.info(f"{fqdns} currently has a staging certificate - forcing acme.sh to actually "
                    f"reissue for this production request instead of possibly skipping it")

    logger.info(f"Requesting certificate for {fqdns} (provider={acme_provider}, staging={staging})")
    success = request_new_certificate(client_id, fqdns, cert_id, acme_provider=acme_provider, staging=staging,
                                       force_reissue=force_reissue, debug=debug)
    if success is False:
        logger.error(f"Failed to request certificate for {fqdns}")
        _cleanup_placeholder()
        return False

    if success is None:
        # acme.sh's RENEW_SKIP: it already has a valid, unchanged certificate on
        # disk for this --home directory and declined to touch anything - not a
        # failure. This happens when our DB placeholder lost track of a
        # certificate acme.sh actually issued successfully in an earlier run
        # (e.g. update_database_with_certificate() failed that time) - read the
        # files already on disk and sync them in now, instead of deleting the
        # placeholder and retrying forever.
        logger.info(f"acme.sh already has a valid certificate on disk for {fqdns} - syncing it into the database")
    else:
        logger.info(f"Successfully requested certificate for {fqdns}")

    if not cert_home_dir:
        logger.warning(f"cert_home_dir not configured in server config - cannot verify a certificate "
                        f"file actually exists for {fqdns}")
        return True

    cert_dir = create_certificate_directory(cert_home_dir, cert_id)
    if update_database_with_certificate(cert_dir, fqdns, is_staging=staging, force=force):
        record_issued_renewal_state(cert_dir, fqdns, fqdns)
        return True

    logger.error(f"acme.sh reported success for {fqdns}, but no certificate file was found in "
                 f"{cert_dir} - treating this as a failure")
    _cleanup_placeholder()
    return False

def process_certificates(cert_name=None, staging=False, force=False, debug=False, check_dns=True,
                          counts: dict = None) -> bool:
    """Main function to process certificates needing attention.

    Returns True if every certificate handled ended up in a good state
    (issued/renewed/already valid), False if any genuinely failed - main()
    uses this to set the script's exit code, so a real acme.sh failure is
    never silently reported as success just because process_certificates()
    itself didn't raise.

    `counts`, if given, is a dict with 'total'/'renewed'/'not_due'/'errors'
    keys that this function increments as it goes - the --summary flag's
    running tally. A certificate managed manually (acme_provider=MANUAL_
    ACME_PROVIDER) counts toward 'not_due', same as one that's simply not
    due yet: either way, nothing was attempted this run. Left None (the
    default) for every caller that doesn't need the bookkeeping.
    """
    try:
        # Initialize database
        init_database()

        config = load_server_config()
        cert_home_dir = config.get('cert_home_dir')
        default_provider = config.get('default_acme_provider', DEFAULT_ACME_PROVIDER)

        if cert_name:
            # A specific certificate was requested (e.g. admintui's "Issue
            # now") - act on it directly rather than requiring it to already
            # have an approved (status=1) client relation. Requiring that
            # made this silently do nothing (0 rows matched, no error) for
            # any certificate an admin explicitly picked that didn't happen
            # to have one yet - which reported as "succeeded" even though no
            # certificate was ever requested. Also skip the "still valid, no
            # renewal needed" check below: an explicit "issue now" should
            # always actually attempt it, not silently no-op.
            existing_cert = get_certificate(cert_name)
            if existing_cert and existing_cert.acme_provider == MANUAL_ACME_PROVIDER:
                logger.info(f"Skipping {cert_name}: managed manually (acme_provider={MANUAL_ACME_PROVIDER})")
                if counts is not None:
                    counts['total'] += 1
                    counts['not_due'] += 1
                return True
            if database.is_acme_managed(cert_name):
                # No longer a reason to skip issuance outright - the
                # traditional protocol and a live ACME order can now manage
                # the same fqdns independently (see
                # update_database_with_certificate_from_csr()'s matching
                # guard, which keeps this issuance from disturbing the ACME
                # order's own certificate). Logged for visibility only.
                logger.info(f"{cert_name} also has a live ACME order (docs/TECHNICAL_REFERENCE.md Section 2.7.1) - "
                            f"proceeding with its own, independent traditional-protocol issuance")
            acme_provider = (existing_cert.acme_provider if existing_cert else None) or default_provider
            csr_relations = database.get_csr_relations(cert_name)
            ok = True
            if csr_relations and not _has_active_server_key_relation(cert_name):
                logger.info(f"{cert_name}: every active client holds its own key (CSR mode) - "
                            f"no server-key certificate issued")
            else:
                ok = _attempt_issue_or_renew(cert_name, None, cert_home_dir, acme_provider, staging, force,
                                              debug=debug, check_dns=check_dns)
                if counts is not None:
                    counts['total'] += 1
                    counts['renewed' if ok else 'errors'] += 1
            if csr_relations:
                ok = process_csr_relations(cert_home_dir, default_provider, staging, force, debug=debug,
                                           check_dns=check_dns, counts=counts, fqdns=cert_name,
                                           explicit=True) and ok
            logger.info("Certificate processing completed")
            return ok

        # Batch mode (e.g. cron): every certificate a traditional client
        # currently has approved access to in server-key mode (CSR-mode
        # relations are issued per client by process_csr_relations() below). An ACME account's approval is
        # skipped: its certificate is issued from the CSR its own client sends
        # at renewal time (the ACME pass further down), so a traditional issuance
        # here would be a second upstream issuance nobody retrieves. The same
        # fqdns approved for a traditional client is still processed via that
        # client's own relation.
        session = get_db_session()
        from sqlalchemy import text
        query = text('''
            SELECT ccr.client_id, ccr.fqdns, ccr.status, ccr.permission_valid_until
            FROM client_certificate_relations ccr
            WHERE ccr.status = 1
              AND ccr.csr_pem IS NULL
              AND NOT EXISTS (SELECT 1 FROM clients c
                              WHERE c.id = ccr.client_id AND c.client_kind = 'acme')
            ORDER BY ccr.fqdns
        ''')
        relations = session.execute(query).fetchall()
        session.close()

        # Convert results to a format that matches the old code
        # SQLAlchemy returns Row objects, we need to convert to dict-like structure
        formatted_relations = []
        for row in relations:
            formatted_relations.append({
                'client_id': row.client_id,
                'fqdns': row.fqdns,
                'status': row.status,
                'permission_valid_until': row.permission_valid_until
            })
        relations = formatted_relations

        logger.info(f"Found {len(relations)} active certificate relations to process")

        all_ok = True

        # Process each relation
        for relation in relations:
            client_id = relation['client_id']
            fqdns = relation['fqdns']

            logger.info(f"Processing certificate for client {client_id}, FQDNs: {fqdns}")

            # Check if certificate exists in certificates table
            existing_cert = get_certificate(fqdns)

            if existing_cert and existing_cert.acme_provider == MANUAL_ACME_PROVIDER:
                logger.info(f"Skipping {fqdns}: managed manually (acme_provider={MANUAL_ACME_PROVIDER})")
                if counts is not None:
                    counts['total'] += 1
                    counts['not_due'] += 1
                continue

            if database.is_acme_managed(fqdns):
                # See the matching comment at the single-certificate path
                # above - this is now informational only, not a skip.
                logger.info(f"{fqdns} also has a live ACME order (docs/TECHNICAL_REFERENCE.md Section 2.7.1) - "
                            f"proceeding with its own, independent traditional-protocol issuance")

            if not existing_cert:
                # Brand new domain - never seen before
                ok = _attempt_issue_or_renew(fqdns, client_id, cert_home_dir, default_provider, staging, force,
                                              debug=debug, check_dns=check_dns)
                if not ok:
                    all_ok = False
                if counts is not None:
                    counts['total'] += 1
                    counts['renewed' if ok else 'errors'] += 1
                continue

            acme_provider = existing_cert.acme_provider or default_provider
            # This loop serves server-key clients, which need a certificate
            # *with* the server's key: a row holding only a certificate from a
            # client's CSR (CSR mode, ACME relay) counts as not issued yet.
            has_certificate_data = bool(existing_cert.public_key and existing_cert.private_key)

            if not has_certificate_data:
                # Certificate row exists but has no actual certificate data (a
                # placeholder from a previous failed attempt) - treat as a new request
                logger.info(f"Certificate for {fqdns} has no actual certificate data, requesting it")
                ok = _attempt_issue_or_renew(fqdns, client_id, cert_home_dir, acme_provider, staging, force,
                                              debug=debug, check_dns=check_dns)
                if not ok:
                    all_ok = False
                if counts is not None:
                    counts['total'] += 1
                    counts['renewed' if ok else 'errors'] += 1
                continue

            # Certificate exists and has data - check if it's still valid
            try:
                validity_end = existing_cert.validity_end_date
                if validity_end and validity_end.tzinfo is None:
                    import pytz
                    validity_end = validity_end.replace(tzinfo=pytz.UTC)
            except Exception as e:
                logger.error(f"Error accessing validity_end_date for {fqdns}: {e}")
                all_ok = False
                if counts is not None:
                    counts['total'] += 1
                    counts['errors'] += 1
                continue

            if not validity_end:
                logger.info(f"Could not determine certificate validity for {fqdns}, proceeding with renewal")
                ok = _attempt_issue_or_renew(fqdns, client_id, cert_home_dir, acme_provider, staging, force,
                                              debug=debug, check_dns=check_dns)
                if not ok:
                    all_ok = False
                if counts is not None:
                    counts['total'] += 1
                    counts['renewed' if ok else 'errors'] += 1
                continue

            import pytz
            now = datetime.datetime.now(pytz.UTC)
            state = refresh_renewal_state(
                certificate_directory_path(cert_home_dir, existing_cert.id) if cert_home_dir else None,
                existing_cert.public_key, fqdns, _renewal_state(existing_cert), now, fqdns)
            reason = renewal_due(validity_end, state['next_renewal_at'], now)
            if reason:
                logger.info(f"Certificate for {fqdns} needs renewal: {reason}")
                ok = _attempt_issue_or_renew(fqdns, client_id, cert_home_dir, acme_provider, staging, force,
                                              debug=debug, check_dns=check_dns, renewal_due=True)
                if not ok:
                    all_ok = False
                if counts is not None:
                    counts['total'] += 1
                    counts['renewed' if ok else 'errors'] += 1
            else:
                logger.info(f"Certificate for {fqdns} is still valid until {validity_end}. No renewal needed - "
                            f"{describe_next_renewal(validity_end, state['next_renewal_at'])}.")
                if counts is not None:
                    counts['total'] += 1
                    counts['not_due'] += 1

        # Client-held-key (CSR) mode: one certificate per client relation,
        # issued from that client's own CSR.
        if not process_csr_relations(cert_home_dir, default_provider, staging, force, debug=debug,
                                     check_dns=check_dns, counts=counts):
            all_ok = False

        cleanup_orphaned_issuance_dirs(cert_home_dir)

        # ACME (RFC 8555) support: a separate pass over AcmeOrder rows,
        # alongside (not instead of) the traditional ClientCertificateRelation
        # loop above - see ACME_SERVER_DESIGN.md §6.3. Batch-mode only (not
        # the single-cert_name path above, which addresses a Certificate by
        # fqdns, not an AcmeOrder by id) - guarded by acme_enabled so a
        # non-ACME deployment pays no extra queries per cron pass.
        if config.get('acme_enabled'):
            run_acme_cleanup_pass(config)

            max_attempts = config.get('acme_max_issuance_attempts', ACME_DEFAULT_MAX_ISSUANCE_ATTEMPTS)
            pending_acme_orders = database.get_pending_acme_orders_for_issuance()
            logger.info(f"Found {len(pending_acme_orders)} ACME order(s) ready for issuance")

            # Diagnostic only: orders stuck in 'pending' (the client has
            # never successfully called finalize) are invisible to the
            # query above - it only ever looks at 'processing' orders. Log
            # them here so "a certificate isn't renewing and I don't know
            # why" is answerable from this log alone - see the matching
            # per-request logging in acme_server_utils.py's handle_order()/
            # handle_authz()/handle_challenge()/handle_finalize() for what
            # the client has actually been doing (or not doing) with it.
            stuck_orders = database.get_stuck_pending_acme_orders()
            if stuck_orders:
                logger.warning(
                    f"{len(stuck_orders)} ACME order(s) still 'pending' (client has never called "
                    f"finalize) for more than 5 minutes - these will NOT be picked up for issuance "
                    f"until the client finalizes them:")
                for order, age_seconds, permission_active in stuck_orders:
                    reason = ("fqdns permission is active - the CLIENT has not called finalize "
                              "(check whether it even understands this server's authorization flow)"
                              if permission_active else
                              "fqdns permission is NOT YET approved - run cltmanager.py "
                              "assign_certificate_permissions, or this will never progress")
                    logger.warning(
                        f"  order {order.id}: client_id={order.account_client_id} fqdns={order.fqdns!r} "
                        f"age={int(age_seconds)}s - {reason}")
            for order in pending_acme_orders:
                cert = get_or_create_placeholder_certificate(order.fqdns)
                if cert is None:
                    logger.error(f"Could not create/reuse certificate placeholder for ACME order "
                                 f"{order.id} ({order.fqdns})")
                    if counts is not None:
                        counts['total'] += 1
                        counts['errors'] += 1
                    continue

                home_suffix = acme_home_suffix(order.account_client_id)
                result = request_new_certificate_from_csr(
                    order.id, order.fqdns, cert.id, order.csr_pem,
                    acme_provider=cert.acme_provider or default_provider, staging=staging,
                    force_reissue=True, debug=debug, home_suffix=home_suffix)
                success, error_message = result

                if success:
                    cert_dir = create_certificate_directory(cert_home_dir, cert.id, home_suffix)
                    order_ok = update_database_with_certificate_from_csr(
                        cert_dir, order.fqdns, order.id, order.csr_key_fingerprint, is_staging=staging)
                    if not order_ok:
                        all_ok = False
                    if counts is not None:
                        counts['total'] += 1
                        counts['renewed' if order_ok else 'errors'] += 1
                elif success is False:
                    logger.error(f"Failed to issue certificate for ACME order {order.id} ({order.fqdns}): "
                                 f"{error_message}")
                    database.record_acme_order_failure(order.id, error_message, max_attempts,
                                                        ACME_BASE_RETRY_SECONDS, ACME_MAX_RETRY_SECONDS)
                    all_ok = False
                    if counts is not None:
                        counts['total'] += 1
                        counts['errors'] += 1
                else:
                    # acme.sh's own RENEW_SKIP is not expected here - a
                    # freshly-finalized CSR is never "already up to date"
                    # from acme.sh's perspective. Treat it as a failure.
                    message = "unexpected acme.sh RENEW_SKIP for a freshly-finalized CSR"
                    logger.error(f"ACME order {order.id} ({order.fqdns}): {message}")
                    database.record_acme_order_failure(order.id, message, max_attempts,
                                                        ACME_BASE_RETRY_SECONDS, ACME_MAX_RETRY_SECONDS)
                    all_ok = False
                    if counts is not None:
                        counts['total'] += 1
                        counts['errors'] += 1

            refresh_acme_certificate_windows(cert_home_dir)

        logger.info("Certificate processing completed")
        return all_ok

    except Exception as e:
        logger.error(f"Error in process_certificates: {e}")
        raise

# --- Renewal timing (ACME Renewal Information, RFC 9773) ---
# A certificate is renewed at its stored renewal time (acme.sh's
# Le_NextRenewTime, ARI-based when the CA offers ARI, kept current by the
# ARI re-check below) or when fewer than RENEWAL_SAFETY_NET_DAYS are left,
# whichever comes first. Without a stored time only the safety net applies.
RENEWAL_SAFETY_NET_DAYS = 14
# How often the CA's renewalInfo endpoint is asked (acme.sh's own cron
# re-checks on every run; Retry-After is honored within these bounds).
ARI_RECHECK_DEFAULT = datetime.timedelta(hours=24)
ARI_RECHECK_MIN = datetime.timedelta(hours=1)
ARI_RECHECK_AFTER_FAILURE = datetime.timedelta(hours=6)


def _fmt_time(value) -> str:
    return _as_utc(value).strftime('%Y-%m-%d %H:%M UTC')


def renewal_due(validity_end, next_renewal_at, now) -> Optional[str]:
    """Why an issued certificate needs renewing now, or None. The single
    renewal-timing decision for both server-key and CSR-mode certificates."""
    validity_end = _as_utc(validity_end)
    next_renewal_at = _as_utc(next_renewal_at)
    if validity_end is None:
        return "certificate validity unknown"
    if validity_end < now:
        return "certificate expired"
    if next_renewal_at is not None and now >= next_renewal_at:
        return f"renewal time {_fmt_time(next_renewal_at)} reached (ARI/acme.sh)"
    days_remaining = (validity_end - now).days
    if days_remaining < RENEWAL_SAFETY_NET_DAYS:
        return f"{days_remaining} day(s) remaining"
    return None


def describe_next_renewal(validity_end, next_renewal_at) -> str:
    """Human-readable 'when will this be renewed' for logs."""
    validity_end = _as_utc(validity_end)
    net = validity_end - datetime.timedelta(days=RENEWAL_SAFETY_NET_DAYS) if validity_end else None
    next_renewal_at = _as_utc(next_renewal_at)
    if next_renewal_at is not None and (net is None or next_renewal_at <= net):
        return f"next renewal {_fmt_time(next_renewal_at)} (ARI/acme.sh)"
    if net is not None:
        return f"next renewal {_fmt_time(net)} ({RENEWAL_SAFETY_NET_DAYS} days before expiry)"
    return "next renewal unknown"


def _renewal_state(row, prefix='') -> dict:
    return {name: _as_utc(getattr(row, prefix + name, None)) for name in database.RENEWAL_STATE_FIELDS}


def refresh_renewal_state(cert_dir, cert_pem, fqdns, state: dict, now, label, client_db_id=None) -> dict:
    """Bring an issued certificate's renewal state up to date before the due
    check, persisting any change (database.set_renewal_state()):

    1. no stored renewal time yet (certificate issued before this existed):
       take acme.sh's Le_NextRenewTime from the domain conf in cert_dir;
    2. ARI re-check due: ask the CA's renewalInfo endpoint (directory = the
       conf's Le_API, i.e. exactly the CA/environment that issued it) and,
       like acme.sh's renew(), pick a new time if the stored one lies
       outside the suggested window.

    `state` holds RENEWAL_STATE_FIELDS (aware UTC or None); returns it updated."""
    check_due = state['ari_next_check_at'] is None or now >= state['ari_next_check_at']
    if state['next_renewal_at'] is not None and not check_due:
        return state
    conf = ari.read_acme_renewal_state(cert_dir) if cert_dir else None
    if conf is None:
        return state

    updates = {}
    if state['next_renewal_at'] is None and conf['next_renewal_at'] is not None:
        updates['next_renewal_at'] = conf['next_renewal_at']
        logger.info(f"{label}: renewal time {_fmt_time(conf['next_renewal_at'])} taken from acme.sh")

    if check_due and conf['directory_url'] and cert_pem:
        result = ari.fetch_renewal_info(conf['directory_url'], cert_pem, now=now)
        if result is None:
            updates['ari_next_check_at'] = now + ARI_RECHECK_AFTER_FAILURE
        else:
            start, end, retry_after = result
            current = updates.get('next_renewal_at', state['next_renewal_at'])
            picked = ari.pick_renewal_time(start, end, current)
            updates['ari_window_start'] = start
            updates['ari_window_end'] = end
            if picked != current:
                updates['next_renewal_at'] = picked
                logger.info(f"{label}: ARI window {_fmt_time(start)} - {_fmt_time(end)}, "
                            f"renewal time moved to {_fmt_time(picked)}")
            updates['ari_next_check_at'] = _ari_next_check(retry_after, now)

    if updates:
        database.set_renewal_state(fqdns, client_id=client_db_id, **updates)
        state = dict(state, **updates)
    return state


def _ari_next_check(retry_after, now):
    """When to ask renewalInfo again after a successful fetch: Retry-After,
    bounded to ARI_RECHECK_MIN..ARI_RECHECK_DEFAULT."""
    delay = ARI_RECHECK_DEFAULT if retry_after is None else datetime.timedelta(seconds=retry_after)
    return now + min(max(delay, ARI_RECHECK_MIN), ARI_RECHECK_DEFAULT)


def refresh_acme_certificate_windows(cert_home_dir, now=None) -> None:
    """Fetch the upstream CA's ARI window for every current certificate
    relayed to an ACME account (scs-acme-server's renewalInfo endpoint
    serves it to the ACME client). The directory comes from the acme.sh
    domain conf in the account's issuance home (cert-<id>-acme-a<account>),
    so it is exactly the CA/environment that issued the certificate."""
    import pytz
    now = now or datetime.datetime.now(pytz.UTC)
    if not cert_home_dir:
        return
    for acme_cert, order in database.get_acme_certificates_for_ari_check(now):
        label = f"ACME order {order.id} ({order.fqdns})"
        cert_id = database.get_certificate_id(order.fqdns)
        conf = None
        if cert_id is not None:
            conf = ari.read_acme_renewal_state(certificate_directory_path(
                cert_home_dir, cert_id, acme_home_suffix(order.account_client_id)))
        result = None
        if conf and conf['directory_url']:
            result = ari.fetch_renewal_info(conf['directory_url'], acme_cert.certificate_pem, now=now)
        if result is None:
            database.set_acme_certificate_ari(acme_cert.id, ari_next_check_at=now + ARI_RECHECK_AFTER_FAILURE)
            continue
        start, end, retry_after = result
        if (_as_utc(acme_cert.ari_window_start), _as_utc(acme_cert.ari_window_end)) != (start, end):
            logger.info(f"{label}: upstream ARI window {_fmt_time(start)} - {_fmt_time(end)}")
        database.set_acme_certificate_ari(acme_cert.id, ari_window_start=start, ari_window_end=end,
                                          ari_next_check_at=_ari_next_check(retry_after, now))


def record_issued_renewal_state(cert_dir, fqdns, label, client_db_id=None) -> None:
    """After a successful issuance: store the renewal time acme.sh picked for
    the new certificate (it fetched the ARI window itself, so the next
    re-check is a day away)."""
    import pytz
    conf = ari.read_acme_renewal_state(cert_dir) if cert_dir else None
    next_renewal_at = conf['next_renewal_at'] if conf else None
    database.set_renewal_state(fqdns, client_id=client_db_id, next_renewal_at=next_renewal_at,
                               ari_window_start=None, ari_window_end=None,
                               ari_next_check_at=datetime.datetime.now(pytz.UTC) + ARI_RECHECK_DEFAULT)
    if next_renewal_at is not None:
        logger.info(f"{label}: next renewal {_fmt_time(next_renewal_at)} (ARI/acme.sh)")


# After a failed CSR-mode issuance, the batch pass waits this long before
# trying the same relation again (an explicit --cert-name run doesn't wait):
# every attempt is a real order at the CA, which limits failed validations.
CSR_RETRY_AFTER_FAILURE = datetime.timedelta(hours=1)

# Let's Encrypt issues at most 5 certificates for the exact same set of names
# per week; every CSR-mode client needs its own certificate.
CSR_DUPLICATE_CERT_WARN_THRESHOLD = 5


def _has_active_server_key_relation(fqdns: str) -> bool:
    """True if some traditional client has an active server-key-mode
    permission for fqdns, i.e. someone needs the shared, server-generated
    certificate."""
    from sqlalchemy import or_
    from .common.database import Client, ClientCertificateRelation
    session = get_db_session()
    try:
        row = (session.query(ClientCertificateRelation.client_id)
               .join(Client, ClientCertificateRelation.client_id == Client.id)
               .filter(ClientCertificateRelation.fqdns == fqdns,
                       ClientCertificateRelation.status == 1,
                       ClientCertificateRelation.csr_pem.is_(None),
                       Client.client_kind != 'acme',
                       or_(ClientCertificateRelation.permission_valid_until.is_(None),
                           ClientCertificateRelation.permission_valid_until > database._utcnow()))
               .first())
        return row is not None
    finally:
        session.close()


def _as_utc(value):
    if value is not None and value.tzinfo is None:
        import pytz
        return value.replace(tzinfo=pytz.UTC)
    return value


def csr_relation_needs_issuance(relation, now) -> Optional[str]:
    """Why a CSR-mode relation needs a (new) certificate now, or None if it
    doesn't. The single place that decides renewal timing for CSR mode."""
    if not relation.cert_pem:
        return "no certificate issued yet"
    if relation.csr_reissue_pending:
        return "new CSR (key change)"
    return renewal_due(relation.cert_validity_end_date, relation.cert_next_renewal_at, now)


def process_csr_relations(cert_home_dir, default_provider, staging, force, debug=False, check_dns=True,
                          counts: dict = None, fqdns: Optional[str] = None, explicit: bool = False) -> bool:
    """Issue/renew the certificates of client-held-key (CSR mode) relations.

    Each such relation gets its own certificate, issued from the client's
    stored CSR with `acme.sh --signcsr` in its own acme.sh home
    (cert-<id>-c<client db id>), and stored on the relation
    (database.store_relation_certificate(), which refuses a certificate
    whose key isn't the CSR's). The server never sees a private key here.

    fqdns limits the pass to one certificate; explicit=True (--cert-name /
    admintui "Issue now") issues regardless of the renewal window and the
    retry delay after a failure. Returns False if any issuance failed."""
    import pytz
    from collections import Counter

    relations = database.get_csr_relations(fqdns)
    if not relations:
        return True
    logger.info(f"Found {len(relations)} active client-held-key (CSR mode) relation(s)")

    per_fqdns = Counter(relation.fqdns for relation, _ in relations)
    for name, n in per_fqdns.items():
        if n > CSR_DUPLICATE_CERT_WARN_THRESHOLD:
            logger.warning(f"{name}: {n} clients hold their own key for this certificate - each needs its "
                           f"own certificate, and Let's Encrypt issues at most "
                           f"{CSR_DUPLICATE_CERT_WARN_THRESHOLD} per week for the same names")

    if not cert_home_dir:
        logger.error("cert_home_dir not found in server config - cannot issue CSR-mode certificates")
        return False

    now = datetime.datetime.now(pytz.UTC)
    dns_ok_cache = {}
    all_ok = True

    def _count(key):
        if counts is not None:
            counts['total'] += 1
            counts[key] += 1

    for relation, client in relations:
        label = f"client {client.client_id} ({relation.fqdns}, client-held key)"

        if not (explicit or force) and relation.cert_pem and not relation.csr_reissue_pending:
            shared = get_certificate(relation.fqdns)
            if shared is not None:
                state = refresh_renewal_state(
                    certificate_directory_path(cert_home_dir, shared.id, csr_home_suffix(client.id)),
                    relation.cert_pem, relation.fqdns, _renewal_state(relation, 'cert_'), now, label,
                    client_db_id=client.id)
                relation.cert_next_renewal_at = state['next_renewal_at']

        reason = "explicit request" if (explicit or force) else csr_relation_needs_issuance(relation, now)
        if reason is None:
            logger.info(f"{label}: certificate valid until {relation.cert_validity_end_date}, no renewal needed - "
                        f"{describe_next_renewal(relation.cert_validity_end_date, relation.cert_next_renewal_at)}")
            _count('not_due')
            continue

        last_attempt = _as_utc(relation.last_issuance_attempt_at)
        if (not explicit and relation.last_issuance_error and last_attempt is not None
                and now - last_attempt < CSR_RETRY_AFTER_FAILURE):
            logger.info(f"{label}: last attempt failed at {last_attempt}, retrying after "
                        f"{last_attempt + CSR_RETRY_AFTER_FAILURE}")
            _count('not_due')
            continue

        cert = get_or_create_placeholder_certificate(relation.fqdns)
        if cert is None:
            logger.error(f"{label}: could not create/reuse the certificate entry")
            all_ok = False
            _count('errors')
            continue
        if cert.acme_provider == MANUAL_ACME_PROVIDER:
            logger.warning(f"{label}: certificate is managed manually (acme_provider={MANUAL_ACME_PROVIDER}) - "
                           f"cannot issue from the client's CSR")
            _count('not_due')
            continue

        if check_dns:
            if relation.fqdns not in dns_ok_cache:
                dns_ok_cache[relation.fqdns] = check_dns_delegation(relation.fqdns)
            if not dns_ok_cache[relation.fqdns]:
                logger.warning(f"Skipping {label}: required DNS delegation is not (fully) in place")
                database.record_relation_issuance_failure(client.id, relation.fqdns,
                                                          "DNS delegation check failed")
                all_ok = False
                _count('errors')
                continue

        logger.info(f"{label}: issuing ({reason})")
        home_suffix = csr_home_suffix(client.id)
        # Always --force: the decision above is authoritative, and acme.sh's
        # own schedule for this home must not turn it into a RENEW_SKIP.
        success, error_message = request_new_certificate_from_csr(
            None, relation.fqdns, cert.id, relation.csr_pem,
            acme_provider=cert.acme_provider or default_provider, staging=staging,
            force_reissue=True, debug=debug, home_suffix=home_suffix, label=label)

        if not success:
            message = error_message or "acme.sh skipped or failed"
            logger.error(f"Failed to issue certificate for {label}: {message}")
            database.record_relation_issuance_failure(client.id, relation.fqdns, message)
            all_ok = False
            _count('errors')
            continue

        cert_dir = create_certificate_directory(cert_home_dir, cert.id, home_suffix)
        stored, message = _store_csr_relation_result(cert_dir, client.id, relation.fqdns,
                                                     relation.csr_key_fingerprint, staging, label)
        if not stored:
            database.record_relation_issuance_failure(client.id, relation.fqdns, message)
            all_ok = False
            _count('errors')
            continue
        _count('renewed')

    return all_ok


def _store_csr_relation_result(cert_dir, client_db_id, fqdns, csr_key_fingerprint, staging, label):
    """Read the certificate acme.sh wrote for a CSR-mode relation and store
    it on the relation. Returns (ok, error_message)."""
    from datetime import datetime as _dt
    import pytz

    cert_files = read_certificate_files(cert_dir)
    cert_content = cert_files['cert']
    if not cert_content:
        message = f"acme.sh reported success but wrote no certificate to {cert_dir}"
        logger.error(f"{label}: {message}")
        return False, message

    validity_end = extract_validity_end_date(cert_content)
    if validity_end is None:
        message = "could not determine the issued certificate's validity end date"
        logger.error(f"{label}: {message}")
        return False, message
    validity_end_dt = _dt.strptime(validity_end.split('+')[0], '%Y-%m-%d %H:%M:%S').replace(tzinfo=pytz.UTC)

    key_fingerprint = csr_utils.certificate_public_key_fingerprint(cert_content)
    if key_fingerprint != csr_key_fingerprint:
        message = (f"issued certificate's key ({key_fingerprint}) is not the CSR's key "
                   f"({csr_key_fingerprint}) - discarded")
        logger.error(f"{label}: {message}")
        return False, message

    detected_staging = certificate_looks_like_staging(cert_content)
    is_staging = staging if detected_staging is None else detected_staging

    if not database.store_relation_certificate(client_db_id, fqdns, cert_content, cert_files['intermediate'],
                                               validity_end_dt, key_fingerprint, is_staging=is_staging):
        message = "certificate not stored: the client's CSR changed during issuance, or the request is gone"
        logger.warning(f"{label}: {message}")
        return False, message

    # Keep the shared certificate row informative for listings when no
    # server-key certificate lives there (same rule as the ACME relay):
    # never overwrite a server-held key, never replace a production
    # certificate with a staging one.
    existing = get_certificate(fqdns)
    if existing is not None and not existing.private_key and not (
            is_staging and existing.public_key and not existing.is_staging):
        from .common.database import update_certificate
        update_certificate(fqdns=fqdns, public_key=cert_content, private_key=None,
                           intermediates=cert_files['intermediate'], validity_end_date=validity_end_dt,
                           is_staging=is_staging, key_fingerprint=key_fingerprint)

    record_issued_renewal_state(cert_dir, fqdns, label, client_db_id=client_db_id)
    logger.info(f"{label}: certificate stored, valid until {validity_end_dt}")
    return True, None


def cleanup_orphaned_issuance_dirs(cert_home_dir) -> None:
    """Remove CSR-issuance acme.sh homes nobody uses any more: cert-<id>-c<n>
    without a CSR-mode relation (request revoked, client deleted) and
    cert-<id>-acme-a<n> whose ACME account is gone. Each holds a full acme.sh
    account state, so leaving them would accumulate forever."""
    if not cert_home_dir or not os.path.isdir(cert_home_dir):
        return
    import re
    keep_csr = database.get_csr_relation_dir_keys()
    if keep_csr is None:
        return  # DB error - don't delete anything on incomplete information
    session = get_db_session()
    try:
        from sqlalchemy import text
        acme_accounts = {row[0] for row in session.execute(
            text("SELECT id FROM clients WHERE client_kind = 'acme'")).fetchall()}
    finally:
        session.close()

    pattern = re.compile(r'^cert-(\d+)-(c|acme-a)(\d+)$')
    for name in os.listdir(cert_home_dir):
        match = pattern.match(name)
        if not match:
            continue
        cert_id, kind, owner = int(match.group(1)), match.group(2), int(match.group(3))
        if kind == 'c' and (cert_id, owner) in keep_csr:
            continue
        if kind == 'acme-a' and owner in acme_accounts:
            continue
        path = os.path.join(cert_home_dir, name)
        try:
            shutil.rmtree(path)
            logger.info(f"Removed unused acme.sh directory {path}")
        except OSError as e:
            logger.warning(f"Could not remove unused acme.sh directory {path}: {e}")


def force_refresh_dns_token(cert_name=None, debug=False) -> bool:
    """Force acme.sh to re-run its DNS-01 challenge for an already-issued
    certificate (or all of them, if cert_name is omitted), independent of
    whether it's actually due for renewal.

    This exists so a freshly rotated DNS provider token (PDNS_Token) gets
    pushed into that certificate's acme.sh state right away: acme.sh's DNS
    hooks re-save whatever token is currently in the environment every time
    they actually run, but they only run during a real challenge cycle. On
    the normal schedule that only happens close to expiry, so a rotated
    token would otherwise sit unused - and unsaved - in every other
    certificate's acme.sh directory until its own natural renewal, possibly
    weeks or months later.

    Note this consumes a real certificate issuance against the CA for every
    domain touched (that's what --force guarantees will happen), so this is
    meant to be run deliberately after a token rotation, not on a schedule.

    Returns True if every touched certificate was successfully refreshed,
    False if anything failed or nothing matched - main() uses this to set
    the script's exit code.
    """
    init_database()

    session = get_db_session()
    from sqlalchemy import text
    try:
        if cert_name:
            query = text("SELECT fqdns, acme_provider, is_staging FROM certificates WHERE fqdns = :fqdns")
            result = session.execute(query, {'fqdns': cert_name})
        else:
            query = text("SELECT fqdns, acme_provider, is_staging FROM certificates WHERE acme_provider != :manual")
            result = session.execute(query, {'manual': MANUAL_ACME_PROVIDER})
        certs = [(row.fqdns, row.acme_provider, bool(row.is_staging)) for row in result.fetchall()]
    finally:
        session.close()

    if cert_name:
        skipped_manual = [c for c in certs if c[1] == MANUAL_ACME_PROVIDER]
        certs = [c for c in certs if c[1] != MANUAL_ACME_PROVIDER]
        for fqdns, _, _ in skipped_manual:
            logger.info(f"Skipping {fqdns}: managed manually (acme_provider={MANUAL_ACME_PROVIDER})")

    if not certs:
        logger.warning(f"No matching certificate(s) found to refresh"
                        + (f" for {cert_name}" if cert_name else ""))
        return False

    config = load_server_config()
    cert_home_dir = config.get('cert_home_dir')
    if not cert_home_dir:
        logger.error("cert_home_dir not found in server config")
        return False

    logger.info(f"Forcing DNS token refresh for {len(certs)} certificate(s)")

    all_ok = True
    for fqdns, acme_provider, is_staging in certs:
        # create_certificate_entry() returns the existing row's ID without
        # modifying it when the fqdns is already present, which it is here
        cert_id = create_certificate_entry(fqdns)
        if cert_id is None:
            logger.error(f"Could not resolve certificate ID for {fqdns}, skipping")
            all_ok = False
            continue

        # CSR-mode clients each have their own acme.sh home - refresh those
        # by reissuing from their CSRs.
        if database.get_csr_relations(fqdns):
            default_provider = config.get('default_acme_provider', DEFAULT_ACME_PROVIDER)
            if not process_csr_relations(cert_home_dir, default_provider, is_staging, True, debug=debug,
                                         fqdns=fqdns, explicit=True):
                all_ok = False
            if not _has_active_server_key_relation(fqdns):
                continue

        logger.info(f"Forcing DNS token refresh for {fqdns}")
        success = request_new_certificate(None, fqdns, cert_id, acme_provider=acme_provider,
                                           staging=is_staging, force_reissue=True, debug=debug)
        if success:
            cert_dir = create_certificate_directory(cert_home_dir, cert_id)
            if update_database_with_certificate(cert_dir, fqdns, is_staging=is_staging, force=True):
                logger.info(f"Successfully refreshed DNS token / reissued certificate for {fqdns}")
            else:
                logger.error(f"acme.sh reported success for {fqdns}, but no certificate file was found - "
                             f"treating as a failure")
                all_ok = False
        else:
            logger.error(f"Failed to force DNS token refresh for {fqdns}")
            all_ok = False

    return all_ok

def update_database_with_certificate(cert_dir: str, fqdns: str, is_staging: bool = False, force: bool = False) -> bool:
    """Update the database with certificate data after acme.sh execution.

    Returns True only if an actual certificate file was found in cert_dir
    and its data was saved to the database. acme.sh exiting 0 doesn't by
    itself guarantee a certificate file was actually written, so checking
    for the file on disk is the real confirmation that something was
    genuinely issued - not just that the acme.sh process claimed success.

    A staging certificate never overwrites a valid, non-expired production
    certificate already in the DB, unless force=True. A production
    certificate always overwrites an existing staging one - no guard needed
    for that direction.

    The is_staging value actually recorded is verified against the
    certificate's own issuer field where possible (see
    certificate_looks_like_staging()), rather than blindly trusting the
    is_staging argument - acme.sh can leave an old certificate's files
    untouched (RENEW_SKIP) even when a different staging/production request
    was made for that domain, which would otherwise silently mislabel a
    still-staging certificate as production (or vice versa).
    """
    try:
        # Convert validity_end_date string to datetime object for proper database storage
        # (imported early since the staging/production overwrite guard below needs it too)
        from datetime import datetime
        import pytz

        # Read certificate files
        cert_files = read_certificate_files(cert_dir)

        # Confirm a real certificate file actually exists before writing anything
        # to the database - without this check, an acme.sh run that exits 0 but
        # somehow didn't produce a certificate (wrong path, unusual version
        # behavior, etc.) would silently overwrite the DB row with empty data
        # while still logging "success".
        cert_content = cert_files['cert']
        if not cert_content:
            logger.error(
                f"No certificate file found in {cert_dir} for {fqdns} - acme.sh did not actually "
                f"produce one, even though it reported success"
            )
            return False

        detected_staging = certificate_looks_like_staging(cert_content)
        if detected_staging is not None and detected_staging != is_staging:
            logger.warning(
                f"Certificate content for {fqdns} looks like a "
                f"{'staging' if detected_staging else 'production'} certificate, but this update was "
                f"requested as {'staging' if is_staging else 'production'} - recording it as "
                f"{'staging' if detected_staging else 'production'} to match what's actually stored "
                f"(likely acme.sh declined to issue a new certificate for this request)"
            )
            is_staging = detected_staging

        if is_staging and not force:
            existing_cert = get_certificate(fqdns)
            if existing_cert and not existing_cert.is_staging and existing_cert.public_key:
                existing_end = existing_cert.validity_end_date
                if existing_end and existing_end.replace(tzinfo=None) > datetime.now(pytz.UTC).replace(tzinfo=None):
                    logger.warning(
                        f"Refusing to overwrite valid production certificate for {fqdns} with a "
                        f"staging certificate (use --force to override)"
                    )
                    return False

        validity_end_date = extract_validity_end_date(cert_content)

        if validity_end_date is None:
            # A real certificate was received (cert_content is non-empty, checked
            # above) but its validity end date couldn't be determined - treat this
            # the same as "no certificate file found" rather than silently
            # recording a fake placeholder date (see extract_validity_end_date()'s
            # docstring/fixed-issues.md: this previously left a genuinely-issued
            # certificate stuck showing a hardcoded 2020-01-01 "Valid to" forever).
            logger.error(f"Could not determine validity end date for {fqdns} - not saving this certificate data")
            return False

        # Import database functions for update
        from .common.database import update_certificate
        from .common.db_crypto import encrypt_for_storage

        # Parse the datetime string to create a proper datetime object
        # Remove timezone for parsing
        if '+' in validity_end_date:
            date_part = validity_end_date.split('+')[0]
        else:
            date_part = validity_end_date
        validity_end_date = datetime.strptime(date_part, '%Y-%m-%d %H:%M:%S').replace(tzinfo=pytz.UTC)

        # Encrypt the private key before it ever touches the database. Any failure here
        # (e.g. missing DB encryption public key) propagates to the except block below,
        # so a plaintext key is never stored.
        encrypted_private_key = encrypt_for_storage(cert_files['key'])

        # Update the certificate in database
        success = update_certificate(
            fqdns=fqdns,
            public_key=cert_files['cert'],
            private_key=encrypted_private_key,
            intermediates=cert_files['intermediate'],
            validity_end_date=validity_end_date,
            is_staging=is_staging
        )

        if success:
            logger.info(f"Successfully updated database with certificate data for {fqdns}")
        else:
            logger.error(f"Failed to update database with certificate data for {fqdns}")
        return success

    except Exception as e:
        logger.error(f"Error updating database with certificate data: {e}")
        return False

def update_database_with_certificate_from_csr(cert_dir: str, fqdns: str, order_id: int,
                                               csr_key_fingerprint: str, is_staging: bool = False) -> bool:
    """CSR-relay counterpart to update_database_with_certificate()
    (ACME_SERVER_DESIGN.md §6.2). Never calls encrypt_for_storage()/never
    sets Certificate.private_key - a CSR-relay certificate legitimately has
    no private key on this server, the downstream ACME client's own key
    never left its own machine.

    Persists success via the atomic conditional database.mark_acme_order_valid()
    FIRST, and only proceeds with the AcmeCertificate insert/Certificate
    update/lock release if that returns True - a blind, unconditional write
    here would be a real race (see §4.3.1): between this order being
    selected for issuance and acme.sh actually finishing, the order could
    have already expired and been cleaned up (its lock released and
    re-acquired by a different, newer order for the same fqdns), in which
    case this freshly-issued certificate must be discarded, not attached to
    a dead order or used to overwrite a different, currently-live order's
    Certificate row.
    """
    try:
        cert_files = read_certificate_files(cert_dir)
        cert_content = cert_files['cert']
        if not cert_content:
            logger.error(
                f"No certificate file found in {cert_dir} for ACME order {order_id} ({fqdns}) - "
                f"acme.sh did not actually produce one, even though it reported success"
            )
            return False

        validity_end_date = extract_validity_end_date(cert_content)
        if validity_end_date is None:
            logger.error(
                f"Could not determine validity end date for ACME order {order_id} ({fqdns}) - "
                f"not saving this certificate data"
            )
            return False

        from datetime import datetime
        import pytz
        if '+' in validity_end_date:
            date_part = validity_end_date.split('+')[0]
        else:
            date_part = validity_end_date
        validity_end_date_dt = datetime.strptime(date_part, '%Y-%m-%d %H:%M:%S').replace(tzinfo=pytz.UTC)

        key_fingerprint = csr_utils.certificate_public_key_fingerprint(cert_content)
        if csr_key_fingerprint and key_fingerprint != csr_key_fingerprint:
            logger.error(
                f"ACME order {order_id} ({fqdns}): the issued certificate's key ({key_fingerprint}) is not "
                f"the CSR's key ({csr_key_fingerprint}) - discarding it"
            )
            max_attempts = load_server_config().get('acme_max_issuance_attempts',
                                                     ACME_DEFAULT_MAX_ISSUANCE_ATTEMPTS)
            database.record_acme_order_failure(
                order_id, "issued certificate does not match the CSR's key", max_attempts,
                ACME_BASE_RETRY_SECONDS, ACME_MAX_RETRY_SECONDS)
            return False

        if not database.mark_acme_order_valid(order_id):
            logger.warning(
                f"ACME order {order_id} ({fqdns}) was no longer 'processing' by the time its certificate "
                f"arrived - discarding this issuance rather than attaching it to a dead order or "
                f"overwriting a different, currently-live order's certificate"
            )
            return False

        # An fqdns can now be managed independently by both the traditional
        # protocol and ACME at once (see ACME_SERVER_DESIGN.md's "coexistence"
        # note) - this ACME order's own delivery never depends on the shared
        # `certificates` row (handle_certificate_download() serves from this
        # order's own immutable AcmeCertificate row, inserted below
        # regardless). If that shared row's private_key is already populated,
        # it means the traditional protocol (or a manual crtmanager import)
        # actively depends on exactly what's there now for its own clients -
        # skip overwriting it, rather than silently clobbering someone else's
        # certificate/key with this ACME order's key-less result.
        existing_cert = database.get_certificate(fqdns)
        if existing_cert and existing_cert.private_key:
            logger.info(
                f"ACME order {order_id} ({fqdns}): leaving the shared certificate row untouched - "
                f"it's actively managed by the traditional protocol (or a manual import); this ACME "
                f"order's own certificate is unaffected and still served from its own record")
        else:
            from .common.database import update_certificate
            update_certificate(
                fqdns=fqdns,
                public_key=cert_content,
                private_key=None,
                intermediates=cert_files['intermediate'],
                validity_end_date=validity_end_date_dt,
                is_staging=is_staging,
                key_fingerprint=key_fingerprint,
            )
        database.insert_acme_certificate(
            order_id, cert_content, cert_files['intermediate'], key_fingerprint, validity_end_date_dt)
        database.release_acme_processing_lock(fqdns, order_id)

        logger.info(f"Successfully updated database with ACME-issued certificate for order {order_id} ({fqdns})")
        return True

    except Exception as e:
        logger.error(f"Error updating database with ACME certificate data for order {order_id}: {e}")
        return False

def get_or_create_placeholder_certificate(fqdns: str):
    """Wraps create_certificate_entry() (already IntegrityError-safe against
    two orders racing to create the same brand-new fqdns, see
    common/database.py) to return the full Certificate row rather than just
    its id - the ACME issuance pass needs .acme_provider too."""
    cert_id = create_certificate_entry(fqdns)
    if cert_id is None:
        return None
    return get_certificate(fqdns)

def run_acme_cleanup_pass(config: dict) -> None:
    """Periodic ACME cleanup (ACME_SERVER_DESIGN.md §8.5), piggybacked on
    crtrequest.py's existing cron invocation rather than needing a separate
    scheduled job: expire stale orders/locks, delete never-confirmed
    abandoned ACME accounts, and prune old nonces. Called once per
    process_certificates() batch run, guarded by acme_enabled so a
    non-ACME deployment pays nothing extra."""
    expired = database.expire_stale_acme_orders_and_locks()
    if expired:
        logger.info(f"ACME cleanup: expired {expired} stale order(s)")

    retention_days = config.get('acme_unconfirmed_account_retention_days',
                                 ACME_DEFAULT_UNCONFIRMED_ACCOUNT_RETENTION_DAYS)
    deleted = database.delete_unconfirmed_stale_acme_accounts(retention_days)
    if deleted:
        logger.info(f"ACME cleanup: deleted {deleted} stale unconfirmed ACME account(s)")

    nonce_ttl = config.get('acme_nonce_ttl_seconds', ACME_DEFAULT_NONCE_TTL_SECONDS)
    database.prune_expired_acme_nonces(nonce_ttl)

def extract_validity_end_date(cert_content: str) -> Optional[str]:
    """Extract validity end date from certificate content, or None if it
    couldn't be determined (openssl missing/failed, or its output wasn't in
    the expected format) - callers must treat None as a hard failure, not
    silently record a made-up date (see issue.md/fixed-issues.md: a
    genuinely-issued certificate was previously stuck showing a hardcoded
    placeholder "Valid to" date forever whenever this failed)."""
    try:
        import subprocess
        # Extract certificate validity end date using openssl
        cmd = ['openssl', 'x509', '-in', '/dev/stdin', '-noout', '-enddate']
        result = subprocess.run(cmd, input=cert_content, text=True, capture_output=True, check=True)
        # Parse the output - format is "notAfter=Jun 26 15:50:22 2026 GMT"
        end_date_line = result.stdout.strip()
        if end_date_line.startswith('notAfter='):
            end_date_str = end_date_line[9:].strip()  # Remove "notAfter=" prefix
            # Convert to standard format with timezone
            # We need to convert to UTC timezone format
            from datetime import datetime
            # Parse the date string
            parsed_date = datetime.strptime(end_date_str, '%b %d %H:%M:%S %Y %Z')
            # Convert to UTC timezone-aware datetime
            import pytz
            utc_tz = pytz.UTC
            parsed_date = parsed_date.replace(tzinfo=utc_tz)
            # Format to match what's expected in database (YYYY-MM-DD HH:MM:SS+0000)
            formatted_date = parsed_date.strftime('%Y-%m-%d %H:%M:%S%z')
            return formatted_date
        logger.error(f"Could not extract validity end date: unexpected openssl output: {end_date_line!r}")
        return None
    except Exception as e:
        logger.error(f"Error extracting validity end date: {e}")
        return None

# Substrings known to appear in the issuer field of a CA's staging/test
# certificates but never its production ones - e.g. Let's Encrypt's staging
# issuer is literally "(STAGING) Let's Encrypt" / "(STAGING) Artificial
# Apricot R3", vs. production's plain "Let's Encrypt" / "R3". Extend this if
# other providers in ACME_PROVIDERS turn out to need their own marker.
_STAGING_ISSUER_MARKERS = ('staging', 'fake', 'pebble')

def certificate_looks_like_staging(cert_content: str) -> Optional[bool]:
    """Best-effort check of whether a PEM certificate was actually issued by
    a known CA's staging/test environment, by inspecting its issuer field.

    This exists so the database's is_staging flag reflects what a
    certificate actually is, not just what was requested: acme.sh can leave
    an old certificate's files untouched (RENEW_SKIP) even when a different
    staging/production request was made for that domain, which would
    otherwise silently mislabel a still-staging certificate as production
    (or vice versa) just because that's what the caller asked for.

    Returns True if the issuer matches a known staging marker, False if the
    issuer was successfully read and matches no known marker (i.e. assumed
    production - real CAs don't hide their identity, unlike staging/test
    environments which conventionally announce themselves precisely so they
    can't be mistaken for a trusted production cert), or None only if the
    certificate's issuer couldn't be read at all - callers should fall back
    to trusting the requested staging flag in that case.
    """
    if not cert_content:
        return None
    try:
        result = subprocess.run(
            ['openssl', 'x509', '-in', '/dev/stdin', '-noout', '-issuer'],
            input=cert_content, text=True, capture_output=True, check=True)
        issuer = result.stdout.strip().lower()
    except Exception as e:
        logger.warning(f"Could not inspect certificate issuer to verify staging status: {e}")
        return None

    if any(marker in issuer for marker in _STAGING_ISSUER_MARKERS):
        return True
    return False

def load_server_config(config_file_path=None):
    """Load server configuration from JSON file"""
    try:
        # If config_file_path is provided, use it, otherwise default to the old behavior
        if config_file_path:
            config_file = config_file_path
        else:
            config_file = '/etc/sslcrtsrv/server_config.json'
        with open(config_file, 'r') as f:
            import json
            return json.load(f)
    except Exception as e:
        logger.error(f"Error loading server configuration: {e}")
        return {}

def load_crtrequest_config(config_file_path=None):
    """Load DNS provider / ACME challenge configuration from JSON file"""
    config_file = config_file_path or os.path.join(BASE_CONFIG_DIR, 'crtrequest_config.json')
    try:
        with open(config_file, 'r') as f:
            return json.load(f)
    except Exception as e:
        logger.error(
            f"Error loading certificate request configuration from {config_file}: {e}. "
            f"Copy src/crtrequest_config.json.dist to {config_file} and fill in your DNS provider values."
        )
        return {}

def parse_arguments():
    """Parse command line arguments"""
    # allow_abbrev=False: argparse's default prefix-matching would otherwise
    # let the old, now-removed --check-dns flag silently resolve to
    # --check-dns-only (the only remaining option starting with that
    # prefix) - a pure diagnostic that never calls acme.sh at all. Anyone
    # with --check-dns baked into an existing script/cron job would
    # otherwise have every renewal silently stop happening, with no error.
    parser = argparse.ArgumentParser(description='Certificate Request and Renewal Script', allow_abbrev=False)
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    parser.add_argument('--config', default='/etc/sslcrtsrv/server_config.json',
                       help='Configuration file path (default: /etc/sslcrtsrv/server_config.json)')
    parser.add_argument('--cert-name', help='Specific certificate name to process')
    parser.add_argument('--force-dns-refresh', action='store_true',
                       help='Force acme.sh to re-run its DNS-01 challenge for --cert-name '
                            '(or every issued certificate, if --cert-name is omitted), so a '
                            'freshly rotated DNS provider token gets pushed into acme.sh\'s '
                            'saved state immediately instead of waiting for each certificate\'s '
                            'own next renewal. Consumes a real certificate issuance per domain touched.')
    parser.add_argument('--staging', action='store_true',
                       help="Request certificate(s) from the ACME provider's staging/test server "
                            "instead of its live one. A staging certificate never overwrites a "
                            "valid production certificate already stored, unless --force is given.")
    parser.add_argument('--force', action='store_true',
                       help='Allow a --staging certificate to overwrite an existing valid production '
                            'certificate. Not needed the other way around - a production certificate '
                            'always replaces a staging one.')
    parser.add_argument('--debug-acme', action='store_true',
                       help="Add acme.sh's own --debug flag to every acme.sh invocation, for "
                            "troubleshooting issuance/DNS-hook failures.")
    parser.add_argument('--no-check-dns', action='store_true',
                       help="Skip the DNS delegation check that runs by default before calling acme.sh "
                            "for a certificate. Normally, before calling acme.sh, each of a certificate's "
                            "domains is checked for the CNAME entry(ies) delegating its ACME DNS-01 "
                            "challenge to CHALLENGE_ALIAS (see README's 'Requesting certificates via "
                            "crtrequest.py and acme.sh' section); a certificate missing one is skipped "
                            "with a warning instead of calling acme.sh, and the script moves on to the "
                            "next certificate. This flag disables that check entirely (e.g. if 'dig' "
                            "isn't installed, or the extra DNS lookups per certificate aren't wanted).")
    parser.add_argument('--check-dns-only', action='store_true',
                       help="Only check DNS delegation (the same check that gates acme.sh calls by "
                            "default - see --no-check-dns) for --cert-name, or every certificate this "
                            "server currently tracks if --cert-name is omitted, and report the results. "
                            "Never calls acme.sh and never touches the database, regardless of what it "
                            "finds - unlike the default behavior, this doesn't also attempt issuance/"
                            "renewal. Useful to confirm DNS is ready before approving a new request or "
                            "relying on the next scheduled renewal run. Requires 'dig' (dnsutils/bind9-dnsutils).")
    parser.add_argument('--notify', action='store_true',
                       help="Also send an admin notification (see common/notify_utils.py, "
                            "docs/Manual.MD Section 10) if this run finishes with one or more "
                            "failures - routed via server_config.json's 'error' event, same "
                            "as the server process's own operational-error notifications. Off "
                            "by default: a normal interactive/admintui-triggered run already "
                            "shows errors directly (console output or the live progress modal) "
                            "- this is meant for unattended runs (e.g. cron) where nobody's "
                            "watching the console.")
    parser.add_argument('--verbose', '-v', action='store_true',
                       help="Show full step-by-step progress on the console, not just errors. "
                            "By default the console only prints error lines - crtrequest.log "
                            "(and syslog, if configured) always get full detail regardless of "
                            "this flag.")
    parser.add_argument('--summary', action='store_true',
                       help="Print a short summary at the end of a normal issue/renew run - total "
                            "certificates considered, how many were renewed/issued, how many weren't "
                            "due yet, and how many errored. Always printed regardless of --verbose. "
                            "Has no effect with --check-dns-only or --force-dns-refresh.")
    return parser.parse_args()

def main():
    """Main entry point"""
    args = parse_arguments()
    privilege_warning = _drop_privileges_if_root()

    # Loaded here (not just inside the try block below) so logging can be
    # set up from it before anything else runs - a failure still logs via
    # logger.error() inside load_server_config() itself and returns {}
    # rather than raising, in which case setup_tool_logging() just falls
    # back to every default (console + DEFAULT_LOG_DIR, no syslog); that
    # one error message itself is the sole edge case without a configured
    # handler to go through yet (Python's own built-in last-resort stderr
    # handler still surfaces it either way).
    # Note: We pass the config_file_path to load_server_config directly
    config = load_server_config(args.config)

    from .common.logging_utils import setup_tool_logging
    setup_tool_logging(config, "crtrequest",
                       console_level=logging.INFO if args.verbose else logging.ERROR)
    if privilege_warning:
        logger.warning(privilege_warning)

    # Attached only for --notify runs, so a summary of everything that went
    # wrong can be sent in one admin notification at the end - see
    # _ErrorCollectingHandler's docstring. A normal interactive/admintui run
    # (--notify not given) behaves exactly as before: console/log output
    # only, no notification attempted at all.
    error_handler = _ErrorCollectingHandler() if args.notify else None
    if error_handler:
        logger.addHandler(error_handler)

    success = False
    unhandled_error = None
    lock_file = None
    skipped = False
    try:
        # Apply data_dir/database backend config first (see
        # common/database.py's configure_database()) - every init_database()
        # call for the rest of this process picks this up, even the ones
        # below that reload server_config.json themselves. Without this,
        # this script silently operated against the default sqlite database
        # regardless of a configured mysql/postgresql backend - see
        # fixed-issues.md.
        configure_database(config)

        logger.info("Starting certificate request/renewal script")
        # --check-dns-only only reads, so it never waits for (or blocks) a pass.
        # A batch pass that finds another pass running just skips - the running
        # one already covers the work; a targeted run (admintui's "Issue now",
        # --force-dns-refresh) waits for it instead.
        proceed = True
        if not args.check_dns_only:
            targeted = bool(args.cert_name) or args.force_dns_refresh
            lock_file = _acquire_run_lock(CRTREQUEST_LOCK_WAIT_SECONDS if targeted else 0)
            if lock_file is None:
                proceed = False
                if targeted:
                    logger.error(f"Another crtrequest.py pass is still running after "
                                 f"{CRTREQUEST_LOCK_WAIT_SECONDS // 60} minutes - try again later.")
                else:
                    skipped = True
                    success = True
                    logger.info("Another crtrequest.py pass is already running - skipping this run.")
                    if args.summary:
                        print("Summary: skipped - another pass is running")

        if not proceed:
            pass
        elif args.check_dns_only:
            success = check_dns_for_certificates(args.cert_name)
        elif args.force_dns_refresh:
            success = force_refresh_dns_token(args.cert_name, debug=args.debug_acme)
        else:
            counts = {'total': 0, 'renewed': 0, 'not_due': 0, 'errors': 0} if args.summary else None
            success = process_certificates(args.cert_name, staging=args.staging, force=args.force,
                                            debug=args.debug_acme, check_dns=not args.no_check_dns,
                                            counts=counts)
            if counts is not None:
                # Printed directly, not via logger - this is the requested
                # payload of --summary, so it must always be visible
                # regardless of --verbose's console-quieting default.
                print(f"Summary: {counts['total']} total, {counts['renewed']} renewed, "
                      f"{counts['not_due']} not due yet, {counts['errors']} error(s)")

        if skipped:
            pass
        elif success:
            logger.info("Script completed successfully")
        else:
            # process_certificates()/force_refresh_dns_token() log the specific
            # failure themselves - this just makes sure that failure actually
            # surfaces as a nonzero exit code instead of being silently
            # reported as success just because no exception was raised.
            logger.error("Script completed with one or more failures")
    except Exception as e:
        unhandled_error = str(e)
        logger.error(f"Script failed with error: {e}")
        success = False
    finally:
        if lock_file is not None:
            _release_run_lock(lock_file)
        if error_handler:
            logger.removeHandler(error_handler)

    if args.notify and not success:
        from .common.notify_utils import notify_error
        body_lines = ["crtrequest.py finished with one or more failures.", ""]
        if unhandled_error:
            body_lines.append(f"Unhandled error: {unhandled_error}")
            body_lines.append("")
        error_lines = error_handler.records if error_handler else []
        if error_lines:
            body_lines.append("Errors logged during this run:")
            body_lines.extend(f"  - {line}" for line in error_lines)
        notify_error(config, "crtrequest_failures",
                     "[sslcrtsrv] Certificate request/renewal run failed",
                     "\n".join(body_lines) + "\n")

    if not success:
        sys.exit(1)

if __name__ == "__main__":
    main()