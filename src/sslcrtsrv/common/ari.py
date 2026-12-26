"""ACME Renewal Information (ARI, RFC 9773) helpers for crtrequest.py.

crtrequest.py renews a certificate when acme.sh itself would:
- acme.sh stores its next renewal time (ARI-based when the CA offers ARI)
  as Le_NextRenewTime in the domain conf of each --home directory -
  read_acme_renewal_state() reads it;
- acme.sh's own cron re-fetches the CA's suggested window on every check
  and re-picks a time when the stored one lies outside it - crtrequest.py
  does the same with fetch_renewal_info() and pick_renewal_time(), because
  it calls `acme.sh --issue`, which skips that re-check.

Server-only (stdlib urllib + cryptography, no new dependencies). Every
datetime returned here is timezone-aware UTC.
"""
import base64
import datetime
import email.utils
import json
import logging
import os
import random
import urllib.error
import urllib.request
from typing import Dict, Optional, Tuple

from cryptography import x509

logger = logging.getLogger(__name__)

USER_AGENT = "sslcrtsrv-crtrequest (ARI)"
DEFAULT_TIMEOUT = 15

# Per-run cache: ACME directory URL -> renewalInfo URL (None = CA has no ARI).
_renewal_info_urls: Dict[str, Optional[str]] = {}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _serial_der_bytes(serial: int) -> bytes:
    """Content bytes of the DER INTEGER encoding of a (positive) serial
    number - minimal two's complement, so a leading 0x00 when the high bit
    is set."""
    length = max(1, (serial.bit_length() + 8) // 8)
    return serial.to_bytes(length, "big")


def cert_id_from_parts(key_identifier: bytes, serial: int) -> str:
    """RFC 9773 section 4.1 CertID: base64url(AKI keyIdentifier) "."
    base64url(DER serial), both unpadded."""
    return f"{_b64url(key_identifier)}.{_b64url(_serial_der_bytes(serial))}"


def ari_cert_id(cert_pem: str) -> Optional[str]:
    """CertID of a PEM certificate, or None if it can't be parsed or has no
    Authority Key Identifier."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode() if isinstance(cert_pem, str) else cert_pem)
        aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    except (ValueError, x509.ExtensionNotFound, TypeError):
        return None
    if not aki.key_identifier:
        return None
    return cert_id_from_parts(aki.key_identifier, cert.serial_number)


def _parse_time(value: str) -> datetime.datetime:
    """RFC 3339 timestamp (as ARI sends it, possibly with fractional
    seconds and 'Z') -> aware UTC datetime."""
    value = value.strip()
    if value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    if "." in value:
        head, _, rest = value.partition(".")
        digits = len(rest) - len(rest.lstrip("0123456789"))
        value = head + rest[digits:]
    parsed = datetime.datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def _parse_retry_after(value: Optional[str], now: datetime.datetime) -> Optional[int]:
    """Retry-After as seconds: either delay-seconds or an HTTP-date."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return int(value)
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=datetime.timezone.utc)
    return max(0, int((when - now).total_seconds()))


def _get_json(url: str, timeout: float):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8")), response.headers


def _renewal_info_url(directory_url: str, timeout: float) -> Optional[str]:
    if directory_url not in _renewal_info_urls:
        directory, _ = _get_json(directory_url, timeout)
        url = directory.get("renewalInfo") if isinstance(directory, dict) else None
        _renewal_info_urls[directory_url] = url or None
    return _renewal_info_urls[directory_url]


def fetch_renewal_info(directory_url: str, cert_pem: str, timeout: float = DEFAULT_TIMEOUT,
                       now: Optional[datetime.datetime] = None
                       ) -> Optional[Tuple[datetime.datetime, datetime.datetime, Optional[int]]]:
    """Ask the CA for a certificate's suggested renewal window.

    Returns (window_start, window_end, retry_after_seconds or None), or None
    if the CA offers no ARI, the certificate has no CertID, or anything
    fails (logged at info level). Never raises."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if not directory_url or not directory_url.startswith(("https://", "http://")):
        return None
    cert_id = ari_cert_id(cert_pem)
    if cert_id is None:
        logger.info("ARI: certificate has no Authority Key Identifier, cannot build a CertID")
        return None
    try:
        base = _renewal_info_url(directory_url, timeout)
        if not base:
            logger.info(f"ARI: {directory_url} offers no renewalInfo endpoint")
            return None
        info, headers = _get_json(f"{base.rstrip('/')}/{cert_id}", timeout)
        window = info["suggestedWindow"]
        start, end = _parse_time(window["start"]), _parse_time(window["end"])
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as e:
        logger.info(f"ARI: fetching the renewal window from {directory_url} failed: {e}")
        return None
    if end <= start:
        logger.info(f"ARI: ignoring an invalid window {start} - {end}")
        return None
    return start, end, _parse_retry_after(headers.get("Retry-After"), now)


def pick_renewal_time(start: datetime.datetime, end: datetime.datetime,
                      current: Optional[datetime.datetime]) -> datetime.datetime:
    """The renewal time to use for a window: `current` if it already lies
    inside [start, end], otherwise a uniformly random time inside the window
    - the same rule acme.sh's renew() applies."""
    if current is not None and start <= current <= end:
        return current
    offset = random.uniform(0, (end - start).total_seconds())
    return start + datetime.timedelta(seconds=offset)


def _read_conf(path: str) -> Dict[str, str]:
    values = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            values[key.strip()] = value
    return values


def _epoch(value: Optional[str]) -> Optional[datetime.datetime]:
    try:
        return datetime.datetime.fromtimestamp(int(value), datetime.timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def read_acme_renewal_state(cert_dir: str) -> Optional[dict]:
    """acme.sh's saved renewal state for the certificate in one --home
    directory: {'next_renewal_at': aware datetime or None,
    'directory_url': Le_API or None}, or None if no domain conf exists.

    The domain conf lives in <home>/<domain>[_ecc]/<domain>.conf; every
    subdirectory is checked (no main-domain guessing - RSA, _ecc and
    wildcard names all work), and if several exist the one with the newest
    Le_CertCreateTime wins."""
    try:
        entries = os.listdir(cert_dir)
    except OSError:
        return None
    best = None
    best_created = -1
    for entry in entries:
        if entry == "ca":
            continue
        name = entry[:-4] if entry.endswith("_ecc") else entry
        path = os.path.join(cert_dir, entry, f"{name}.conf")
        if not os.path.isfile(path):
            continue
        try:
            conf = _read_conf(path)
        except OSError:
            continue
        if "Le_NextRenewTime" not in conf and "Le_API" not in conf:
            continue
        try:
            created = int(conf.get("Le_CertCreateTime") or 0)
        except ValueError:
            created = 0
        if created > best_created:
            best_created = created
            best = conf
    if best is None:
        return None
    return {
        "next_renewal_at": _epoch(best.get("Le_NextRenewTime")),
        "directory_url": best.get("Le_API") or None,
    }


# CertID as it appears in a renewalInfo URL / newOrder `replaces`:
# base64url(keyIdentifier) "." base64url(serial), unpadded.
CERT_ID_PATTERN = r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"


def default_renewal_window(cert_pem: str) -> Optional[Tuple[datetime.datetime, datetime.datetime]]:
    """A renewal window for a certificate with no CA-suggested one: from two
    thirds to three quarters of its lifetime (Let's Encrypt suggests about
    two thirds). None if the certificate can't be parsed."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode() if isinstance(cert_pem, str) else cert_pem)
    except (ValueError, TypeError):
        return None
    not_before = cert.not_valid_before_utc
    lifetime = cert.not_valid_after_utc - not_before
    return not_before + lifetime * 2 / 3, not_before + lifetime * 3 / 4
