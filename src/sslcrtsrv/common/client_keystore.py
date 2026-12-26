"""Client-side key store for client-held-key mode ("CSR mode").

In CSR mode the client generates the certificate's private key itself, sends
the server only a CSR, and receives only the certificate and chain back. The
keys live here and nowhere else.

Layout: <key dir>/<key name>/<fingerprint>.key (dir 0700, files 0600), where
<key dir> is client_config.json's "csr_key_dir", defaulting to a "keys"
directory next to client_config.json (already owner-only, since it holds the
client's own identity key). Storing keys by public-key fingerprint lets the
old and the new key of a rekey coexist without extra state: retrieve picks
whichever local key matches the certificate it received.

Key names group certificates sharing one key. "default" is the shared client
key every CSR-mode certificate uses unless another name is chosen, so a
client can use one key for everything, one per certificate, or groups.

Key lifetime: every key has a lifetime in months (csr_defaults.
key_lifetime_months, default 12, 1-36). Once it has passed, the client
creates a new key of the same name, type and lifetime (rotate_expired_keys())
and sends new CSRs that the server uses at the certificate's next scheduled
renewal - no extra issuance. csr_fp records which key the server's stored CSR
belongs to, so a CSR that could not be sent is sent again later.

Bookkeeping in client_config.json:
  csr_defaults:     {"key_type": "ec-256", "key_lifetime_months": 12, "subject": {"O": ..., "C": ...}}
  csr_keys:         {name: {"key_type": ..., "current": <fingerprint>,
                            "created_at": <ISO UTC>, "lifetime_months": N}}
  csr_certificates: {fqdns: {"key_name": name, "active_fp": <fingerprint or null>,
                             "csr_fp": <fingerprint of the CSR the server has>}}
"""
import calendar
import os
import re
from datetime import datetime, timezone

from .csr_utils import (
    DEFAULT_KEY_TYPE, KEY_TYPES, build_csr, generate_private_key, load_private_key_pem,
    private_key_fingerprint, private_key_to_pem, public_key_fingerprint,
)
from .system_utils import ensure_secure_dir, write_secure_json, write_secure_text

DEFAULT_KEY_NAME = "default"
DEFAULT_KEY_LIFETIME_MONTHS = 12
MIN_KEY_LIFETIME_MONTHS = 1
MAX_KEY_LIFETIME_MONTHS = 36
_KEY_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')


class KeyStoreError(Exception):
    pass


def validate_key_name(name: str) -> str:
    if not name or not _KEY_NAME_RE.match(name):
        raise KeyStoreError(f"invalid key name '{name}' - use letters, digits, '.', '_' or '-' "
                            f"(max. 64 characters, not starting with '.', '_' or '-')")
    return name


def validate_key_lifetime(months) -> int:
    try:
        value = int(months)
    except (TypeError, ValueError):
        value = None
    if value is None or isinstance(months, bool) or str(months).strip() != str(value) \
            or not MIN_KEY_LIFETIME_MONTHS <= value <= MAX_KEY_LIFETIME_MONTHS:
        raise KeyStoreError(f"invalid key lifetime '{months}' - expected a number of months "
                            f"from {MIN_KEY_LIFETIME_MONTHS} to {MAX_KEY_LIFETIME_MONTHS}")
    return value


def add_months(moment: datetime, months: int) -> datetime:
    """moment + months calendar months, the day clamped to the target month's
    last day (Jan 31 + 1 month = Feb 28/29)."""
    index = moment.month - 1 + months
    year, month = moment.year + index // 12, index % 12 + 1
    return moment.replace(year=year, month=month, day=min(moment.day, calendar.monthrange(year, month)[1]))


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _format_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(value):
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


class ClientKeyStore:
    def __init__(self, config_path: str, config: dict):
        self.config_path = config_path
        self.config = config
        default_dir = os.path.join(os.path.dirname(os.path.abspath(config_path)), "keys")
        self.key_dir = config.get("csr_key_dir") or default_dir

    # --- config bookkeeping ------------------------------------------------

    @property
    def _keys(self) -> dict:
        return self.config.setdefault("csr_keys", {})

    @property
    def _certificates(self) -> dict:
        return self.config.setdefault("csr_certificates", {})

    def save(self) -> None:
        write_secure_json(self.config_path, self.config)

    def default_key_type(self) -> str:
        key_type = (self.config.get("csr_defaults") or {}).get("key_type") or DEFAULT_KEY_TYPE
        if key_type not in KEY_TYPES:
            raise KeyStoreError(f"csr_defaults.key_type '{key_type}' is not one of: {', '.join(KEY_TYPES)}")
        return key_type

    def default_key_lifetime(self) -> int:
        months = (self.config.get("csr_defaults") or {}).get("key_lifetime_months")
        if months is None:
            return DEFAULT_KEY_LIFETIME_MONTHS
        try:
            return validate_key_lifetime(months)
        except KeyStoreError as e:
            raise KeyStoreError(f"csr_defaults.key_lifetime_months: {e}")

    def subject(self) -> dict:
        return dict((self.config.get("csr_defaults") or {}).get("subject") or {})

    def key_names(self) -> list:
        return sorted(self._keys)

    def key_info(self, name: str):
        return self._keys.get(name)

    def certificates_for_key(self, name: str) -> list:
        return sorted(f for f, entry in self._certificates.items() if entry.get("key_name") == name)

    def key_name_for(self, fqdns: str):
        entry = self._certificates.get(fqdns)
        return entry.get("key_name") if entry else None

    def is_csr_certificate(self, fqdns: str) -> bool:
        return fqdns in self._certificates

    # --- key files ---------------------------------------------------------

    def _name_dir(self, name: str) -> str:
        return os.path.join(self.key_dir, validate_key_name(name))

    def _key_path(self, name: str, fingerprint: str) -> str:
        return os.path.join(self._name_dir(name), f"{fingerprint}.key")

    def _read_key(self, name: str, fingerprint: str):
        path = self._key_path(name, fingerprint)
        if not os.path.isfile(path):
            return None
        with open(path) as f:
            return f.read()

    def current_key_pem(self, name: str):
        info = self._keys.get(name)
        if not info or not info.get("current"):
            return None
        return self._read_key(name, info["current"])

    def create_key(self, name: str, key_type: str = None, lifetime_months: int = None) -> str:
        """Generate a new key under `name` and make it that name's current
        key (older keys of the name stay until prune() removes them). Type
        and lifetime default to the name's previous key, then csr_defaults.
        The lifetime starts now. Returns its fingerprint. Saves the config."""
        validate_key_name(name)
        previous = self._keys.get(name) or {}
        key_type = key_type or previous.get("key_type") or self.default_key_type()
        if lifetime_months is not None:
            lifetime_months = validate_key_lifetime(lifetime_months)
        elif previous.get("lifetime_months") is not None:
            lifetime_months = validate_key_lifetime(previous["lifetime_months"])
        else:
            lifetime_months = self.default_key_lifetime()
        if key_type not in KEY_TYPES:
            raise KeyStoreError(f"unknown key type '{key_type}' - expected one of: {', '.join(KEY_TYPES)}")
        key = generate_private_key(key_type)
        pem = private_key_to_pem(key)
        fingerprint = public_key_fingerprint(key.public_key())
        ensure_secure_dir(self.key_dir)
        ensure_secure_dir(self._name_dir(name))
        write_secure_text(self._key_path(name, fingerprint), pem)
        self._keys[name] = {"key_type": key_type, "current": fingerprint,
                            "created_at": _format_time(_utcnow()), "lifetime_months": lifetime_months}
        self.save()
        return fingerprint

    def ensure_key(self, name: str, key_type: str = None, lifetime_months: int = None) -> str:
        """The current key of `name`, created if the name has none yet or
        its lifetime has passed. Asking for a key type different from an
        existing key's is an error - changing it is a rekey. A lifetime
        given for an existing key replaces its lifetime (counted from the
        key's creation)."""
        validate_key_name(name)
        info = self._keys.get(name)
        if info and info.get("current") and self.current_key_pem(name) is not None:
            if key_type and key_type != info.get("key_type"):
                raise KeyStoreError(f"key '{name}' is {info.get('key_type')}; use 'rekey --key-name {name} "
                                    f"--key-type {key_type}' to change its type")
            if lifetime_months is not None:
                self.set_key_lifetime(name, lifetime_months)
            if not self.key_expired(name):
                return info["current"]
        return self.create_key(name, key_type, lifetime_months)

    # --- key lifetime ------------------------------------------------------

    def set_key_lifetime(self, name: str, lifetime_months) -> None:
        info = self._keys.get(name)
        if info is None:
            raise KeyStoreError(f"no such local key '{name}'")
        info["lifetime_months"] = validate_key_lifetime(lifetime_months)
        self.save()

    def key_lifetime(self, name: str) -> int:
        info = self._keys.get(name) or {}
        if info.get("lifetime_months") is not None:
            return validate_key_lifetime(info["lifetime_months"])
        return self.default_key_lifetime()

    def key_created_at(self, name: str):
        """When the name's current key was created: its recorded created_at,
        else the key file's modification time; None without a key file."""
        info = self._keys.get(name) or {}
        created = _parse_time(info.get("created_at"))
        if created is not None or not info.get("current"):
            return created
        try:
            return datetime.fromtimestamp(os.path.getmtime(self._key_path(name, info["current"])), timezone.utc)
        except (OSError, KeyStoreError):
            return None

    def key_expires_at(self, name: str):
        created = self.key_created_at(name)
        return add_months(created, self.key_lifetime(name)) if created is not None else None

    def key_expired(self, name: str, now: datetime = None) -> bool:
        expires = self.key_expires_at(name)
        return expires is not None and (now or _utcnow()) >= expires

    def rotate_expired_keys(self, now: datetime = None) -> list:
        """Create a new key for every key name in use by a certificate whose
        current key's lifetime has passed. Returns the rotated names; their
        certificates then show up in certificates_needing_csr()."""
        rotated = []
        for name in self.key_names():
            if self.certificates_for_key(name) and self.key_expired(name, now):
                self.create_key(name)
                rotated.append(name)
        return rotated

    def find_key_pem(self, fingerprint: str, preferred_name: str = None):
        """The local private key (PEM) with this public-key fingerprint,
        looked up under preferred_name first, then under every key name."""
        names = ([preferred_name] if preferred_name else []) + [n for n in self.key_names() if n != preferred_name]
        for name in names:
            try:
                pem = self._read_key(name, fingerprint)
            except KeyStoreError:
                continue
            if pem is not None and private_key_fingerprint(pem) == fingerprint:
                return pem
        return None

    # --- CSR / mapping -----------------------------------------------------

    def build_csr(self, fqdns: str, name: str) -> str:
        pem = self.current_key_pem(name)
        if pem is None:
            raise KeyStoreError(f"key '{name}' has no current key file in {self._name_dir(name)}")
        return build_csr(load_private_key_pem(pem), fqdns, self.subject())

    def record_certificate(self, fqdns: str, name: str, csr_fp: str = None) -> None:
        """Map fqdns to key `name`; csr_fp is the key fingerprint of the CSR
        the server just accepted for it."""
        entry = self._certificates.setdefault(fqdns, {"key_name": name, "active_fp": None})
        entry["key_name"] = name
        if csr_fp:
            entry["csr_fp"] = csr_fp
        self.save()

    def certificates_needing_csr(self) -> list:
        """(fqdns, key name) of every certificate whose name's current key
        differs from the key of the CSR the server last accepted for it."""
        pending = []
        for fqdns, entry in sorted(self._certificates.items()):
            name = entry.get("key_name")
            current = (self._keys.get(name) or {}).get("current") if name else None
            if current and entry.get("csr_fp") != current:
                pending.append((fqdns, name))
        return pending

    def mark_active(self, fqdns: str, fingerprint: str) -> None:
        """Record which key the certificate now installed for fqdns uses,
        then prune keys nobody needs any more."""
        entry = self._certificates.setdefault(fqdns, {"key_name": None, "active_fp": None})
        entry["active_fp"] = fingerprint
        self.save()
        self.prune()

    def prune(self) -> list:
        """Delete key files that are neither a name's current key nor the key
        of an installed certificate (active_fp). Returns the removed paths."""
        keep = {(name, info.get("current")) for name, info in self._keys.items()}
        active = {entry.get("active_fp") for entry in self._certificates.values() if entry.get("active_fp")}
        removed = []
        for name in self.key_names():
            try:
                name_dir = self._name_dir(name)
            except KeyStoreError:
                continue
            if not os.path.isdir(name_dir):
                continue
            for filename in os.listdir(name_dir):
                if not filename.endswith(".key"):
                    continue
                fingerprint = filename[:-4]
                if (name, fingerprint) in keep or fingerprint in active:
                    continue
                path = os.path.join(name_dir, filename)
                try:
                    os.remove(path)
                    removed.append(path)
                except OSError:
                    pass
        return removed
