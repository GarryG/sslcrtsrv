"""CSR and certificate-key helpers shared by the client, the native server,
crtrequest.py and the ACME server.

Depends only on `cryptography` (a hard dependency of both packages), never
on josepy: the client and the native server must work without the optional
ACME extra. common/acme_jose.py re-exports the CSR helpers below for the
ACME server's existing callers.

Used for the native protocol's client-held-key mode ("CSR mode"): the client
generates and keeps its private key and sends only a CSR; the server stores
the CSR per client and certificate and never sees the key.
"""
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


class InvalidCsr(Exception):
    """A malformed CSR, one whose self-signature doesn't verify, or one that
    fails validate_client_csr()'s checks."""
    pass


# Key types a client may generate, and the server accepts in a CSR.
KEY_TYPES = ('ec-256', 'ec-384', 'rsa-2048', 'rsa-3072', 'rsa-4096')
DEFAULT_KEY_TYPE = 'ec-256'

_EC_CURVES = {'ec-256': ec.SECP256R1, 'ec-384': ec.SECP384R1}
_ACCEPTED_EC_CURVE_NAMES = {'secp256r1', 'secp384r1'}
_MIN_RSA_BITS = 2048

# Subject attributes a client may put into its CSR (client_config.json's
# csr_defaults.subject). Let's Encrypt ignores everything but the CN;
# commercial CAs may want or require them.
SUBJECT_ATTRIBUTES = {
    'C': NameOID.COUNTRY_NAME,
    'ST': NameOID.STATE_OR_PROVINCE_NAME,
    'L': NameOID.LOCALITY_NAME,
    'O': NameOID.ORGANIZATION_NAME,
    'OU': NameOID.ORGANIZATIONAL_UNIT_NAME,
    'emailAddress': NameOID.EMAIL_ADDRESS,
}

# RFC 5280 upper bound for a commonName.
_MAX_CN_LENGTH = 64


# --- Parsing / fingerprints ------------------------------------------------

def parse_and_validate_csr(csr_der: bytes):
    """Parse a DER-encoded CSR and verify its own self-signature. Raises
    InvalidCsr on any parse/signature failure."""
    try:
        csr = x509.load_der_x509_csr(csr_der)
    except Exception as e:
        raise InvalidCsr(f"could not parse CSR: {e}") from e
    if not csr.is_signature_valid:
        raise InvalidCsr("CSR self-signature is invalid")
    return csr


def parse_and_validate_csr_pem(csr_pem: str):
    """PEM counterpart to parse_and_validate_csr()."""
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode('ascii'))
    except Exception as e:
        raise InvalidCsr(f"could not parse CSR: {e}") from e
    if not csr.is_signature_valid:
        raise InvalidCsr("CSR self-signature is invalid")
    return csr


def extract_csr_san_dns_names(csr):
    """DNS SAN entries only, canonicalized (lowercased) - never falls back
    to commonName, matching real CA practice (Boulder requires every
    requested domain in SAN and rejects a CN entry not also present there).
    Returns an empty list if the CSR has no SAN extension at all."""
    try:
        san_ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    return [name.lower() for name in san_ext.value.get_values_for_type(x509.DNSName)]


def _public_key_der(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_fingerprint(public_key):
    """SHA-256 hex digest of a public key (SubjectPublicKeyInfo, DER) - the
    one fingerprint convention used for CSRs, certificates and client-held
    keys alike (Certificate.key_fingerprint, AcmeCertificate.key_fingerprint,
    ClientCertificateRelation.csr_key_fingerprint/cert_key_fingerprint)."""
    return hashlib.sha256(_public_key_der(public_key)).hexdigest()


def csr_public_key_fingerprint(csr):
    """Fingerprint of a CSR's public key (see public_key_fingerprint())."""
    return public_key_fingerprint(csr.public_key())


def certificate_public_key_fingerprint(cert_pem: str):
    """Fingerprint of an issued certificate's public key (see
    public_key_fingerprint())."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode('utf-8'))
    return public_key_fingerprint(cert.public_key())


def private_key_fingerprint(key_pem: str):
    """Fingerprint of a PEM private key's public half (see
    public_key_fingerprint())."""
    key = serialization.load_pem_private_key(key_pem.encode('utf-8'), password=None)
    return public_key_fingerprint(key.public_key())


# --- Generation (client side) ----------------------------------------------

def generate_private_key(key_type: str = DEFAULT_KEY_TYPE):
    """Generate a new private key of one of KEY_TYPES. Raises ValueError for
    an unknown type."""
    if key_type in _EC_CURVES:
        return ec.generate_private_key(_EC_CURVES[key_type]())
    if key_type.startswith('rsa-') and key_type in KEY_TYPES:
        return rsa.generate_private_key(public_exponent=65537, key_size=int(key_type[4:]))
    raise ValueError(f"unknown key type '{key_type}' - expected one of: {', '.join(KEY_TYPES)}")


def private_key_to_pem(private_key) -> str:
    """Unencrypted PKCS#8 PEM - the format every TLS server reads."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode('ascii')


def load_private_key_pem(key_pem: str):
    return serialization.load_pem_private_key(key_pem.encode('utf-8'), password=None)


def build_csr(private_key, fqdns: str, subject: dict = None) -> str:
    """Build a PEM CSR for a canonical fqdns string (comma-separated).

    Every name goes into the SAN extension. The CN is the first name that
    fits the 64-character commonName limit (CAs require SANs and only copy
    the CN); with none fitting, the subject carries no CN. `subject` may set
    any of SUBJECT_ATTRIBUTES; unknown keys raise ValueError, empty values
    are skipped."""
    names = [n for n in fqdns.split(',') if n]
    if not names:
        raise ValueError("no FQDNs given")

    attributes = []
    cn = next((n for n in names if len(n) <= _MAX_CN_LENGTH), None)
    if cn:
        attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    for key, value in (subject or {}).items():
        if key not in SUBJECT_ATTRIBUTES:
            raise ValueError(f"unknown CSR subject attribute '{key}' - expected one of: "
                             f"{', '.join(SUBJECT_ATTRIBUTES)}")
        if value:
            attributes.append(x509.NameAttribute(SUBJECT_ATTRIBUTES[key], str(value)))

    builder = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name(attributes))
               .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),
                              critical=False))
    csr = builder.sign(private_key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM).decode('ascii')


# --- Validation (server side) ----------------------------------------------

def check_key_allowed(public_key):
    """Raise InvalidCsr unless the key is RSA >= 2048 bits or EC P-256/P-384."""
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < _MIN_RSA_BITS:
            raise InvalidCsr(f"RSA key too short ({public_key.key_size} bits, minimum {_MIN_RSA_BITS})")
        return
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if public_key.curve.name not in _ACCEPTED_EC_CURVE_NAMES:
            raise InvalidCsr(f"unsupported EC curve {public_key.curve.name} (accepted: P-256, P-384)")
        return
    raise InvalidCsr(f"unsupported key algorithm {type(public_key).__name__} (accepted: RSA, EC P-256/P-384)")


def validate_client_csr(csr_pem: str, fqdns: str, client_public_key_pem: str = None):
    """Validate a native client's CSR for a canonical fqdns string. Returns
    (csr_pem_normalized, key_fingerprint); raises InvalidCsr if:
      - it doesn't parse or its self-signature is invalid,
      - its DNS SAN set isn't exactly the fqdns set (case-insensitive,
        no duplicates),
      - its key type isn't accepted (check_key_allowed()),
      - its key is the client's own protocol identity key (the identity key
        and a certificate key are separate keys by design)."""
    csr = parse_and_validate_csr_pem(csr_pem)

    wanted = [n.lower() for n in fqdns.split(',') if n]
    san_list = extract_csr_san_dns_names(csr)
    if not san_list:
        raise InvalidCsr("CSR has no DNS subjectAltName entries")
    if len(san_list) != len(set(san_list)) or set(san_list) != set(wanted):
        raise InvalidCsr("CSR subjectAltName entries must exactly match the requested FQDNs, "
                         "with no duplicates")

    public_key = csr.public_key()
    check_key_allowed(public_key)

    if client_public_key_pem:
        try:
            identity_key = serialization.load_pem_public_key(client_public_key_pem.encode('utf-8'))
        except Exception:
            identity_key = None
        if identity_key is not None and _public_key_der(identity_key) == _public_key_der(public_key):
            raise InvalidCsr("CSR key must not be the client's own identity key")

    normalized = csr.public_bytes(serialization.Encoding.PEM).decode('ascii')
    return normalized, csr_public_key_fingerprint(csr)
