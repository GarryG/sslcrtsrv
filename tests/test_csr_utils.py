"""Tests for common/csr_utils.py - key generation, CSR building and the
server-side validation of a client's CSR (client-held-key mode).

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import unittest

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from sslcrtsrv.common import csr_utils
from sslcrtsrv.common.csr_utils import InvalidCsr

from csr_test_helpers import make_identity_keypair


class TestKeyGeneration(unittest.TestCase):
    def test_default_is_ec_p256(self):
        key = csr_utils.generate_private_key()
        self.assertIsInstance(key, ec.EllipticCurvePrivateKey)
        self.assertEqual(key.curve.name, "secp256r1")

    def test_every_listed_type_generates(self):
        for key_type in csr_utils.KEY_TYPES:
            with self.subTest(key_type=key_type):
                key = csr_utils.generate_private_key(key_type)
                if key_type.startswith("rsa-"):
                    self.assertIsInstance(key, rsa.RSAPrivateKey)
                    self.assertEqual(key.key_size, int(key_type[4:]))
                else:
                    self.assertIsInstance(key, ec.EllipticCurvePrivateKey)

    def test_unknown_type_raises(self):
        with self.assertRaises(ValueError):
            csr_utils.generate_private_key("rsa-1024")

    def test_fingerprints_agree(self):
        key = csr_utils.generate_private_key()
        pem = csr_utils.private_key_to_pem(key)
        csr = csr_utils.parse_and_validate_csr_pem(csr_utils.build_csr(key, "a.example.com"))
        self.assertEqual(csr_utils.private_key_fingerprint(pem), csr_utils.csr_public_key_fingerprint(csr))


class TestBuildCsr(unittest.TestCase):
    def setUp(self):
        self.key = csr_utils.generate_private_key()

    def test_sans_cn_and_subject(self):
        pem = csr_utils.build_csr(self.key, "*.example.com,example.com",
                                  {"O": "Example GmbH", "C": "DE", "OU": ""})
        csr = csr_utils.parse_and_validate_csr_pem(pem)
        self.assertEqual(sorted(csr_utils.extract_csr_san_dns_names(csr)), ["*.example.com", "example.com"])
        self.assertEqual(csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, "*.example.com")
        self.assertEqual(csr.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value, "Example GmbH")
        self.assertEqual(csr.subject.get_attributes_for_oid(NameOID.COUNTRY_NAME)[0].value, "DE")
        self.assertFalse(csr.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME),
                         "empty subject values are skipped")

    def test_cn_skips_names_over_64_characters(self):
        long_name = ("a" * 60) + ".example.com"
        csr = csr_utils.parse_and_validate_csr_pem(csr_utils.build_csr(self.key, f"{long_name},short.example.com"))
        self.assertEqual(csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, "short.example.com")
        self.assertIn(long_name, csr_utils.extract_csr_san_dns_names(csr))

    def test_unknown_subject_attribute_raises(self):
        with self.assertRaises(ValueError):
            csr_utils.build_csr(self.key, "a.example.com", {"CN": "x"})


class TestValidateClientCsr(unittest.TestCase):
    def setUp(self):
        self.key = csr_utils.generate_private_key()
        self.identity_key, self.identity_public_pem = make_identity_keypair()

    def test_valid_csr_returns_normalized_pem_and_fingerprint(self):
        pem = csr_utils.build_csr(self.key, "a.example.com,b.example.com")
        normalized, fingerprint = csr_utils.validate_client_csr(
            pem, "a.example.com,b.example.com", self.identity_public_pem)
        self.assertIn("BEGIN CERTIFICATE REQUEST", normalized)
        self.assertEqual(fingerprint, csr_utils.public_key_fingerprint(self.key.public_key()))

    def test_san_set_must_match_exactly(self):
        pem = csr_utils.build_csr(self.key, "a.example.com")
        with self.assertRaises(InvalidCsr):
            csr_utils.validate_client_csr(pem, "a.example.com,b.example.com")
        pem = csr_utils.build_csr(self.key, "a.example.com,b.example.com")
        with self.assertRaises(InvalidCsr):
            csr_utils.validate_client_csr(pem, "a.example.com")

    def test_san_comparison_is_case_insensitive(self):
        pem = csr_utils.build_csr(self.key, "A.Example.com")
        csr_utils.validate_client_csr(pem, "a.example.com")

    def test_duplicate_sans_rejected(self):
        csr = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([]))
               .add_extension(x509.SubjectAlternativeName(
                   [x509.DNSName("a.example.com"), x509.DNSName("a.example.com")]), critical=False)
               .sign(self.key, csr_utils.hashes.SHA256()))
        pem = csr.public_bytes(csr_utils.serialization.Encoding.PEM).decode()
        with self.assertRaises(InvalidCsr):
            csr_utils.validate_client_csr(pem, "a.example.com")

    def test_identity_key_rejected(self):
        pem = csr_utils.build_csr(self.identity_key, "a.example.com")
        with self.assertRaises(InvalidCsr):
            csr_utils.validate_client_csr(pem, "a.example.com", self.identity_public_pem)

    def test_short_rsa_and_unlisted_curve_rejected(self):
        for key in (rsa.generate_private_key(public_exponent=65537, key_size=1024),
                    ec.generate_private_key(ec.SECP521R1())):
            with self.subTest(key=type(key).__name__):
                pem = csr_utils.build_csr(key, "a.example.com")
                with self.assertRaises(InvalidCsr):
                    csr_utils.validate_client_csr(pem, "a.example.com")

    def test_garbage_rejected(self):
        with self.assertRaises(InvalidCsr):
            csr_utils.validate_client_csr("not a csr", "a.example.com")


if __name__ == "__main__":
    unittest.main()
