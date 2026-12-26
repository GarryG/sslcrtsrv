"""Tests for common/ari.py: RFC 9773 CertID, renewal-window handling,
acme.sh domain-conf parsing and the renewalInfo fetch (urlopen mocked).

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import datetime
import io
import json
import os
import shutil
import tempfile
import unittest
import urllib.error
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from sslcrtsrv.common import ari

UTC = datetime.timezone.utc
# RFC 9773 section 4.1 example
RFC_AKI = bytes.fromhex("69885B6B87464041E1B37B847BA0AE2CDE01C8D4")
RFC_SERIAL = 0x87654321
RFC_CERT_ID = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"


def _cert_with_aki(aki=RFC_AKI, serial=RFC_SERIAL):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ari.example.com")])
    now = datetime.datetime.now(UTC)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(serial)
               .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=90)))
    if aki is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier(aki, None, None), critical=False)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


class _Response(io.BytesIO):
    def __init__(self, payload, headers=None):
        super().__init__(json.dumps(payload).encode())
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TestCertId(unittest.TestCase):
    def test_rfc_example_from_parts(self):
        self.assertEqual(ari.cert_id_from_parts(RFC_AKI, RFC_SERIAL), RFC_CERT_ID)

    def test_rfc_example_from_certificate(self):
        self.assertEqual(ari.ari_cert_id(_cert_with_aki()), RFC_CERT_ID)

    def test_serial_without_high_bit_has_no_padding_byte(self):
        self.assertEqual(ari._serial_der_bytes(0x7F), b"\x7f")
        self.assertEqual(ari._serial_der_bytes(0x80), b"\x00\x80")

    def test_certificate_without_aki(self):
        self.assertIsNone(ari.ari_cert_id(_cert_with_aki(aki=None)))

    def test_garbage(self):
        self.assertIsNone(ari.ari_cert_id("not a certificate"))


class TestPickRenewalTime(unittest.TestCase):
    start = datetime.datetime(2027, 1, 10, tzinfo=UTC)
    end = datetime.datetime(2027, 1, 12, tzinfo=UTC)

    def test_current_inside_window_is_kept(self):
        current = datetime.datetime(2027, 1, 11, tzinfo=UTC)
        self.assertEqual(ari.pick_renewal_time(self.start, self.end, current), current)

    def test_current_outside_window_is_replaced(self):
        for current in (datetime.datetime(2027, 2, 1, tzinfo=UTC), datetime.datetime(2027, 1, 1, tzinfo=UTC), None):
            picked = ari.pick_renewal_time(self.start, self.end, current)
            self.assertTrue(self.start <= picked <= self.end)


class TestReadAcmeRenewalState(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="ari-home-test-")
        os.makedirs(os.path.join(self.home, "ca", "acme-v02.api.letsencrypt.org"))

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def _conf(self, dirname, domain, next_time, created, api="https://acme.example/directory"):
        os.makedirs(os.path.join(self.home, dirname), exist_ok=True)
        with open(os.path.join(self.home, dirname, f"{domain}.conf"), "w") as f:
            f.write(f"Le_Domain='{domain}'\nLe_API='{api}'\nLe_CertCreateTime='{created}'\n"
                    f"Le_NextRenewTime='{next_time}'\nLe_NextRenewTimeStr='whatever'\n")

    def test_ecc_dir(self):
        self._conf("www.example.com_ecc", "www.example.com", 1800000000, 1790000000)
        state = ari.read_acme_renewal_state(self.home)
        self.assertEqual(state["next_renewal_at"], datetime.datetime.fromtimestamp(1800000000, UTC))
        self.assertEqual(state["directory_url"], "https://acme.example/directory")

    def test_rsa_and_wildcard_dirs(self):
        self._conf("*.example.com", "*.example.com", 1800000000, 1790000000)
        self.assertEqual(ari.read_acme_renewal_state(self.home)["next_renewal_at"],
                         datetime.datetime.fromtimestamp(1800000000, UTC))

    def test_newest_certificate_wins(self):
        self._conf("old.example.com", "old.example.com", 1700000000, 1690000000)
        self._conf("new.example.com_ecc", "new.example.com", 1800000000, 1790000000)
        self.assertEqual(ari.read_acme_renewal_state(self.home)["next_renewal_at"],
                         datetime.datetime.fromtimestamp(1800000000, UTC))

    def test_no_conf(self):
        self.assertIsNone(ari.read_acme_renewal_state(self.home))
        self.assertIsNone(ari.read_acme_renewal_state(os.path.join(self.home, "missing")))


class TestFetchRenewalInfo(unittest.TestCase):
    directory = "https://acme.example/directory"
    now = datetime.datetime(2027, 1, 1, tzinfo=UTC)

    def setUp(self):
        ari._renewal_info_urls.clear()
        self.cert = _cert_with_aki()

    def _urlopen(self, renewal_payload, headers=None, directory=None):
        def fake(request, timeout=None):
            url = request.full_url
            if url == self.directory:
                return _Response(directory if directory is not None
                                 else {"renewalInfo": "https://acme.example/renewal-info"})
            self.assertEqual(url, f"https://acme.example/renewal-info/{RFC_CERT_ID}")
            if isinstance(renewal_payload, Exception):
                raise renewal_payload
            return _Response(renewal_payload, headers)
        return mock.patch("urllib.request.urlopen", side_effect=fake)

    def test_success_with_retry_after(self):
        payload = {"suggestedWindow": {"start": "2027-02-01T10:00:00.123456Z", "end": "2027-02-03T10:00:00Z"}}
        with self._urlopen(payload, {"Retry-After": "21600"}):
            start, end, retry = ari.fetch_renewal_info(self.directory, self.cert, now=self.now)
        self.assertEqual(start, datetime.datetime(2027, 2, 1, 10, tzinfo=UTC))
        self.assertEqual(end, datetime.datetime(2027, 2, 3, 10, tzinfo=UTC))
        self.assertEqual(retry, 21600)

    def test_http_date_retry_after(self):
        payload = {"suggestedWindow": {"start": "2027-02-01T10:00:00Z", "end": "2027-02-03T10:00:00Z"}}
        with self._urlopen(payload, {"Retry-After": "Fri, 01 Jan 2027 06:00:00 GMT"}):
            _, _, retry = ari.fetch_renewal_info(self.directory, self.cert, now=self.now)
        self.assertEqual(retry, 6 * 3600)

    def test_ca_without_ari(self):
        with self._urlopen({}, directory={"newOrder": "x"}):
            self.assertIsNone(ari.fetch_renewal_info(self.directory, self.cert, now=self.now))

    def test_http_error_returns_none(self):
        error = urllib.error.HTTPError("u", 500, "boom", {}, None)
        with self._urlopen(error):
            self.assertIsNone(ari.fetch_renewal_info(self.directory, self.cert, now=self.now))

    def test_invalid_window_returns_none(self):
        payload = {"suggestedWindow": {"start": "2027-02-03T10:00:00Z", "end": "2027-02-01T10:00:00Z"}}
        with self._urlopen(payload):
            self.assertIsNone(ari.fetch_renewal_info(self.directory, self.cert, now=self.now))

    def test_short_provider_name_is_not_fetched(self):
        with mock.patch("urllib.request.urlopen") as urlopen:
            self.assertIsNone(ari.fetch_renewal_info("letsencrypt", self.cert))
        urlopen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
