"""Tests for crtrequest.py's ARI-driven renewal timing: renewal_due(), the
renewal-state refresh (acme.sh's Le_NextRenewTime backfill plus the daily
ARI re-check) in the traditional batch loop and the CSR-mode pass, and the
state recorded after an issuance.

acme.sh (_attempt_issue_or_renew / request_new_certificate_from_csr) and
the CA's renewalInfo endpoint (ari.fetch_renewal_info) are mocked; the
acme.sh domain conf is a real file in a temporary --home directory.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import datetime
import os
import shutil
import tempfile
import unittest
from unittest import mock

from sslcrtsrv import crtrequest
from sslcrtsrv.common import database

from test_crtrequest_csr_pass import CsrPassTestCase, FQDNS as CSR_FQDNS

UTC = datetime.timezone.utc
FQDNS = "ari.example.com"
DIRECTORY = "https://acme.example/directory"


def _now():
    return datetime.datetime.now(UTC)


def write_acme_conf(home, domain, next_renewal_at, api=DIRECTORY):
    conf_dir = os.path.join(home, f"{domain}_ecc")
    os.makedirs(conf_dir, exist_ok=True)
    with open(os.path.join(conf_dir, f"{domain}.conf"), "w") as f:
        f.write(f"Le_Domain='{domain}'\nLe_API='{api}'\nLe_CertCreateTime='{int(_now().timestamp())}'\n"
                f"Le_NextRenewTime='{int(next_renewal_at.timestamp())}'\n")


class TestRenewalDue(unittest.TestCase):
    def test_rules(self):
        now = _now()
        days = datetime.timedelta(days=1)
        self.assertIsNone(crtrequest.renewal_due(now + 60 * days, now + 30 * days, now))
        self.assertIn("ARI", crtrequest.renewal_due(now + 60 * days, now - days, now))
        self.assertIn("remaining", crtrequest.renewal_due(now + 10 * days, now + 20 * days, now))
        self.assertIn("remaining", crtrequest.renewal_due(now + 10 * days, None, now))
        self.assertIsNone(crtrequest.renewal_due(now + 20 * days, None, now))
        self.assertEqual(crtrequest.renewal_due(now - days, None, now), "certificate expired")
        self.assertEqual(crtrequest.renewal_due(None, None, now), "certificate validity unknown")


class TraditionalTestCase(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="crtrequest-ari-test-")
        self.cert_home = os.path.join(self.data_dir, "certs")
        os.makedirs(self.cert_home)
        database.configure_database({"data_dir": self.data_dir})
        database.init_database()

        database.save_client("ari-client", "fake-public-key-pem", status="confirmed")
        database.add_client_certificate_relation("ari-client", FQDNS, status=1)
        database.create_certificate_entry(FQDNS)
        self.set_validity(60)
        self.home = crtrequest.create_certificate_directory(self.cert_home, database.get_certificate_id(FQDNS))

        for target, kwargs in ((crtrequest, dict(attribute="load_server_config",
                                                 return_value={"cert_home_dir": self.cert_home})),
                               (crtrequest, dict(attribute="_attempt_issue_or_renew", return_value=True))):
            patcher = mock.patch.object(target, **kwargs)
            started = patcher.start()
            self.addCleanup(patcher.stop)
            if kwargs["attribute"] == "_attempt_issue_or_renew":
                self.attempt = started
        self.fetch = self.patch_fetch(None)

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def set_validity(self, days):
        database.update_certificate(fqdns=FQDNS, public_key="CERT-PEM", private_key="KEY-PEM", intermediates="",
                                    validity_end_date=(_now() + datetime.timedelta(days=days)).replace(tzinfo=None))

    def patch_fetch(self, result):
        patcher = mock.patch.object(crtrequest.ari, "fetch_renewal_info", return_value=result)
        fetch = patcher.start()
        self.addCleanup(patcher.stop)
        return fetch

    def state(self):
        return crtrequest._renewal_state(database.get_certificate(FQDNS))

    def run_pass(self):
        return crtrequest.process_certificates(check_dns=False)

    def assert_renewed(self):
        self.attempt.assert_called_once()
        self.assertTrue(self.attempt.call_args.kwargs["renewal_due"])


class TestTraditionalPass(TraditionalTestCase):
    def test_backfilled_acme_time_reached_renews_with_force(self):
        write_acme_conf(self.home, FQDNS, _now() - datetime.timedelta(hours=1))
        self.run_pass()
        self.assert_renewed()

    def test_backfilled_future_time_is_stored_and_not_due(self):
        when = _now() + datetime.timedelta(days=30)
        write_acme_conf(self.home, FQDNS, when)
        self.run_pass()
        self.attempt.assert_not_called()
        state = self.state()
        self.assertEqual(int(state["next_renewal_at"].timestamp()), int(when.timestamp()))
        # failed ARI fetch -> retried in 6 hours
        self.assertAlmostEqual((state["ari_next_check_at"] - _now()).total_seconds(), 6 * 3600, delta=60)
        self.fetch.assert_called_once()
        self.assertEqual(self.fetch.call_args.args[0], DIRECTORY)

    def test_ari_window_moved_earlier_renews(self):
        write_acme_conf(self.home, FQDNS, _now() + datetime.timedelta(days=30))
        self.fetch.return_value = (_now() - datetime.timedelta(hours=2), _now() - datetime.timedelta(hours=1), None)
        self.run_pass()
        self.assert_renewed()
        state = self.state()
        self.assertIsNotNone(state["ari_window_start"])
        self.assertLess(state["next_renewal_at"], _now())

    def test_no_recheck_before_next_check_time(self):
        write_acme_conf(self.home, FQDNS, _now() - datetime.timedelta(hours=1))  # must not be read
        database.set_renewal_state(FQDNS, next_renewal_at=_now() + datetime.timedelta(days=30),
                                   ari_next_check_at=_now() + datetime.timedelta(hours=5))
        self.run_pass()
        self.fetch.assert_not_called()
        self.attempt.assert_not_called()

    def test_safety_net_wins_when_ari_time_is_later(self):
        self.set_validity(10)
        database.set_renewal_state(FQDNS, next_renewal_at=_now() + datetime.timedelta(days=9),
                                   ari_next_check_at=_now() + datetime.timedelta(hours=5))
        self.run_pass()
        self.assert_renewed()

    def test_time_inside_window_is_kept_and_retry_after_clamped(self):
        when = _now() + datetime.timedelta(days=30)
        write_acme_conf(self.home, FQDNS, when)
        self.fetch.return_value = (when - datetime.timedelta(days=1), when + datetime.timedelta(days=1), 60)
        self.run_pass()
        self.attempt.assert_not_called()
        state = self.state()
        self.assertEqual(int(state["next_renewal_at"].timestamp()), int(when.timestamp()))
        self.assertAlmostEqual((state["ari_next_check_at"] - _now()).total_seconds(), 3600, delta=60)

    def test_without_acme_conf_the_safety_net_alone_applies(self):
        self.run_pass()
        self.attempt.assert_not_called()
        self.fetch.assert_not_called()
        self.assertIsNone(self.state()["next_renewal_at"])

    def test_row_without_server_key_is_issued(self):
        database.update_certificate(fqdns=FQDNS, public_key="CSR-CERT-PEM", private_key=None, intermediates="",
                                    validity_end_date=(_now() + datetime.timedelta(days=60)).replace(tzinfo=None))
        self.run_pass()
        self.attempt.assert_called_once()


class TestIssuedState(TraditionalTestCase):
    def test_recorded_after_issuance_and_reset_by_new_certificate(self):
        when = _now() + datetime.timedelta(days=55)
        write_acme_conf(self.home, FQDNS, when)
        crtrequest.record_issued_renewal_state(self.home, FQDNS, FQDNS)
        state = self.state()
        self.assertEqual(int(state["next_renewal_at"].timestamp()), int(when.timestamp()))
        self.assertAlmostEqual((state["ari_next_check_at"] - _now()).total_seconds(), 24 * 3600, delta=60)

        self.set_validity(90)
        self.assertTrue(all(v is None for v in self.state().values()))


class TestCsrPassAri(CsrPassTestCase):
    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(crtrequest.ari, "fetch_renewal_info", return_value=None)
        self.fetch = patcher.start()
        self.addCleanup(patcher.stop)
        self.conf_time = _now() + datetime.timedelta(days=40)

    def _fake_acme(self, order_id, fqdns, cert_id, csr_pem, **kwargs):
        result = super()._fake_acme(order_id, fqdns, cert_id, csr_pem, **kwargs)
        home = crtrequest.certificate_directory_path(self.cert_home, cert_id, kwargs.get("home_suffix"))
        write_acme_conf(home, fqdns, self.conf_time)
        return result

    def _home(self):
        return crtrequest.certificate_directory_path(self.cert_home, database.get_certificate_id(CSR_FQDNS),
                                                     crtrequest.csr_home_suffix(self.client.id))

    def test_issuance_records_acme_time_and_follows_it(self):
        self._run()
        relation = self._relation()
        self.assertEqual(int(crtrequest._as_utc(relation.cert_next_renewal_at).timestamp()),
                         int(self.conf_time.timestamp()))
        self.acme_calls.clear()

        self._run()
        self.assertEqual(self.acme_calls, [], "not due before the ARI/acme.sh time")

        database.set_renewal_state(CSR_FQDNS, client_id=self.client.id,
                                   next_renewal_at=_now() - datetime.timedelta(minutes=5))
        self._run()
        self.assertEqual(len(self.acme_calls), 1)

    def test_backfill_for_existing_certificate(self):
        self._run()
        self.acme_calls.clear()
        database.set_renewal_state(CSR_FQDNS, client_id=self.client.id, next_renewal_at=None,
                                   ari_next_check_at=None)
        write_acme_conf(self._home(), CSR_FQDNS, _now() - datetime.timedelta(hours=1))
        self._run()
        self.assertEqual(len(self.acme_calls), 1)


if __name__ == "__main__":
    unittest.main()
