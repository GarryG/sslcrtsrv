"""Regression tests for the 2026-09-20 fixed-issues.md entry: a database
whose schema predates the current ORM model must be rejected by
common/database.py's check_schema_is_current()/init_database() *before*
Base.metadata.create_all() ever runs against it - otherwise create_all()
silently creates any brand-new tables a migration introduces while never
adding the new columns it also adds to already-existing tables, leaving a
straddled state scs-dbmigrate's own stamp-detection can't cleanly recover
from (this happened twice in a row: once for 0006_acme_support, then again
for 0008_acme_trust_grants, because the original fix only special-cased the
one migration it was written for instead of the general problem).

check_schema_is_current() now reuses the exact same _detect_stamp_revision()
logic scs-dbmigrate itself uses - a single shared, exhaustive list - rather
than a second, separately hand-maintained set of column checks that's easy
to forget to extend for a new migration.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import shutil
import tempfile
import unittest

from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect, text

from sslcrtsrv.common import database


class TestSchemaCurrencyCheck(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="schema-currency-test-")
        database.configure_database({"data_dir": self.data_dir})
        database.init_database()  # create_all() -> current (head) schema
        self.engine = database.get_db_engine()

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def _strip_to_0011(self):
        """Undo just 0012's change (ACME download tracking) - leaves a
        genuine 0011-shaped database."""
        with self.engine.connect() as conn:
            mctx = MigrationContext.configure(conn)
            ops = Operations(mctx)
            with ops.batch_alter_table('acme_certificates') as batch_op:
                batch_op.drop_column('downloaded_at')
            conn.commit()

    def _strip_to_0010(self):
        """Also undo 0011's change (renewal-timing columns) - leaves a
        genuine 0010-shaped database."""
        self._strip_to_0011()
        names = ('next_renewal_at', 'ari_window_start', 'ari_window_end', 'ari_next_check_at')
        with self.engine.connect() as conn:
            mctx = MigrationContext.configure(conn)
            ops = Operations(mctx)
            with ops.batch_alter_table('certificates') as batch_op:
                for column in names:
                    batch_op.drop_column(column)
            with ops.batch_alter_table('client_certificate_relations') as batch_op:
                for column in names:
                    batch_op.drop_column('cert_' + column)
            with ops.batch_alter_table('acme_certificates') as batch_op:
                batch_op.drop_index('ix_acme_certificates_ari_cert_id')
                for column in ('ari_cert_id', 'ari_window_start', 'ari_window_end', 'ari_next_check_at'):
                    batch_op.drop_column(column)
            with ops.batch_alter_table('acme_orders') as batch_op:
                batch_op.drop_index('ix_acme_orders_replaces')
                batch_op.drop_column('replaces')
            conn.commit()

    def _strip_to_0009(self):
        """Also undo 0010's change (client-held-key mode columns) - leaves a
        genuine 0009-shaped database."""
        self._strip_to_0010()
        with self.engine.connect() as conn:
            mctx = MigrationContext.configure(conn)
            ops = Operations(mctx)
            with ops.batch_alter_table('client_certificate_relations') as batch_op:
                for column in ('csr_pem', 'csr_key_fingerprint', 'csr_updated_at', 'csr_reissue_pending',
                               'cert_pem', 'cert_intermediates', 'cert_validity_end_date',
                               'cert_key_fingerprint', 'cert_is_staging', 'cert_issued_at',
                               'last_issuance_attempt_at', 'last_issuance_error'):
                    batch_op.drop_column(column)
            conn.commit()

    def _strip_to_0008(self):
        """Also undo 0009's change - leaves a genuine 0008-shaped database."""
        self._strip_to_0009()
        with self.engine.connect() as conn:
            mctx = MigrationContext.configure(conn)
            ops = Operations(mctx)
            with ops.batch_alter_table('clients') as batch_op:
                batch_op.drop_column('last_connection_ip')
            conn.commit()

    def _strip_to_0007(self):
        """Also undo 0008's changes via raw batch/DDL (not create_all,
        which never removes anything) - leaves a genuine 0007-shaped
        database, the same state a real pre-existing installation would be
        in before ever running scs-dbmigrate upgrade-schema for 0008."""
        self._strip_to_0008()
        with self.engine.connect() as conn:
            mctx = MigrationContext.configure(conn)
            ops = Operations(mctx)
            with ops.batch_alter_table('clients') as batch_op:
                batch_op.drop_column('trust_grant_id')
            conn.execute(text('DROP TABLE acme_trust_grants'))
            conn.commit()

    def _strip_to_0006(self):
        """Further back: also undo 0007's allowed_source_ip column."""
        self._strip_to_0007()
        with self.engine.connect() as conn:
            mctx = MigrationContext.configure(conn)
            ops = Operations(mctx)
            with ops.batch_alter_table('clients') as batch_op:
                batch_op.drop_column('allowed_source_ip')
            conn.commit()

    def test_fresh_database_passes(self):
        database.check_schema_is_current()  # must not raise

    def test_stale_at_0011_is_rejected_with_revision_named(self):
        self._strip_to_0011()
        with self.assertRaises(database.SchemaOutOfDate) as ctx:
            database.check_schema_is_current()
        self.assertIn("0011_ari_renewal", str(ctx.exception))

    def test_stale_at_0010_is_rejected_with_revision_named(self):
        self._strip_to_0010()
        with self.assertRaises(database.SchemaOutOfDate) as ctx:
            database.check_schema_is_current()
        self.assertIn("0010_client_csr", str(ctx.exception))

    def test_stale_at_0009_is_rejected_with_revision_named(self):
        self._strip_to_0009()
        with self.assertRaises(database.SchemaOutOfDate) as ctx:
            database.check_schema_is_current()
        self.assertIn("0009_client_last_ip", str(ctx.exception))

    def test_stale_at_0008_is_rejected_with_revision_named(self):
        self._strip_to_0008()
        with self.assertRaises(database.SchemaOutOfDate) as ctx:
            database.check_schema_is_current()
        self.assertIn("0008_acme_trust_grants", str(ctx.exception))

    def test_stale_at_0007_is_rejected_with_revision_named(self):
        self._strip_to_0007()
        with self.assertRaises(database.SchemaOutOfDate) as ctx:
            database.check_schema_is_current()
        self.assertIn("0007_acme_ip_pinning", str(ctx.exception))

    def test_stale_at_0006_is_rejected_with_revision_named(self):
        self._strip_to_0006()
        with self.assertRaises(database.SchemaOutOfDate) as ctx:
            database.check_schema_is_current()
        self.assertIn("0006_acme_support", str(ctx.exception))

    def test_init_database_refuses_before_create_all_can_run(self):
        # The actual regression: init_database() must raise *before*
        # create_all() has a chance to silently create acme_trust_grants
        # while leaving clients.trust_grant_id missing.
        self._strip_to_0007()
        with self.assertRaises(database.SchemaOutOfDate):
            database.init_database()

        insp = inspect(self.engine)
        self.assertNotIn("acme_trust_grants", insp.get_table_names(),
                          "create_all() must never run against a stale schema")
        self.assertNotIn("trust_grant_id", [c['name'] for c in insp.get_columns('clients')])


if __name__ == "__main__":
    unittest.main()
