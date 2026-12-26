"""ACME Renewal Information (ARI, RFC 9773) support.

- certificates / client_certificate_relations (CSR mode, cert_* prefix):
  the next renewal time (acme.sh's Le_NextRenewTime, kept current by
  crtrequest.py's ARI re-check), the CA's last suggested window, and when to
  check it next. NULL means the 14-day rule alone applies.
- acme_certificates: the certificate's CertID (backfilled here for existing
  rows) and the upstream CA's window, served by scs-acme-server's
  renewalInfo endpoint.
- acme_orders: the RFC 9773 `replaces` CertID sent with newOrder.

Revision ID: 0011_ari_renewal
Revises: 0010_client_csr
"""
import sqlalchemy as sa
from alembic import op

revision = '0011_ari_renewal'
down_revision = '0010_client_csr'
branch_labels = None
depends_on = None

_NAMES = ['next_renewal_at', 'ari_window_start', 'ari_window_end', 'ari_next_check_at']
_TABLES = {
    'certificates': '',
    'client_certificate_relations': 'cert_',
}
_ACME_CERT_WINDOW = ['ari_window_start', 'ari_window_end', 'ari_next_check_at']


def _backfill_cert_ids():
    from sslcrtsrv.common.ari import ari_cert_id
    bind = op.get_bind()
    rows = bind.execute(sa.text('SELECT id, certificate_pem FROM acme_certificates')).fetchall()
    for row_id, pem in rows:
        cert_id = ari_cert_id(pem) if pem else None
        if cert_id:
            bind.execute(sa.text('UPDATE acme_certificates SET ari_cert_id = :c WHERE id = :i'),
                         {'c': cert_id, 'i': row_id})


def upgrade():
    for table, prefix in _TABLES.items():
        with op.batch_alter_table(table) as batch_op:
            for name in _NAMES:
                batch_op.add_column(sa.Column(prefix + name, sa.DateTime(), nullable=True))
    with op.batch_alter_table('acme_certificates') as batch_op:
        batch_op.add_column(sa.Column('ari_cert_id', sa.String(255), nullable=True))
        for name in _ACME_CERT_WINDOW:
            batch_op.add_column(sa.Column(name, sa.DateTime(), nullable=True))
        batch_op.create_index('ix_acme_certificates_ari_cert_id', ['ari_cert_id'])
    with op.batch_alter_table('acme_orders') as batch_op:
        batch_op.add_column(sa.Column('replaces', sa.String(255), nullable=True))
        batch_op.create_index('ix_acme_orders_replaces', ['replaces'])
    _backfill_cert_ids()


def downgrade():
    with op.batch_alter_table('acme_orders') as batch_op:
        batch_op.drop_index('ix_acme_orders_replaces')
        batch_op.drop_column('replaces')
    with op.batch_alter_table('acme_certificates') as batch_op:
        batch_op.drop_index('ix_acme_certificates_ari_cert_id')
        for name in reversed(_ACME_CERT_WINDOW):
            batch_op.drop_column(name)
        batch_op.drop_column('ari_cert_id')
    for table, prefix in _TABLES.items():
        with op.batch_alter_table(table) as batch_op:
            for name in reversed(_NAMES):
                batch_op.drop_column(prefix + name)
