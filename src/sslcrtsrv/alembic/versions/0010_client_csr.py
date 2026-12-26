"""Add client-held-key mode ("CSR mode") columns to client_certificate_relations:
the client's CSR, its own certificate issued from that CSR, and issuance
bookkeeping. All nullable (csr_reissue_pending defaults to false) - existing
relations stay in the original server-key mode. See common/database.py's
ClientCertificateRelation for what each column holds.

Revision ID: 0010_client_csr
Revises: 0009_client_last_ip
"""
import sqlalchemy as sa
from alembic import op

revision = '0010_client_csr'
down_revision = '0009_client_last_ip'
branch_labels = None
depends_on = None

_COLUMNS = [
    ('csr_pem', sa.Text),
    ('csr_key_fingerprint', lambda: sa.String(128)),
    ('csr_updated_at', sa.DateTime),
    ('cert_pem', sa.Text),
    ('cert_intermediates', sa.Text),
    ('cert_validity_end_date', sa.DateTime),
    ('cert_key_fingerprint', lambda: sa.String(128)),
    ('cert_is_staging', sa.Boolean),
    ('cert_issued_at', sa.DateTime),
    ('last_issuance_attempt_at', sa.DateTime),
    ('last_issuance_error', sa.Text),
]


def upgrade():
    with op.batch_alter_table('client_certificate_relations') as batch_op:
        for name, col_type in _COLUMNS:
            batch_op.add_column(sa.Column(name, col_type(), nullable=True))
        batch_op.add_column(sa.Column('csr_reissue_pending', sa.Boolean(), nullable=False,
                                      server_default=sa.false()))


def downgrade():
    with op.batch_alter_table('client_certificate_relations') as batch_op:
        batch_op.drop_column('csr_reissue_pending')
        for name, _ in reversed(_COLUMNS):
            batch_op.drop_column(name)
