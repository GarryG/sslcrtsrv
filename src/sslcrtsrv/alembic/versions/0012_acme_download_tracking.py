"""ACME certificate download tracking.

- acme_certificates.downloaded_at: first download of the certificate by
  its ACME client. NULL means it was never fetched - scs-acme-server uses
  that to hold back finalize when an account keeps getting certificates it
  never downloads, and to not count such a certificate as replacing the
  one named in `replaces` (RFC 9773 alreadyReplaced).

Revision ID: 0012_acme_download_tracking
Revises: 0011_ari_renewal
"""
import sqlalchemy as sa
from alembic import op

revision = '0012_acme_download_tracking'
down_revision = '0011_ari_renewal'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('acme_certificates') as batch_op:
        batch_op.add_column(sa.Column('downloaded_at', sa.DateTime(), nullable=True))


def downgrade():
    with op.batch_alter_table('acme_certificates') as batch_op:
        batch_op.drop_column('downloaded_at')
