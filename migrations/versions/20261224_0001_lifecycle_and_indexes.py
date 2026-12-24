"""Create baseline schema and add asset context and finding lifecycle fields."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect, text

revision = "20261224_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    tables = set(inspect(bind).get_table_names())

    if "assets" not in tables:
        op.create_table(
            "assets",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("external_id", sa.String(128), nullable=False),
            sa.Column("hostname", sa.String(253), nullable=False),
            sa.Column("environment", sa.String(32), nullable=False, server_default="unknown"),
            sa.Column("criticality", sa.Integer(), nullable=False, server_default="3"),
            sa.Column("internet_exposed", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("asset_type", sa.String(64), nullable=True),
            sa.Column("operating_system", sa.String(128), nullable=True),
            sa.Column("owner", sa.String(128), nullable=True),
            sa.Column("business_unit", sa.String(128), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("external_id", name="uq_assets_external_id"),
        )
    else:
        existing_assets = {column["name"] for column in inspect(bind).get_columns("assets")}
        for name, column_type in (
            ("asset_type", sa.String(64)),
            ("operating_system", sa.String(128)),
            ("owner", sa.String(128)),
            ("business_unit", sa.String(128)),
        ):
            if name not in existing_assets:
                op.add_column("assets", sa.Column(name, column_type, nullable=True))

    if "findings" not in set(inspect(bind).get_table_names()):
        op.create_table(
            "findings",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("asset_id", sa.String(36), sa.ForeignKey("assets.id"), nullable=False),
            sa.Column("cve_id", sa.String(20), nullable=False),
            sa.Column("cvss_score", sa.Float(), nullable=True),
            sa.Column("known_exploited", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("source", sa.String(64), nullable=False, server_default="manual"),
            sa.Column("source_ref", sa.String(256), nullable=True),
            sa.Column("opened_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("detected_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("remediated_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("fixed_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("asset_id", "cve_id", name="uq_finding_asset_cve"),
        )
    else:
        existing_findings = {column["name"] for column in inspect(bind).get_columns("findings")}
        for name in ("opened_at", "detected_at", "remediated_at", "fixed_at"):
            if name not in existing_findings:
                op.add_column("findings", sa.Column(name, sa.DateTime(timezone=True), nullable=True))
        bind.execute(
            text("UPDATE findings SET opened_at = COALESCE(opened_at, observed_at), "
                 "detected_at = COALESCE(detected_at, observed_at)")
        )

    indexes = (
        ("assets", "ix_assets_external_id", ["external_id"], True),
        ("assets", "ix_assets_hostname", ["hostname"], False),
        ("assets", "ix_assets_hostname_id", ["hostname", "id"], False),
        ("assets", "ix_assets_environment", ["environment"], False),
        ("assets", "ix_assets_internet_exposed", ["internet_exposed"], False),
        ("findings", "ix_findings_asset_id", ["asset_id"], False),
        ("findings", "ix_findings_cve_id", ["cve_id"], False),
        ("findings", "ix_findings_asset_observed", ["asset_id", "observed_at"], False),
        ("findings", "ix_findings_observed_id", ["observed_at", "id"], False),
        ("findings", "ix_findings_detected_at", ["detected_at"], False),
        ("findings", "ix_findings_fixed_at", ["fixed_at"], False),
    )
    for table, name, columns, unique in indexes:
        existing = {index["name"] for index in inspect(bind).get_indexes(table)}
        if name not in existing:
            op.create_index(name, table, columns, unique=unique)


def downgrade() -> None:
    bind = op.get_bind()
    for table, names in (
        ("findings", ("ix_findings_fixed_at", "ix_findings_detected_at", "ix_findings_observed_id", "ix_findings_asset_observed", "ix_findings_cve_id", "ix_findings_asset_id")),
        ("assets", ("ix_assets_internet_exposed", "ix_assets_environment", "ix_assets_hostname_id", "ix_assets_hostname", "ix_assets_external_id")),
    ):
        existing = {index["name"] for index in inspect(bind).get_indexes(table)}
        for name in names:
            if name in existing:
                op.drop_index(name, table_name=table)
    for table, names in (
        ("findings", ("fixed_at", "remediated_at", "detected_at", "opened_at")),
        ("assets", ("business_unit", "owner", "operating_system", "asset_type")),
    ):
        columns = {column["name"] for column in inspect(bind).get_columns(table)}
        for name in names:
            if name in columns:
                with op.batch_alter_table(table) as batch:
                    batch.drop_column(name)
