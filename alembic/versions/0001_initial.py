"""initial schema — all tables for every auth phase

Revision ID: 0001_initial
Revises:
Create Date: 2026-04-19

A single migration creating every table up-front. The plan builds phases
independently but shares one schema, so doing one Alembic revision covering all
of them keeps setup simple.
"""

from collections.abc import Sequence
from typing import Union

import sqlalchemy as sa

from alembic import op

revision: str = "0001_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("hashed_password", sa.String(255), nullable=True),
        sa.Column("digest_ha1", sa.String(64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    op.create_index("ix_users_username", "users", ["username"], unique=True)

    op.create_table(
        "used_nonces",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("context", sa.String(32), nullable=False),
        sa.Column("nonce", sa.String(256), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("context", "nonce", name="uq_nonce_per_context"),
    )
    op.create_index("ix_used_nonces_context", "used_nonces", ["context"])
    op.create_index("ix_used_nonces_nonce", "used_nonces", ["nonce"])
    op.create_index("ix_used_nonces_expires_at", "used_nonces", ["expires_at"])

    op.create_table(
        "opaque_tokens",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token_hash", sa.String(128), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_opaque_tokens_token_hash", "opaque_tokens", ["token_hash"], unique=True)

    op.create_table(
        "api_keys",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("key_id", sa.String(64), nullable=False),
        sa.Column("secret_hash", sa.String(128), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("scopes", sa.String(512), nullable=False, server_default=""),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_api_keys_key_id", "api_keys", ["key_id"], unique=True)

    op.create_table(
        "hawk_credentials",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("hawk_id", sa.String(64), nullable=False),
        sa.Column("hawk_key", sa.String(128), nullable=False),
        sa.Column("algorithm", sa.String(16), nullable=False, server_default="sha256"),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
    )
    op.create_index("ix_hawk_credentials_hawk_id", "hawk_credentials", ["hawk_id"], unique=True)

    op.create_table(
        "aws_credentials",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("access_key_id", sa.String(32), nullable=False),
        sa.Column("secret_access_key", sa.String(128), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
    )
    op.create_index("ix_aws_credentials_access_key_id", "aws_credentials", ["access_key_id"], unique=True)

    op.create_table(
        "edgegrid_credentials",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("client_token", sa.String(128), nullable=False),
        sa.Column("access_token", sa.String(128), nullable=False),
        sa.Column("client_secret", sa.String(128), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
    )
    op.create_index(
        "ix_edgegrid_credentials_client_token",
        "edgegrid_credentials",
        ["client_token"],
        unique=True,
    )

    op.create_table(
        "asap_keys",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("kid", sa.String(255), nullable=False),
        sa.Column("issuer", sa.String(128), nullable=False),
        sa.Column("public_key_pem", sa.Text(), nullable=False),
        sa.Column("private_key_pem", sa.Text(), nullable=False),
    )
    op.create_index("ix_asap_keys_kid", "asap_keys", ["kid"], unique=True)

    op.create_table(
        "oauth1_clients",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("client_key", sa.String(64), nullable=False),
        sa.Column("client_secret", sa.String(128), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("callback_url", sa.String(512), nullable=False),
    )
    op.create_index("ix_oauth1_clients_client_key", "oauth1_clients", ["client_key"], unique=True)

    op.create_table(
        "oauth1_request_tokens",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token", sa.String(64), nullable=False),
        sa.Column("token_secret", sa.String(128), nullable=False),
        sa.Column(
            "client_key",
            sa.String(64),
            sa.ForeignKey("oauth1_clients.client_key"),
            nullable=False,
        ),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("verifier", sa.String(64), nullable=True),
        sa.Column("used", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_oauth1_request_tokens_token", "oauth1_request_tokens", ["token"], unique=True)

    op.create_table(
        "oauth1_access_tokens",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token", sa.String(64), nullable=False),
        sa.Column("token_secret", sa.String(128), nullable=False),
        sa.Column(
            "client_key",
            sa.String(64),
            sa.ForeignKey("oauth1_clients.client_key"),
            nullable=False,
        ),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_oauth1_access_tokens_token", "oauth1_access_tokens", ["token"], unique=True)

    op.create_table(
        "oauth2_clients",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("client_id", sa.String(64), nullable=False),
        sa.Column("client_secret_hash", sa.String(255), nullable=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("redirect_uris", sa.Text(), nullable=False),
        sa.Column("allowed_grant_types", sa.Text(), nullable=False),
        sa.Column("allowed_scopes", sa.Text(), nullable=False),
        sa.Column("is_confidential", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.create_index("ix_oauth2_clients_client_id", "oauth2_clients", ["client_id"], unique=True)

    op.create_table(
        "oauth2_auth_codes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("code", sa.String(64), nullable=False),
        sa.Column("client_id", sa.String(64), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("redirect_uri", sa.String(512), nullable=False),
        sa.Column("scope", sa.String(512), nullable=False),
        sa.Column("code_challenge", sa.String(128), nullable=False),
        sa.Column("code_challenge_method", sa.String(8), nullable=False, server_default="S256"),
        sa.Column("used", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_oauth2_auth_codes_code", "oauth2_auth_codes", ["code"], unique=True)
    op.create_index("ix_oauth2_auth_codes_client_id", "oauth2_auth_codes", ["client_id"])

    op.create_table(
        "oauth2_tokens",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("access_token_hash", sa.String(128), nullable=False),
        sa.Column("refresh_token_hash", sa.String(128), nullable=True),
        sa.Column("client_id", sa.String(64), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("scope", sa.String(512), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_oauth2_tokens_access_token_hash",
        "oauth2_tokens",
        ["access_token_hash"],
        unique=True,
    )
    op.create_index(
        "ix_oauth2_tokens_refresh_token_hash",
        "oauth2_tokens",
        ["refresh_token_hash"],
        unique=True,
    )
    op.create_index("ix_oauth2_tokens_client_id", "oauth2_tokens", ["client_id"])

    op.create_table(
        "federated_identities",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("provider_user_id", sa.String(128), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("access_token", sa.String(2048), nullable=False),
        sa.Column("refresh_token", sa.String(2048), nullable=True),
        sa.UniqueConstraint("provider", "provider_user_id", name="uq_provider_user"),
    )


def downgrade() -> None:
    op.drop_table("federated_identities")
    op.drop_index("ix_oauth2_tokens_client_id", table_name="oauth2_tokens")
    op.drop_index("ix_oauth2_tokens_refresh_token_hash", table_name="oauth2_tokens")
    op.drop_index("ix_oauth2_tokens_access_token_hash", table_name="oauth2_tokens")
    op.drop_table("oauth2_tokens")
    op.drop_index("ix_oauth2_auth_codes_client_id", table_name="oauth2_auth_codes")
    op.drop_index("ix_oauth2_auth_codes_code", table_name="oauth2_auth_codes")
    op.drop_table("oauth2_auth_codes")
    op.drop_index("ix_oauth2_clients_client_id", table_name="oauth2_clients")
    op.drop_table("oauth2_clients")
    op.drop_index("ix_oauth1_access_tokens_token", table_name="oauth1_access_tokens")
    op.drop_table("oauth1_access_tokens")
    op.drop_index("ix_oauth1_request_tokens_token", table_name="oauth1_request_tokens")
    op.drop_table("oauth1_request_tokens")
    op.drop_index("ix_oauth1_clients_client_key", table_name="oauth1_clients")
    op.drop_table("oauth1_clients")
    op.drop_index("ix_asap_keys_kid", table_name="asap_keys")
    op.drop_table("asap_keys")
    op.drop_index("ix_edgegrid_credentials_client_token", table_name="edgegrid_credentials")
    op.drop_table("edgegrid_credentials")
    op.drop_index("ix_aws_credentials_access_key_id", table_name="aws_credentials")
    op.drop_table("aws_credentials")
    op.drop_index("ix_hawk_credentials_hawk_id", table_name="hawk_credentials")
    op.drop_table("hawk_credentials")
    op.drop_index("ix_api_keys_key_id", table_name="api_keys")
    op.drop_table("api_keys")
    op.drop_index("ix_opaque_tokens_token_hash", table_name="opaque_tokens")
    op.drop_table("opaque_tokens")
    op.drop_index("ix_used_nonces_expires_at", table_name="used_nonces")
    op.drop_index("ix_used_nonces_nonce", table_name="used_nonces")
    op.drop_index("ix_used_nonces_context", table_name="used_nonces")
    op.drop_table("used_nonces")
    op.drop_index("ix_users_username", table_name="users")
    op.drop_index("ix_users_email", table_name="users")
    op.drop_table("users")
