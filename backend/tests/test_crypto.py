"""Unit tests for v3 AEAD crypto, shared secret redaction, and single-use action confirmations."""

from __future__ import annotations

import os
import sys
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

import confirmations
import crypto
import redaction

_TestBase = declarative_base()


class DummyConfirmation(_TestBase):
    __tablename__ = "action_confirmations"

    token_hash = Column(String, primary_key=True)
    user_id = Column(String, nullable=False, index=True)
    connection_id = Column(Integer, nullable=True)
    scan_id = Column(String, nullable=True)
    resource_id = Column(String, nullable=False)
    region = Column(String, nullable=False)
    action_type = Column(String, nullable=False)
    target_type = Column(String, nullable=True)
    is_destructive = Column(Boolean, nullable=False, default=False)
    rollback_note = Column(Text, nullable=True)
    expires_at = Column(DateTime, nullable=False)
    consumed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False)


class TestCryptoV3:
    def test_encrypt_decrypt_roundtrip_and_v3_format(self, monkeypatch):
        monkeypatch.setenv(
            "TUFF_SECRET_ENCRYPTION_KEY", "super-strong-master-key-123456"
        )
        plaintext = "https://hooks.slack.com/services/T01/B02/secret"

        ct1 = crypto.encrypt_secret(plaintext)
        ct2 = crypto.encrypt_secret(plaintext)

        assert ct1.startswith("v3.")
        assert ct2.startswith("v3.")
        assert len(ct1.split(".")) == 3
        assert ct1 != ct2  # random 12-byte GCM nonce per encryption
        assert crypto.decrypt_secret(ct1) == plaintext
        assert crypto.decrypt_secret(ct2) == plaintext

    def test_fallback_to_encryption_key_env(self, monkeypatch):
        monkeypatch.delenv("TUFF_SECRET_ENCRYPTION_KEY", raising=False)
        monkeypatch.setenv("ENCRYPTION_KEY", "fallback-encryption-key-987654")
        assert crypto.crypto_configured() is True
        enc = crypto.encrypt_secret("secret-value")
        assert crypto.decrypt_secret(enc) == "secret-value"

    def test_tampered_ciphertext_and_wrong_key_fail(self, monkeypatch):
        monkeypatch.setenv("TUFF_SECRET_ENCRYPTION_KEY", "primary-key-material-0000001")
        enc = crypto.encrypt_secret("sensitive-token")
        prefix, nonce, ct = enc.split(".")
        tampered = f"{prefix}.{nonce}.{ct[:-2]}AA"

        with pytest.raises(crypto.CryptoError):
            crypto.decrypt_secret(tampered)

        monkeypatch.setenv("TUFF_SECRET_ENCRYPTION_KEY", "different-key-material-00002")
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt_secret(enc)

    def test_rejects_non_v3_empty_and_short_key(self, monkeypatch):
        monkeypatch.setenv("TUFF_SECRET_ENCRYPTION_KEY", "short")
        monkeypatch.delenv("ENCRYPTION_KEY", raising=False)
        assert crypto.crypto_configured() is False
        with pytest.raises(crypto.CryptoError):
            crypto.encrypt_secret("hello")

        monkeypatch.setenv("TUFF_SECRET_ENCRYPTION_KEY", "valid-key-material-123456")
        with pytest.raises(crypto.CryptoError):
            crypto.encrypt_secret("")
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt_secret("v2.aXY=.Y2lwaGVy")
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt_secret("")


class TestRedaction:
    def test_redacts_all_secret_categories(self):
        sample = (
            "aws_key=AKIAIOSFODNN7EXAMPLE sts=ASIAIOSFODNN7EXAMPLE "
            "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY "
            "gh=ghp_1234567890abcdefghij1234567890 "
            "gho=gho_1234567890abcdefghij1234567890 "
            "ghu=ghu_1234567890abcdefghij1234567890 "
            "ghs=ghs_1234567890abcdefghij1234567890 "
            "ghr=ghr_1234567890abcdefghij1234567890 "
            "openai=sk-proj-1234567890abcdefghijklmnop "
            "rzp_l=rzp_live_1234567890abcd rzp_t=rzp_test_1234567890abcd "
            "paypal_client_secret=supersecretpaypal123 "
            "pp_tok=A21AAI1234567890abcdefghijklmnopqrstuvwxyz "
            "slack=https://hooks.slack.com/services/T111/B222/secretToken99 "
            "discord=https://discord.com/api/webhooks/1234567890/abcDEF_123 "
            "db=postgresql://admin:Sup3rPass@ep-1.neon.tech/db "
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig "
            "Authorization: Basic dXNlcjpwYXNzd29yZDEyMw== "
            "normal text: basic configuration looks fine"
        )
        redacted = redaction.redact_secrets_in_text(sample)

        for secret in (
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "ghp_1234567890abcdefghij1234567890",
            "gho_1234567890abcdefghij1234567890",
            "ghu_1234567890abcdefghij1234567890",
            "ghs_1234567890abcdefghij1234567890",
            "ghr_1234567890abcdefghij1234567890",
            "sk-proj-1234567890abcdefghijklmnop",
            "rzp_live_1234567890abcd",
            "rzp_test_1234567890abcd",
            "supersecretpaypal123",
            "A21AAI1234567890abcdefghijklmnopqrstuvwxyz",
            "secretToken99",
            "abcDEF_123",
            "admin:Sup3rPass",
            "eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "dXNlcjpwYXNzd29yZDEyMw==",
        ):
            assert secret not in redacted, f"Secret leaked: {secret}"

        assert "basic configuration looks fine" in redacted
        assert "ep-1.neon.tech/db" in redacted


class TestConfirmations:
    @pytest.fixture()
    def db_session(self):
        engine = create_engine("sqlite:///:memory:")
        _TestBase.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)
        session = Session()
        try:
            yield session
        finally:
            session.close()

    def test_destructive_actions_and_snapshot_notes(self):
        expected = {
            "delete_instance",
            "delete_volume",
            "delete_vpc",
            "delete_rds",
            "delete_nat_gateway",
            "release_eip",
        }
        assert expected.issubset(confirmations.DESTRUCTIVE_ACTIONS)
        for act in expected:
            assert confirmations.is_destructive(act) is True
        assert confirmations.is_destructive("stop_instance") is False

        for no_snap in ("delete_vpc", "delete_nat_gateway", "release_eip"):
            avail, note = confirmations.snapshot_info(no_snap)
            assert avail is False
            assert "NO snapshot rollback" in note

        for has_snap in ("delete_instance", "delete_volume", "delete_rds"):
            avail, note = confirmations.snapshot_info(has_snap)
            assert avail is True
            assert "snapshot" in note.lower()

    def test_issue_and_single_use_consume(self, db_session):
        issued = confirmations.issue_confirmation(
            db_session,
            user_id="user-1",
            resource_id="eipalloc-0abc123",
            region="us-east-1",
            action_type="release_eip",
            target_type="elastic_ip",
            connection_id=7,
            scan_id="scan-xyz",
            model=DummyConfirmation,
        )
        token = issued["confirmation_token"]
        assert issued["is_destructive"] is True
        assert issued["snapshot_available"] is False
        assert "NO snapshot rollback" in issued["rollback_note"]

        # Only SHA-256 hash stored, never plaintext token.
        stored = db_session.query(DummyConfirmation).one()
        assert stored.token_hash == confirmations.hash_confirmation_token(token)
        assert stored.token_hash != token
        assert stored.consumed_at is None

        # Wrong binding fails and does not consume token.
        with pytest.raises(confirmations.ConfirmationError):
            confirmations.consume_confirmation(
                db_session,
                token,
                "user-2",
                "eipalloc-0abc123",
                "us-east-1",
                "release_eip",
                "elastic_ip",
                connection_id=7,
                model=DummyConfirmation,
            )
        with pytest.raises(confirmations.ConfirmationError):
            confirmations.consume_confirmation(
                db_session,
                token,
                "user-1",
                "eipalloc-OTHER",
                "us-east-1",
                "release_eip",
                "elastic_ip",
                connection_id=7,
                model=DummyConfirmation,
            )
        with pytest.raises(confirmations.ConfirmationError):
            confirmations.consume_confirmation(
                db_session,
                token,
                "user-1",
                "eipalloc-0abc123",
                "us-east-1",
                "release_eip",
                "elastic_ip",
                connection_id=8,
                model=DummyConfirmation,
            )
        with pytest.raises(confirmations.ConfirmationError):
            confirmations.consume_confirmation(
                db_session,
                token,
                "user-1",
                "eipalloc-0abc123",
                "us-east-1",
                "release_eip",
                "elastic_ip",
                connection_id=None,
                model=DummyConfirmation,
            )

        db_session.refresh(stored)
        assert stored.consumed_at is None

        # Correct consumption succeeds exactly once.
        consumed = confirmations.consume_confirmation(
            db_session,
            token,
            "user-1",
            "eipalloc-0abc123",
            "us-east-1",
            "release_eip",
            "elastic_ip",
            connection_id=7,
            model=DummyConfirmation,
        )
        assert consumed["connection_id"] == 7
        assert consumed["scan_id"] == "scan-xyz"
        assert consumed["consumed_at"] is not None

        # Replay rejected.
        with pytest.raises(confirmations.ConfirmationError):
            confirmations.consume_confirmation(
                db_session,
                token,
                "user-1",
                "eipalloc-0abc123",
                "us-east-1",
                "release_eip",
                "elastic_ip",
                connection_id=7,
                model=DummyConfirmation,
            )

    def test_connection_id_none_binding(self, db_session):
        issued = confirmations.issue_confirmation(
            db_session,
            user_id="user-1",
            resource_id="sg-0abc123",
            region="us-east-1",
            action_type="revoke_sg_ingress",
            connection_id=None,
            model=DummyConfirmation,
        )
        token = issued["confirmation_token"]
        stored = db_session.query(DummyConfirmation).one()

        # Non-None connection_id must not match a None-bound token and must leave it unconsumed.
        with pytest.raises(confirmations.ConfirmationError):
            confirmations.consume_confirmation(
                db_session,
                token,
                "user-1",
                "sg-0abc123",
                "us-east-1",
                "revoke_sg_ingress",
                connection_id=1,
                model=DummyConfirmation,
            )
        db_session.refresh(stored)
        assert stored.consumed_at is None

        # Matching None connection_id succeeds.
        consumed = confirmations.consume_confirmation(
            db_session,
            token,
            "user-1",
            "sg-0abc123",
            "us-east-1",
            "revoke_sg_ingress",
            connection_id=None,
            model=DummyConfirmation,
        )
        assert consumed["connection_id"] is None
        assert consumed["consumed_at"] is not None

    def test_expired_token_rejected(self, db_session):
        past = datetime.now(UTC).replace(tzinfo=None) - timedelta(seconds=310)
        with patch.object(confirmations, "_utcnow", return_value=past):
            issued = confirmations.issue_confirmation(
                db_session,
                user_id="user-1",
                resource_id="vol-123",
                region="us-west-2",
                action_type="delete_volume",
                model=DummyConfirmation,
            )

        with pytest.raises(confirmations.ConfirmationError):
            confirmations.consume_confirmation(
                db_session,
                issued["confirmation_token"],
                "user-1",
                "vol-123",
                "us-west-2",
                "delete_volume",
                model=DummyConfirmation,
            )
