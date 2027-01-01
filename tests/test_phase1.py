"""Integration and security tests for SetuPay Phase 1."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from setupay.app import create_app
from setupay.crypto import (
    GENESIS_PREV_HASH,
    build_payment_token_body,
    encrypt_envelope,
    generate_ed25519_keypair,
    hash_token,
    sign_ed25519,
    verify_offline_packet,
)


def _make_signed_token(
    buyer_priv: str,
    wallet_id: str,
    epoch_id: str,
    counter: int,
    prev_hash: str,
    merchant_id: str,
    amount_paise: int,
    nonce: str,
) -> dict:
    token = build_payment_token_body(
        wallet_id=wallet_id,
        epoch_id=epoch_id,
        counter=counter,
        prev_hash=prev_hash,
        merchant_id=merchant_id,
        amount_paise=amount_paise,
        nonce=nonce,
    )
    token["sig"] = sign_ed25519(buyer_priv, token)
    return token


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    app = create_app(
        db_path=tmp_path / "test_setupay.db",
        backup_dir=tmp_path / "backups",
        rate_limit_per_min=100,
        admin_key="test-admin-secret",
    )
    return TestClient(app)


def test_offline_verification_and_tamper_rejection(client: TestClient) -> None:
    keys = client.get("/keys/public").json()
    buyer_priv, buyer_pub = generate_ed25519_keypair()

    resp = client.post(
        "/wallets/load",
        json={
            "wallet_id": "wallet-rahul",
            "buyer_pubkey": buyer_pub,
            "cap_paise": 100_000,
            "epoch_id": "epoch-1",
        },
    )
    assert resp.status_code == 200
    cert = resp.json()["cert"]

    token = _make_signed_token(
        buyer_priv=buyer_priv,
        wallet_id="wallet-rahul",
        epoch_id="epoch-1",
        counter=1,
        prev_hash=GENESIS_PREV_HASH,
        merchant_id="chai-stall-01",
        amount_paise=20_000,
        nonce="nonce-abc-123",
    )

    ok, reason = verify_offline_packet(
        bank_ed25519_pub_b64u=keys["bank_ed25519_pub"],
        cert=cert,
        token=token,
        expected_nonce="nonce-abc-123",
        expected_merchant_id="chai-stall-01",
        expected_prev_hash=GENESIS_PREV_HASH,
        now_ts=int(time.time()),
    )
    assert ok is True
    assert reason == "ok"

    # Replay against a different merchant nonce must fail offline
    ok_replay, reason_replay = verify_offline_packet(
        bank_ed25519_pub_b64u=keys["bank_ed25519_pub"],
        cert=cert,
        token=token,
        expected_nonce="nonce-different",
        expected_merchant_id="chai-stall-01",
    )
    assert ok_replay is False
    assert reason_replay == "nonce_mismatch"

    # Tampered amount must fail signature check
    tampered = dict(token)
    tampered["amount_paise"] = 1_000
    ok_tamper, reason_tamper = verify_offline_packet(
        bank_ed25519_pub_b64u=keys["bank_ed25519_pub"],
        cert=cert,
        token=tampered,
    )
    assert ok_tamper is False
    assert reason_tamper == "invalid_buyer_signature"


def test_encrypted_relay_idempotency_and_double_spend_fork(client: TestClient) -> None:
    keys = client.get("/keys/public").json()
    buyer_priv, buyer_pub = generate_ed25519_keypair()

    cert = client.post(
        "/wallets/load",
        json={
            "wallet_id": "wallet-anita",
            "buyer_pubkey": buyer_pub,
            "cap_paise": 100_000,
            "epoch_id": "epoch-2027-01",
        },
    ).json()["cert"]

    # Tx 1: ₹200 to shop-a, relayed via E2E encrypted envelope
    t1 = _make_signed_token(
        buyer_priv, "wallet-anita", "epoch-2027-01", 1, GENESIS_PREV_HASH, "shop-a", 20_000, "n1"
    )
    env1 = encrypt_envelope(keys["bank_x25519_pub"], {"cert": cert, "token": t1})

    r1 = client.post("/settle", json={"envelope": env1})
    assert r1.status_code == 200
    assert r1.json()["status"] == "SETTLED"
    assert r1.json()["remaining_paise"] == 80_000

    # Duplicate upload by another bridge node is idempotent
    r1_dup = client.post("/settle", json={"cert": cert, "token": t1})
    assert r1_dup.status_code == 200
    assert r1_dup.json()["status"] == "ALREADY_SETTLED"

    # Tx 2: ₹150 to shop-b
    h1 = hash_token(t1)
    t2 = _make_signed_token(
        buyer_priv, "wallet-anita", "epoch-2027-01", 2, h1, "shop-b", 15_000, "n2"
    )
    r2 = client.post("/settle", json={"cert": cert, "token": t2})
    assert r2.status_code == 200
    assert r2.json()["status"] == "SETTLED"

    # Double-spend attempt: conflicting counter=2 at shop-evil
    t2_fork = _make_signed_token(
        buyer_priv, "wallet-anita", "epoch-2027-01", 2, h1, "shop-evil", 30_000, "n-evil"
    )
    r_fork = client.post("/settle", json={"cert": cert, "token": t2_fork})
    assert r_fork.status_code == 409
    assert r_fork.json()["status"] == "DOUBLE_SPEND_DETECTED"

    # Wallet must now be FROZEN and fraud proof recorded
    w = client.get("/wallets/wallet-anita").json()
    assert w["status"] == "FROZEN"

    # Frozen wallet cannot reload
    reload_resp = client.post(
        "/wallets/load",
        json={
            "wallet_id": "wallet-anita",
            "buyer_pubkey": buyer_pub,
            "cap_paise": 50_000,
            "epoch_id": "epoch-2027-02",
        },
    )
    assert reload_resp.status_code == 403

    # Admin key required for fraud proofs & backup
    assert client.get("/fraud-proofs").status_code == 403
    proofs = client.get(
        "/fraud-proofs", headers={"X-Admin-Key": "test-admin-secret"}
    ).json()["fraud_proofs"]
    assert len(proofs) == 1
    assert proofs[0]["reason"] == "DOUBLE_SPEND_FORK"
    assert proofs[0]["existing_token_json"]["merchant_id"] == "shop-b"
    assert proofs[0]["conflicting_token_json"]["merchant_id"] == "shop-evil"

    # Merchant balances match only genuine settled txs
    assert client.get("/merchants/shop-a").json()["balance_paise"] == 20_000
    assert client.get("/merchants/shop-b").json()["balance_paise"] == 15_000
    assert client.get("/merchants/shop-evil").status_code == 404

    # Backup endpoint works with admin key
    bkp = client.post("/admin/backup", headers={"X-Admin-Key": "test-admin-secret"})
    assert bkp.status_code == 200
    assert bkp.json()["status"] == "backed_up"
