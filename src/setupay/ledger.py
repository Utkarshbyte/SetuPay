"""Atomic SQLite settlement ledger and fraud-proof store for SetuPay."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from .crypto import (
    GENESIS_PREV_HASH,
    MAX_OFFLINE_TX_PAISE,
    MAX_OFFLINE_WALLET_PAISE,
    build_cert_body,
    canonical_json_bytes,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    hash_token,
    sign_ed25519,
    verify_offline_packet,
)


class SettlementLedger:
    """Thread-safe, atomic SQLite ledger for SetuPay offline settlement."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS bank_keys (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    ed25519_priv TEXT NOT NULL,
                    ed25519_pub TEXT NOT NULL,
                    x25519_priv TEXT NOT NULL,
                    x25519_pub TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS wallets (
                    wallet_id TEXT PRIMARY KEY,
                    buyer_pubkey TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    epoch_id TEXT NOT NULL,
                    cap_paise INTEGER NOT NULL,
                    spent_paise INTEGER NOT NULL DEFAULT 0,
                    last_counter INTEGER NOT NULL DEFAULT 0,
                    last_token_hash TEXT NOT NULL,
                    cert_json TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS merchants (
                    merchant_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    balance_paise INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settlements (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    wallet_id TEXT NOT NULL,
                    epoch_id TEXT NOT NULL,
                    counter INTEGER NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    prev_hash TEXT NOT NULL,
                    merchant_id TEXT NOT NULL,
                    amount_paise INTEGER NOT NULL,
                    nonce TEXT NOT NULL,
                    token_json TEXT NOT NULL,
                    settled_at INTEGER NOT NULL,
                    UNIQUE(wallet_id, epoch_id, counter)
                );

                CREATE TABLE IF NOT EXISTS fraud_proofs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    wallet_id TEXT NOT NULL,
                    epoch_id TEXT NOT NULL,
                    counter INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    existing_token_json TEXT,
                    conflicting_token_json TEXT NOT NULL,
                    detected_at INTEGER NOT NULL
                );
                """
            )
            row = conn.execute("SELECT id FROM bank_keys WHERE id = 1").fetchone()
            if row is None:
                ed_priv, ed_pub = generate_ed25519_keypair()
                x_priv, x_pub = generate_x25519_keypair()
                conn.execute(
                    """
                    INSERT INTO bank_keys (id, ed25519_priv, ed25519_pub, x25519_priv, x25519_pub, created_at)
                    VALUES (1, ?, ?, ?, ?, ?)
                    """,
                    (ed_priv, ed_pub, x_priv, x_pub, int(time.time())),
                )

    def get_public_keys(self) -> dict[str, str]:
        """Return the bank's public Ed25519 and X25519 keys."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT ed25519_pub, x25519_pub FROM bank_keys WHERE id = 1"
            ).fetchone()
            assert row is not None
            return {
                "bank_ed25519_pub": row["ed25519_pub"],
                "bank_x25519_pub": row["x25519_pub"],
            }

    def _get_bank_private_keys(self, conn: sqlite3.Connection) -> tuple[str, str, str]:
        row = conn.execute(
            "SELECT ed25519_priv, ed25519_pub, x25519_priv FROM bank_keys WHERE id = 1"
        ).fetchone()
        assert row is not None
        return row["ed25519_priv"], row["ed25519_pub"], row["x25519_priv"]

    def load_wallet(
        self,
        wallet_id: str,
        buyer_pubkey: str,
        cap_paise: int,
        epoch_id: str,
        ttl_seconds: int = 7 * 24 * 3600,
    ) -> dict[str, Any]:
        """Fund/initialize an offline wallet epoch and issue a Bank-signed Spend-Authority Cert."""
        if cap_paise <= 0 or cap_paise > MAX_OFFLINE_WALLET_PAISE:
            raise ValueError(f"cap_paise must be between 1 and {MAX_OFFLINE_WALLET_PAISE}")

        now = int(time.time())
        expires_at = now + ttl_seconds

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT status FROM wallets WHERE wallet_id = ?",
                    (wallet_id,),
                ).fetchone()
                if existing is not None and existing["status"] == "FROZEN":
                    raise PermissionError("wallet_frozen_due_to_fraud")

                ed_priv, _, _ = self._get_bank_private_keys(conn)
                cert = build_cert_body(
                    wallet_id=wallet_id,
                    buyer_pubkey=buyer_pubkey,
                    cap_paise=cap_paise,
                    max_tx_paise=min(MAX_OFFLINE_TX_PAISE, cap_paise),
                    epoch_id=epoch_id,
                    expires_at=expires_at,
                )
                cert["sig"] = sign_ed25519(ed_priv, cert)
                cert_json = canonical_json_bytes(cert).decode("utf-8")

                conn.execute(
                    """
                    INSERT INTO wallets (
                        wallet_id, buyer_pubkey, status, epoch_id, cap_paise,
                        spent_paise, last_counter, last_token_hash, cert_json, expires_at, updated_at
                    ) VALUES (?, ?, 'ACTIVE', ?, ?, 0, 0, ?, ?, ?, ?)
                    ON CONFLICT(wallet_id) DO UPDATE SET
                        buyer_pubkey = excluded.buyer_pubkey,
                        epoch_id = excluded.epoch_id,
                        cap_paise = excluded.cap_paise,
                        spent_paise = 0,
                        last_counter = 0,
                        last_token_hash = excluded.last_token_hash,
                        cert_json = excluded.cert_json,
                        expires_at = excluded.expires_at,
                        updated_at = excluded.updated_at
                    """,
                    (
                        wallet_id,
                        buyer_pubkey,
                        epoch_id,
                        cap_paise,
                        GENESIS_PREV_HASH,
                        cert_json,
                        expires_at,
                        now,
                    ),
                )
                conn.execute("COMMIT")
                return cert
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def settle_packet(self, cert: dict[str, Any], token: dict[str, Any]) -> dict[str, Any]:
        """Atomically verify and settle a signed offline payment packet."""
        now = int(time.time())
        with self._connect() as conn:
            _, ed_pub, _ = self._get_bank_private_keys(conn)
            ok, reason = verify_offline_packet(
                bank_ed25519_pub_b64u=ed_pub,
                cert=cert,
                token=token,
                now_ts=now,
            )
            if not ok:
                return {"status": "REJECTED", "reason": reason}

            wallet_id = token["wallet_id"]
            epoch_id = token["epoch_id"]
            counter = token["counter"]
            merchant_id = token["merchant_id"]
            amount_paise = token["amount_paise"]
            token_hash = hash_token(token)
            token_json = canonical_json_bytes(token).decode("utf-8")

            conn.execute("BEGIN IMMEDIATE")
            try:
                wallet = conn.execute(
                    "SELECT * FROM wallets WHERE wallet_id = ?",
                    (wallet_id,),
                ).fetchone()
                if wallet is None:
                    conn.execute("ROLLBACK")
                    return {"status": "REJECTED", "reason": "unknown_wallet"}

                if wallet["epoch_id"] != epoch_id:
                    conn.execute("ROLLBACK")
                    return {"status": "REJECTED", "reason": "epoch_mismatch"}

                existing_tx = conn.execute(
                    """
                    SELECT token_hash, token_json FROM settlements
                    WHERE wallet_id = ? AND epoch_id = ? AND counter = ?
                    """,
                    (wallet_id, epoch_id, counter),
                ).fetchone()

                if existing_tx is not None:
                    if existing_tx["token_hash"] == token_hash:
                        conn.execute("COMMIT")
                        return {
                            "status": "ALREADY_SETTLED",
                            "token_hash": token_hash,
                            "wallet_id": wallet_id,
                            "counter": counter,
                        }
                    # Double-spend fork detected: same (wallet_id, epoch_id, counter) with different token!
                    conn.execute(
                        """
                        INSERT INTO fraud_proofs (
                            wallet_id, epoch_id, counter, reason,
                            existing_token_json, conflicting_token_json, detected_at
                        ) VALUES (?, ?, ?, 'DOUBLE_SPEND_FORK', ?, ?, ?)
                        """,
                        (
                            wallet_id,
                            epoch_id,
                            counter,
                            existing_tx["token_json"],
                            token_json,
                            now,
                        ),
                    )
                    conn.execute(
                        "UPDATE wallets SET status = 'FROZEN', updated_at = ? WHERE wallet_id = ?",
                        (now, wallet_id),
                    )
                    conn.execute("COMMIT")
                    return {
                        "status": "DOUBLE_SPEND_DETECTED",
                        "reason": "forked_counter_replay",
                        "wallet_id": wallet_id,
                        "epoch_id": epoch_id,
                        "counter": counter,
                        "existing_token": json.loads(existing_tx["token_json"]),
                        "conflicting_token": token,
                    }

                if wallet["status"] == "FROZEN":
                    conn.execute("ROLLBACK")
                    return {"status": "REJECTED", "reason": "wallet_frozen"}

                expected_counter = wallet["last_counter"] + 1
                if counter > expected_counter:
                    conn.execute("ROLLBACK")
                    return {
                        "status": "REJECTED",
                        "reason": "out_of_order_counter",
                        "expected_counter": expected_counter,
                    }

                if token["prev_hash"] != wallet["last_token_hash"]:
                    conn.execute(
                        """
                        INSERT INTO fraud_proofs (
                            wallet_id, epoch_id, counter, reason,
                            existing_token_json, conflicting_token_json, detected_at
                        ) VALUES (?, ?, ?, 'BROKEN_HASH_CHAIN', NULL, ?, ?)
                        """,
                        (wallet_id, epoch_id, counter, token_json, now),
                    )
                    conn.execute(
                        "UPDATE wallets SET status = 'FROZEN', updated_at = ? WHERE wallet_id = ?",
                        (now, wallet_id),
                    )
                    conn.execute("COMMIT")
                    return {
                        "status": "FRAUD_DETECTED",
                        "reason": "broken_hash_chain",
                        "wallet_id": wallet_id,
                        "counter": counter,
                    }

                new_spent = wallet["spent_paise"] + amount_paise
                if new_spent > wallet["cap_paise"]:
                    conn.execute(
                        """
                        INSERT INTO fraud_proofs (
                            wallet_id, epoch_id, counter, reason,
                            existing_token_json, conflicting_token_json, detected_at
                        ) VALUES (?, ?, ?, 'OVER_CAP', NULL, ?, ?)
                        """,
                        (wallet_id, epoch_id, counter, token_json, now),
                    )
                    conn.execute(
                        "UPDATE wallets SET status = 'FROZEN', updated_at = ? WHERE wallet_id = ?",
                        (now, wallet_id),
                    )
                    conn.execute("COMMIT")
                    return {
                        "status": "FRAUD_DETECTED",
                        "reason": "exceeds_epoch_cap",
                        "wallet_id": wallet_id,
                        "counter": counter,
                    }

                conn.execute(
                    """
                    INSERT INTO settlements (
                        wallet_id, epoch_id, counter, token_hash, prev_hash,
                        merchant_id, amount_paise, nonce, token_json, settled_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        wallet_id,
                        epoch_id,
                        counter,
                        token_hash,
                        token["prev_hash"],
                        merchant_id,
                        amount_paise,
                        token["nonce"],
                        token_json,
                        now,
                    ),
                )
                conn.execute(
                    """
                    UPDATE wallets
                    SET spent_paise = ?, last_counter = ?, last_token_hash = ?, updated_at = ?
                    WHERE wallet_id = ?
                    """,
                    (new_spent, counter, token_hash, now, wallet_id),
                )
                conn.execute(
                    """
                    INSERT INTO merchants (merchant_id, name, balance_paise, created_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(merchant_id) DO UPDATE SET
                        balance_paise = balance_paise + excluded.balance_paise
                    """,
                    (merchant_id, merchant_id, amount_paise, now),
                )
                conn.execute("COMMIT")
                return {
                    "status": "SETTLED",
                    "token_hash": token_hash,
                    "wallet_id": wallet_id,
                    "merchant_id": merchant_id,
                    "amount_paise": amount_paise,
                    "counter": counter,
                    "remaining_paise": wallet["cap_paise"] - new_spent,
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get_x25519_private_key(self) -> str:
        """Retrieve server-side X25519 private key for decrypting relay envelopes."""
        with self._connect() as conn:
            _, _, x_priv = self._get_bank_private_keys(conn)
            return x_priv

    def get_wallet_status(self, wallet_id: str) -> dict[str, Any] | None:
        """Fetch current wallet state."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT wallet_id, status, epoch_id, cap_paise, spent_paise,
                       last_counter, last_token_hash, expires_at, updated_at
                FROM wallets WHERE wallet_id = ?
                """,
                (wallet_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def get_merchant_balance(self, merchant_id: str) -> dict[str, Any] | None:
        """Fetch merchant settlement balance."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT merchant_id, name, balance_paise, created_at FROM merchants WHERE merchant_id = ?",
                (merchant_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_merchant_settlements(
        self, merchant_id: str, limit: int = 50
    ) -> list[dict[str, Any]]:
        """List settled offline transactions for a given merchant."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, wallet_id, epoch_id, counter, token_hash,
                       amount_paise, nonce, settled_at
                FROM settlements
                WHERE merchant_id = ?
                ORDER BY id DESC LIMIT ?
                """,
                (merchant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def reconcile_wallet(self, wallet_id: str) -> dict[str, Any]:
        """Close an active wallet epoch and compute refundable unspent balance."""
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                wallet = conn.execute(
                    "SELECT * FROM wallets WHERE wallet_id = ?",
                    (wallet_id,),
                ).fetchone()
                if wallet is None:
                    conn.execute("ROLLBACK")
                    raise KeyError("wallet_not_found")
                if wallet["status"] == "FROZEN":
                    conn.execute("ROLLBACK")
                    raise PermissionError("wallet_frozen_due_to_fraud")

                refundable_paise = max(0, wallet["cap_paise"] - wallet["spent_paise"])
                conn.execute(
                    """
                    UPDATE wallets
                    SET cap_paise = spent_paise, expires_at = ?, updated_at = ?
                    WHERE wallet_id = ?
                    """,
                    (now, now, wallet_id),
                )
                conn.execute("COMMIT")
                return {
                    "wallet_id": wallet_id,
                    "epoch_id": wallet["epoch_id"],
                    "spent_paise": wallet["spent_paise"],
                    "refunded_paise": refundable_paise,
                    "reconciled_at": now,
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_fraud_proofs(self, limit: int = 50) -> list[dict[str, Any]]:
        """List recorded cryptographic fraud proofs."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, wallet_id, epoch_id, counter, reason,
                       existing_token_json, conflicting_token_json, detected_at
                FROM fraud_proofs ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                if item["existing_token_json"]:
                    item["existing_token_json"] = json.loads(item["existing_token_json"])
                item["conflicting_token_json"] = json.loads(item["conflicting_token_json"])
                results.append(item)
            return results

    def backup_database(self, backup_dir: str | Path) -> Path:
        """Create a consistent online SQLite backup file."""
        target_dir = Path(backup_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        backup_file = target_dir / f"setupay-backup-{int(time.time())}.db"
        with self._connect() as src, sqlite3.connect(backup_file) as dst:
            src.backup(dst)
        return backup_file
