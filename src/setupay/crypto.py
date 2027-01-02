"""Canonical cryptographic primitives for SetuPay offline payments."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import zlib
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

GENESIS_PREV_HASH = "0" * 64
MAX_OFFLINE_TX_PAISE = 50_000  # ₹500.00 (RBI offline per-tx cap)
MAX_OFFLINE_WALLET_PAISE = 200_000  # ₹2,000.00 (RBI offline wallet cap)
_ENVELOPE_INFO = b"setupay-envelope-v1"


def b64u_encode(data: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    """Decode unpadded URL-safe base64 string into bytes."""
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize a dict into deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate an Ed25519 keypair encoded as (private_b64u, public_b64u)."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return b64u_encode(priv_raw), b64u_encode(pub_raw)


def sign_ed25519(private_b64u: str, payload: dict[str, Any]) -> str:
    """Sign a canonical JSON payload (excluding any 'sig' field) with Ed25519."""
    body = {k: v for k, v in payload.items() if k != "sig"}
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(b64u_decode(private_b64u))
    sig = priv.sign(canonical_json_bytes(body))
    return b64u_encode(sig)


def verify_ed25519(public_b64u: str, payload: dict[str, Any], sig_b64u: str) -> bool:
    """Verify an Ed25519 signature over a canonical JSON payload (excluding 'sig')."""
    try:
        body = {k: v for k, v in payload.items() if k != "sig"}
        pub = ed25519.Ed25519PublicKey.from_public_bytes(b64u_decode(public_b64u))
        pub.verify(b64u_decode(sig_b64u), canonical_json_bytes(body))
        return True
    except (InvalidSignature, ValueError):
        return False


def generate_x25519_keypair() -> tuple[str, str]:
    """Generate an X25519 keypair encoded as (private_b64u, public_b64u)."""
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return b64u_encode(priv_raw), b64u_encode(pub_raw)


def _derive_aes_key(shared_secret: bytes, epk_raw: bytes, recipient_pub_raw: bytes) -> bytes:
    """Derive a 256-bit AES-GCM key bound to both ephemeral and recipient public keys."""
    salt = epk_raw + recipient_pub_raw
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=_ENVELOPE_INFO,
    ).derive(shared_secret)


def encrypt_envelope(
    recipient_x25519_pub_b64u: str,
    payload: dict[str, Any],
    aad: bytes = b"",
) -> dict[str, str]:
    """Encrypt a payload using ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM."""
    recipient_pub_raw = b64u_decode(recipient_x25519_pub_b64u)
    recipient_pub = x25519.X25519PublicKey.from_public_bytes(recipient_pub_raw)

    ephemeral_priv = x25519.X25519PrivateKey.generate()
    ephemeral_pub_raw = ephemeral_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    shared_secret = ephemeral_priv.exchange(recipient_pub)
    aes_key = _derive_aes_key(shared_secret, ephemeral_pub_raw, recipient_pub_raw)

    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, canonical_json_bytes(payload), aad)

    return {
        "epk": b64u_encode(ephemeral_pub_raw),
        "nonce": b64u_encode(nonce),
        "ct": b64u_encode(ciphertext),
    }


def decrypt_envelope(
    recipient_x25519_priv_b64u: str,
    envelope: dict[str, str],
    aad: bytes = b"",
) -> dict[str, Any]:
    """Decrypt an X25519 + AES-256-GCM envelope back into its JSON dictionary."""
    recipient_priv = x25519.X25519PrivateKey.from_private_bytes(
        b64u_decode(recipient_x25519_priv_b64u)
    )
    recipient_pub_raw = recipient_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    epk_raw = b64u_decode(envelope["epk"])
    ephemeral_pub = x25519.X25519PublicKey.from_public_bytes(epk_raw)

    shared_secret = recipient_priv.exchange(ephemeral_pub)
    aes_key = _derive_aes_key(shared_secret, epk_raw, recipient_pub_raw)

    plaintext = AESGCM(aes_key).decrypt(
        b64u_decode(envelope["nonce"]),
        b64u_decode(envelope["ct"]),
        aad,
    )
    return json.loads(plaintext.decode("utf-8"))


def build_cert_body(
    wallet_id: str,
    buyer_pubkey: str,
    cap_paise: int,
    max_tx_paise: int,
    epoch_id: str,
    expires_at: int,
) -> dict[str, Any]:
    """Construct the canonical Spend-Authority Certificate body."""
    return {
        "wallet_id": wallet_id,
        "buyer_pubkey": buyer_pubkey,
        "cap_paise": cap_paise,
        "max_tx_paise": max_tx_paise,
        "epoch_id": epoch_id,
        "expires_at": expires_at,
    }


def build_payment_token_body(
    wallet_id: str,
    epoch_id: str,
    counter: int,
    prev_hash: str,
    merchant_id: str,
    amount_paise: int,
    nonce: str,
) -> dict[str, Any]:
    """Construct the canonical hash-chained payment token body."""
    return {
        "wallet_id": wallet_id,
        "epoch_id": epoch_id,
        "counter": counter,
        "prev_hash": prev_hash,
        "merchant_id": merchant_id,
        "amount_paise": amount_paise,
        "nonce": nonce,
    }


def hash_token(token: dict[str, Any]) -> str:
    """Compute the SHA-256 hash of a signed payment token for hash-chaining."""
    return sha256_hex(canonical_json_bytes(token))


def verify_offline_packet(
    bank_ed25519_pub_b64u: str,
    cert: dict[str, Any],
    token: dict[str, Any],
    expected_nonce: str | None = None,
    expected_merchant_id: str | None = None,
    expected_prev_hash: str | None = None,
    now_ts: int | None = None,
) -> tuple[bool, str]:
    """Verify both bank Spend-Authority Cert and buyer Payment Token offline."""
    cert_sig = cert.get("sig")
    if not isinstance(cert_sig, str) or not verify_ed25519(bank_ed25519_pub_b64u, cert, cert_sig):
        return False, "invalid_bank_cert_signature"

    if now_ts is not None and now_ts > int(cert.get("expires_at", 0)):
        return False, "cert_expired"

    if token.get("wallet_id") != cert.get("wallet_id"):
        return False, "wallet_id_mismatch"
    if token.get("epoch_id") != cert.get("epoch_id"):
        return False, "epoch_id_mismatch"

    amount = token.get("amount_paise")
    if not isinstance(amount, int) or amount <= 0:
        return False, "invalid_amount"
    if amount > int(cert.get("max_tx_paise", 0)):
        return False, "exceeds_max_tx_cap"
    if amount > int(cert.get("cap_paise", 0)):
        return False, "exceeds_wallet_cap"

    counter = token.get("counter")
    if not isinstance(counter, int) or counter < 1:
        return False, "invalid_counter"
    if counter == 1 and token.get("prev_hash") != GENESIS_PREV_HASH:
        return False, "invalid_genesis_prev_hash"

    if expected_prev_hash is not None and token.get("prev_hash") != expected_prev_hash:
        return False, "prev_hash_mismatch"
    if expected_merchant_id is not None and token.get("merchant_id") != expected_merchant_id:
        return False, "merchant_id_mismatch"
    if expected_nonce is not None and token.get("nonce") != expected_nonce:
        return False, "nonce_mismatch"

    token_sig = token.get("sig")
    buyer_pubkey = cert.get("buyer_pubkey")
    if (
        not isinstance(token_sig, str)
        or not isinstance(buyer_pubkey, str)
        or not verify_ed25519(buyer_pubkey, token, token_sig)
    ):
        return False, "invalid_buyer_signature"

    return True, "ok"


_QR_WIRE_PREFIX = "SP1:"
_CHALLENGE_PREFIX = "SPC1:"


def compute_packet_hash(cert: dict[str, Any], token: dict[str, Any]) -> str:
    """Compute a deterministic hash for BLE/mesh packet deduplication."""
    return sha256_hex(canonical_json_bytes({"cert": cert, "token": token}))


def encode_qr_packet(payload: dict[str, Any]) -> str:
    """Compress and encode a JSON packet into a compact 'SP1:...' QR string."""
    compressed = zlib.compress(canonical_json_bytes(payload), level=9)
    return _QR_WIRE_PREFIX + b64u_encode(compressed)


def decode_qr_packet(qr_text: str) -> dict[str, Any]:
    """Decode a compact 'SP1:...' QR string back into a JSON dictionary."""
    if not qr_text.startswith(_QR_WIRE_PREFIX):
        raise ValueError("unsupported_qr_prefix")
    raw = zlib.decompress(b64u_decode(qr_text[len(_QR_WIRE_PREFIX) :]))
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("invalid_qr_payload")
    return data


def build_challenge_qr(merchant_id: str, amount_paise: int, ttl_seconds: int = 120) -> str:
    """Generate a compact merchant Challenge QR with a fresh cryptographic nonce."""
    if amount_paise <= 0 or amount_paise > MAX_OFFLINE_TX_PAISE:
        raise ValueError(f"amount_paise must be between 1 and {MAX_OFFLINE_TX_PAISE}")
    challenge = {
        "m": merchant_id,
        "a": amount_paise,
        "n": b64u_encode(secrets.token_bytes(16)),
        "ttl": ttl_seconds,
    }
    return _CHALLENGE_PREFIX + b64u_encode(canonical_json_bytes(challenge))


def parse_challenge_qr(qr_text: str) -> dict[str, Any]:
    """Parse a 'SPC1:...' merchant Challenge QR into normalized fields."""
    if not qr_text.startswith(_CHALLENGE_PREFIX):
        raise ValueError("unsupported_challenge_prefix")
    data = json.loads(b64u_decode(qr_text[len(_CHALLENGE_PREFIX) :]).decode("utf-8"))
    return {
        "merchant_id": data["m"],
        "amount_paise": int(data["a"]),
        "nonce": data["n"],
        "ttl_seconds": int(data["ttl"]),
    }
