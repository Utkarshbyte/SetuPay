"""FastAPI settlement server for SetuPay Phase 1."""

from __future__ import annotations

import json
import logging
import os
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .crypto import decrypt_envelope
from .ledger import SettlementLedger


class LoadWalletRequest(BaseModel):
    wallet_id: str = Field(min_length=3, max_length=64)
    buyer_pubkey: str = Field(min_length=32, max_length=128)
    cap_paise: int = Field(gt=0, le=200_000)
    epoch_id: str = Field(min_length=1, max_length=64)
    ttl_seconds: int = Field(default=7 * 24 * 3600, gt=60, le=30 * 24 * 3600)


class SettleRequest(BaseModel):
    cert: dict[str, Any] | None = None
    token: dict[str, Any] | None = None
    envelope: dict[str, str] | None = None


class BatchSettleRequest(BaseModel):
    packets: list[SettleRequest] = Field(min_length=1, max_length=100)


logger = logging.getLogger("setupay.settlement")


def create_app(
    db_path: str | Path | None = None,
    backup_dir: str | Path | None = None,
    rate_limit_per_min: int = 120,
    admin_key: str | None = None,
) -> FastAPI:
    """Create and configure the SetuPay FastAPI application."""
    resolved_db = Path(db_path or os.getenv("SETUPAY_DB_PATH", "data/setupay.db"))
    resolved_backup = Path(backup_dir or os.getenv("SETUPAY_BACKUP_DIR", "backups"))
    expected_admin_key = admin_key if admin_key is not None else os.getenv("SETUPAY_ADMIN_KEY", "")

    ledger = SettlementLedger(resolved_db)
    app = FastAPI(
        title="SetuPay Settlement Engine",
        version="0.1.0",
        description="Non-NFC offline cryptographic payment & atomic settlement ledger.",
    )
    app.state.ledger = ledger

    # Simple sliding-window per-IP rate limiter
    hits: dict[str, deque[float]] = defaultdict(deque)

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next: Any) -> Any:
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        window = hits[client_ip]
        while window and now - window[0] > 60.0:
            window.popleft()
        if len(window) >= rate_limit_per_min:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "rate_limit_exceeded"},
            )
        window.append(now)
        return await call_next(request)

    def _require_admin(x_admin_key: str | None) -> None:
        if expected_admin_key and x_admin_key != expected_admin_key:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/keys/public")
    def public_keys() -> dict[str, str]:
        return ledger.get_public_keys()

    @app.post("/wallets/load")
    def load_wallet(req: LoadWalletRequest) -> dict[str, Any]:
        try:
            cert = ledger.load_wallet(
                wallet_id=req.wallet_id,
                buyer_pubkey=req.buyer_pubkey,
                cap_paise=req.cap_paise,
                epoch_id=req.epoch_id,
                ttl_seconds=req.ttl_seconds,
            )
            return {"cert": cert}
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    def _resolve_packet(req: SettleRequest) -> tuple[dict[str, Any], dict[str, Any]]:
        if req.envelope is not None:
            try:
                decrypted = decrypt_envelope(ledger.get_x25519_private_key(), req.envelope)
                return decrypted["cert"], decrypted["token"]
            except (InvalidTag, KeyError, ValueError) as exc:
                raise ValueError("invalid_encrypted_envelope") from exc
        if req.cert is not None and req.token is not None:
            return req.cert, req.token
        raise ValueError("provide either envelope or cert+token")

    @app.post("/settle")
    def settle(req: SettleRequest) -> dict[str, Any]:
        try:
            cert, token = _resolve_packet(req)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

        result = ledger.settle_packet(cert=cert, token=token)
        logger.info(
            json.dumps(
                {
                    "event": "settle_packet",
                    "status": result.get("status"),
                    "wallet_id": result.get("wallet_id"),
                    "counter": result.get("counter"),
                }
            )
        )
        if result["status"] in ("DOUBLE_SPEND_DETECTED", "FRAUD_DETECTED"):
            return JSONResponse(status_code=status.HTTP_409_CONFLICT, content=result)
        if result["status"] == "REJECTED":
            return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content=result)
        return result

    @app.post("/settle/batch")
    def settle_batch(req: BatchSettleRequest) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        counts = {"SETTLED": 0, "ALREADY_SETTLED": 0, "CONFLICT": 0, "REJECTED": 0}
        for item in req.packets:
            try:
                cert, token = _resolve_packet(item)
                res = ledger.settle_packet(cert=cert, token=token)
            except ValueError as exc:
                res = {"status": "REJECTED", "reason": str(exc)}

            st = res.get("status", "REJECTED")
            if st in ("DOUBLE_SPEND_DETECTED", "FRAUD_DETECTED"):
                counts["CONFLICT"] += 1
            elif st in counts:
                counts[st] += 1
            else:
                counts["REJECTED"] += 1
            results.append(res)

        logger.info(json.dumps({"event": "settle_batch", "counts": counts}))
        return {"summary": counts, "results": results}

    @app.get("/wallets/{wallet_id}")
    def get_wallet(wallet_id: str) -> dict[str, Any]:
        wallet = ledger.get_wallet_status(wallet_id)
        if wallet is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="wallet_not_found")
        return wallet

    @app.post("/wallets/{wallet_id}/reconcile")
    def reconcile_wallet(wallet_id: str) -> dict[str, Any]:
        try:
            return ledger.reconcile_wallet(wallet_id)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    @app.get("/merchants/{merchant_id}")
    def get_merchant(merchant_id: str) -> dict[str, Any]:
        merchant = ledger.get_merchant_balance(merchant_id)
        if merchant is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="merchant_not_found")
        return merchant

    @app.get("/merchants/{merchant_id}/settlements")
    def get_merchant_settlements(merchant_id: str, limit: int = 50) -> dict[str, Any]:
        return {
            "merchant_id": merchant_id,
            "settlements": ledger.list_merchant_settlements(
                merchant_id, limit=min(max(limit, 1), 200)
            ),
        }

    @app.get("/fraud-proofs")
    def list_fraud_proofs(
        limit: int = 50,
        x_admin_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(x_admin_key)
        return {"fraud_proofs": ledger.list_fraud_proofs(limit=min(max(limit, 1), 200))}

    @app.post("/admin/backup")
    def trigger_backup(x_admin_key: str | None = Header(default=None)) -> dict[str, str]:
        _require_admin(x_admin_key)
        backup_file = ledger.backup_database(resolved_backup)
        return {"status": "backed_up", "file": backup_file.name}

    return app


app = create_app()
