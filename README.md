# SetuPay (MeshRupee)

> **Non-NFC Offline Cryptographic BLE + QR Payment & Settlement Mesh**

> *Happy New Year 2027! Kicked off on Jan 1, 2027 — zero internet, zero NFC, pure cryptography.* 🎉

**SetuPay** enables zero-internet, zero-NFC digital payments on any budget smartphone. While NPCI's **UPI Lite X** requires an NFC chip (missing on 85%+ of sub-₹10,000 Android phones in India) and standard UPI fails during massive tower congestion (e.g., Prayagraj Magh Mela, rural dead zones), SetuPay lets buyers and merchants transact offline using **cryptographic QR handshakes** and a **Bluetooth Low Energy (BLE) store-and-forward mesh**.

---

## How It Works (In Plain English)

1. **Pre-Load Online:** Before going offline, the user loads up to **₹2,000** into an on-device locked offline wallet (RBI-aligned: **₹500/tx**, **₹2,000 wallet cap**). The settlement server issues a signed **Spend-Authority Certificate**.
2. **Pay Offline (Zero Internet, Zero NFC):** At a stall, the merchant displays a fresh **Challenge QR** (`nonce + merchant_id + amount + timestamp`). The buyer scans it, signs a tamper-proof payment packet on-device, and hands it off via **2-Way Receipt QR** or **BLE**. The merchant verifies both the bank's certificate and the buyer's signature offline—instant **"Paid!"** confirmation.
3. **Settle via "Sneakernet" Mesh:** Neither the buyer nor the merchant needs internet to settle. Encrypted payment packets hop phone-to-phone over BLE; the moment *any* nearby bystander ("bridge node") walks back into 4G/5G coverage, their device silently flushes the queue to the settlement backend.

---

## 5-Layer Cryptographic Security Model

| Layer | Mechanism | Threat Mitigated |
| :--- | :--- | :--- |
| **1. Non-Exportable Device Keys** | `Ed25519` / `ECDSA P-256` keys stored in Android Keystore / `WebAuthn` + `WebCrypto` (`extractable: false`) | Prevents key extraction or wallet cloning from device storage |
| **2. Bank-Signed Spend-Authority Cert** | `Cert = Sign_Bank(wallet_id, buyer_pubkey, cap, epoch_id, expires_at)` | Prevents fake offline wallets; merchants verify funding offline |
| **3. Challenge-Response Mutual QR** | Merchant generates a fresh `nonce` per transaction; buyer signs over that exact `nonce` | Kills screenshot & replay attacks |
| **4. Hash-Chained Monotonic Spend Log** | `Token_n = Sign_Buyer(epoch_id, counter=n, prev_hash=H(Token_{n-1}), merchant_id, amount, nonce)` | Catches Airplane-Mode double-spends via atomic `UNIQUE(wallet_id, epoch_id, counter)` + forked-chain fraud proof |
| **5. E2E Encrypted Settlement Blob** | Payload encrypted with `AES-GCM` to the Bank's public key | Relay ("bridge") nodes cannot read or tamper with packets |

---

## Architecture

```mermaid
flowchart LR
    B["Buyer Phone (Offline)"] -- "1. Scan Challenge QR" --> M["Merchant Phone (Offline)"]
    B -- "2. Signed Packet (2-Way QR / BLE)" --> M
    M -- "3. BLE Store-and-Forward Hop" --> R["Bridge Node (4G/5G)"]
    R -- "4. Encrypted Blob Sync" --> S["Atomic Settlement Engine"]
    S -- "5. Hash-Chain & Idempotency Check" --> L["Settlement Ledger / Fraud Proof"]
```

---

## Phased Build Roadmap

Because full OS-level background BLE mesh networking takes longer to stabilize across Android OEMs than the core cryptography, we build SetuPay in **4 clean phases**:

### Phase 1 — Core Cryptography & Atomic Settlement Engine
- **Backend (`FastAPI` / `Node.js` + `Postgres`/`SQLite`):**
  - Bank keypair management, wallet funding & **Spend-Authority Certificate** issuance.
  - Atomic compare-and-set settlement endpoint (`UNIQUE(wallet_id, epoch_id, counter)`).
  - Hash-chain fork detector that freezes compromised wallets and generates non-repudiable double-spend proof.
- **Crypto SDK:** Shared canonical packet serialization, `Ed25519` / `ECDSA P-256` signing & verification, `AES-GCM` envelope encryption.

### Phase 2 — 2-Way Offline QR Prototype (PWA)
- **Stack:** `Next.js` PWA + `WebAuthn` / `WebCrypto` + `html5-qrcode` + `IndexedDB`.
- **Flow:** Works 100% offline in Airplane Mode on **any** Android or iOS device with zero Bluetooth pairing friction—validating the full challenge-response QR + double-spend detection loop end-to-end.

### Phase 3 — BLE Store-and-Forward "Sneakernet" Mesh (Mobile)
- **Stack:** React Native / Expo (or native Android Kotlin) BLE peripheral/central service.
- **Flow:** Background packet gossiping with TTL, deduplication bloom/hash filters, and automatic silent upload when any bridge node regains 4G/5G.

### Phase 4 — Security Hardening & Live Demo Dashboard
- Epoch-based key rotation, rate-limiting, RBI-aligned offline caps, and a real-time **Settlement & Fraud-Proof Dashboard** for live demonstrations.

---

## Live 2-Minute Demo Flow

1. Put **Buyer Phone** and **Merchant Phone** in **Airplane Mode**.
2. Pay **₹200** via Dynamic QR / BLE → Merchant verifies signatures offline and confirms **Paid**.
3. Packet hops to a 3rd **"Bridge" phone**; reconnect *only* the Bridge phone to 4G → Merchant ledger settles atomically.
4. **Double-Spend Test:** Buyer attempts to spend the same **₹200** (`counter=n`) at a 2nd stall while still in Airplane Mode → Bridge syncs → Settlement engine catches the forked hash-chain and flags the non-repudiable cryptographic fraud proof live on screen.

---

## Phase 1 Quickstart (Settlement Engine)

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# Run the settlement server
uvicorn setupay.app:app --app-dir src --reload

# Run integration & security tests
pytest -v
```

### Core API Endpoints
- `GET /keys/public` — Bank `Ed25519` & `X25519` public keys
- `POST /wallets/load` — Fund an offline wallet epoch & issue Spend-Authority Cert
- `POST /settle` — Atomically settle a single signed packet or E2E encrypted relay envelope
- `POST /settle/batch` — Bridge-node batch flush (returns per-packet `SETTLED`, `ALREADY_SETTLED`, `CONFLICT`, `REJECTED`)
- `POST /wallets/{wallet_id}/reconcile` — Close epoch and compute refundable unspent balance
- `GET /merchants/{merchant_id}/settlements` — Merchant settled transaction log
- `GET /fraud-proofs` & `POST /admin/backup` — Protected by `X-Admin-Key` when `SETUPAY_ADMIN_KEY` is configured


---

## Engineering Log & ADRs

Architecture decisions and implementation incidents across Phases 1–4 are tracked in [docs/engineering-log.md](docs/engineering-log.md).
