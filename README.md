# MedChain

> Client-Side Encrypted, Blockchain-Anchored Electronic Health Records with Zero-Knowledge Emergency Access and Ephemeral AI Triage.

MedChain is an enterprise-grade, privacy-first healthcare platform that guarantees patient sovereignty over protected health information (PHI). Built to adhere strictly to zero-trust principles, MedChain ensures that no unencrypted clinical data or cryptographic keys ever reach application servers, decentralized storage networks, or blockchain ledgers.

---

## 1. System Invariants

The platform enforces nine foundational invariants across all architectural layers:

- **INV-01 (Zero Server Plaintext):** The backend never persists or logs unencrypted medical files, plaintext extracts, diagnostic summaries, or AES encryption keys under any condition.
- **INV-02 (Client Key Custody):** AES record keys are generated exclusively inside the patient's browser via the Web Crypto API, persisted in IndexedDB, and protected via encrypted vault backups.
- **INV-03 (No Clinician Private Keys on Server):** Doctor RSA private keys and Emergency Triage Authority (ETA) private keys reside exclusively on client devices.
- **INV-04 (Zero PHI on Ledger):** The blockchain stores only pseudonymous keccak256 hashes (`recordKey`, `ownerRef`, `doctorRef`, `packageHash`), timestamp boundaries, and ZKP nullifiers.
- **INV-05 (Immutable Timeline):** Every record registration, permission grant, revocation, and emergency access event is permanently recorded on-chain.
- **INV-06 (Double-Gated Enforcement):** Access to encrypted packages requires cryptographic access to an unwrap key and an unrevoked, unexpired grant validated by the server.
- **INV-07 (Replay-Protected ZKP):** Emergency break-glass access relies on a Poseidon Merkle membership proof on BN254 with atomic nullifier deduplication and freshness constraints.
- **INV-08 (Dual-Layer Integrity):** Ciphertext packages are tamper-evident via AES-256-GCM authentication tags and SHA-256 multihash IPFS content identifiers.
- **INV-09 (Non-Diagnostic AI):** AI summarization and anomaly detection run ephemerally in-memory and display mandatory clinical disclaimers.

---

## 2. Architecture Overview

MedChain integrates five cooperating systems:

1. **Frontend Client (React 18 + Vite 5 + Custom Clinical SaaS v2 CSS):**
   - Implements a custom Clinical SaaS v2 CSS design-token system (`index.css`, `config/theme.js`) adhering to WCAG AA contrast guidelines without heavy third-party UI frameworks.
   - Executes Web Crypto AES-256-GCM encryption with UTF-8 `record_id` as Additional Authenticated Data (AAD).
   - Manages client-side IndexedDB key vault (`medchain_vault`) and passphrase-derived encrypted vault backups (`.medchain-vault.json` using PBKDF2 with 310,000 iterations).
   - Generates client-side QR codes for frictionless record sharing.
   - Lazy-loads SnarkJS on demand for client-side Groth16 ZKP proving during emergency triage break-glass.

2. **FastAPI Backend (Python 3.10+ / 3.11+ Recommended):**
   - Enforces stateless double-submit CSRF tokens bound to JWT claims and HttpOnly SameSite=Strict session cookies.
   - Accepts strictly encrypted JSON record packages on `/records/upload` (rejecting plaintext/multipart payloads) and enforces zero server-side plaintext persistence.
   - Validates encrypted package structure, canonical JSON formatting, and Shannon entropy thresholds (≥ 7.0 bits/byte).
   - Connects to local or Pinata IPFS nodes and relays transactions to the Ethereum smart contract.
   - Validates BN254 Groth16 zero-knowledge proofs with coordinate subgroup and point-at-infinity verification.

3. **Decentralized Storage (IPFS):**
   - Stores versioned, canonical JSON ciphertext packages referenced by SHA-256 multihash CIDs.
   - Supports local content-addressed fallback in development (`ALLOW_LOCAL_IPFS_FALLBACK=true`), and fails explicitly with HTTP `503` in production when Pinata is unavailable or unconfigured (`ALLOW_LOCAL_IPFS_FALLBACK=false`).

4. **Blockchain Layer (Ethereum / Hardhat / Solidity 0.8.24):**
   - `MedChainLedger.sol`: Deployed relayer-authorized immutable audit ledger tracking record hashes, access grants (`grantExpiries`), revocations, and isolated break-glass emergency expiries (`emergencyExpiries`).
   - `MedChainEmergencyVerifier.sol`: Generated Groth16 BN254 pairing verifier contract retained strictly as an offline/reference verifier tested in Hardhat (`MedChainEmergencyVerifier.test.js`); not deployed or called during runtime break-glass requests, which verify off-chain via `snarkjs` + `py_ecc`.

5. **Zero-Knowledge Emergency Gateway (Circom 2.2.3 + Groth16):**
   - Depth-8 Poseidon Merkle membership circuit (`emergency_triage.circom`) proving medical staff membership without disclosing individual clinician identity.
   - Quadratic public signal bindings coupling the proof directly to `record_id`, `doctor_id`, and `issued_at`.
   - Atomic nullifier hashing preventing proof replay attacks.

---

## 3. Directory Layout

```text
├── ai/
│   └── fixtures/
│       ├── synthetic_clinical_record.pdf
│       └── synthetic_vitals.json
├── backend/
│   ├── app/
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── models/
│   │   ├── routes/
│   │   │   ├── access.py
│   │   │   ├── ai.py
│   │   │   ├── auth.py
│   │   │   ├── health.py
│   │   │   ├── records.py
│   │   │   ├── users.py
│   │   │   └── zkp.py
│   │   ├── services/
│   │   │   ├── ai_service.py
│   │   │   ├── blockchain_service.py
│   │   │   ├── crypto_service.py
│   │   │   ├── ipfs_service.py
│   │   │   ├── record_service.py
│   │   │   └── zkp_service.py
│   │   ├── utils/
│   │   │   ├── file_validation.py
│   │   │   ├── logging_utils.py
│   │   │   └── security.py
│   │   └── main.py
│   ├── tests/
│   ├── requirements.txt
│   └── requirements-ai.txt
├── benchmarks/
│   ├── results/
│   │   ├── metrics.csv
│   │   └── summary.md
│   └── benchmark.py
├── blockchain/
│   ├── contracts/
│   │   ├── MedChainEmergencyVerifier.sol
│   │   └── MedChainLedger.sol
│   ├── scripts/
│   │   └── deploy.js
│   ├── test/
│   │   ├── MedChainEmergencyVerifier.test.js
│   │   └── MedChainLedger.test.js
│   └── hardhat.config.cjs
├── frontend/
│   ├── e2e/
│   │   └── medchain.spec.js
│   ├── src/
│   │   ├── components/
│   │   ├── context/
│   │   └── utils/
│   ├── playwright.config.js
│   └── vite.config.js
├── zkp/
│   ├── circuits/
│   │   ├── emergency_triage.circom
│   │   └── merkle.circom
│   └── scripts/
│       ├── build_tree.js
│       └── prove.js
├── verify_e2e.py
└── README.md
```

---

## 4. Getting Started

### Prerequisites
- Python 3.11 or higher recommended (3.10 supported)
- Node.js 18 or higher (LTS recommended)
- MongoDB Community Server (port 27017)
- Git

---

### Step 1: Environment Setup

Clone the repository and prepare the backend virtual environment:

```powershell
git clone <repository_url>
cd MedChain_Final_Years

cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
cd ..
```

Configure `.env` (a template is provided in `.env.example`) with local development configuration:

```dotenv
MONGO_URI=mongodb://127.0.0.1:27017
MONGO_DB_NAME=medchain
JWT_SECRET_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ENVIRONMENT=development
COOKIE_SECURE=false
ALLOW_INMEMORY_DB_FALLBACK=true
ALLOW_LOCAL_IPFS_FALLBACK=true
WEB3_PROVIDER_URI=http://127.0.0.1:8545
RELAYER_PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
LEDGER_CONTRACT_ADDRESS=0x5FbDB2315678afecb367f032d93F642f64180aa3
```

Install frontend and blockchain dependencies:

```powershell
cd blockchain
npm install
cd ..

cd frontend
npm install
cd ..
```

---

### Option B: Docker Compose Full-Stack Deployment (Recommended for Production)
Uses Python `3.11-slim` (resolving all runtime dependencies including `dnspython>=2.9.2` and `filelock>=4.2.1`), Nginx static hosting with security headers, and persistent MongoDB 8.0 storage:

```powershell
docker compose up -d --build
# Optional local Hardhat blockchain node:
docker compose --profile blockchain up -d --build
```

Note: In production (`ENVIRONMENT=production`, `COOKIE_SECURE=true`), set a strong `JWT_SECRET_KEY` and serve behind TLS/HTTPS. For local HTTP testing with Compose, set `ENVIRONMENT=development` and `COOKIE_SECURE=false` in `.env`.

---

### Step 2: Running the Services (Local Development)

Start the four primary runtime services:

1. **MongoDB Service:**
```powershell
mongod --dbpath data\db --port 27017 --bind_ip 127.0.0.1
```

2. **Hardhat Blockchain Node:**
```powershell
cd blockchain
npx hardhat node
```

3. **Deploy Smart Contracts:**
In a new terminal:
```powershell
cd blockchain
npx hardhat run scripts/deploy.js --network localhost
cd ..
```

4. **FastAPI Application Server:**
```powershell
cd backend
.\venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

5. **Frontend Client Application:**
```powershell
cd frontend
npm run dev
```

The application will be accessible at `http://localhost:5173`.

---

## 5. Verification & Testing

MedChain features automated test suites covering backend functionality, smart contracts, browser Web Crypto execution, and system integration.

### Backend Pytest Suite (137 Tests)
Runs unit, integration, and security tests spanning all phases (with Hardhat tests running live when local node `8545` is active):

```powershell
python -m pytest backend\tests -v
```

### Smart Contract Suite (15 Tests)
Runs contract tests against local Hardhat network:

```powershell
cd blockchain
npx hardhat test
cd ..
```

### Browser Playwright E2E Suite
Exercises client-side Web Crypto key generation, IndexedDB persistence, file upload, encrypted vault export/restore, and doctor unwrap:

```powershell
cd frontend
npx playwright test
cd ..
```

### 10-Stage API Integration Suite
Executes unattended end-to-end integration validation across authentication, encryption, IPFS, blockchain, access requests, ephemeral AI, ZKP break-glass, and revocation:

```powershell
backend\venv\Scripts\python.exe verify_e2e.py
```

### Empirical Benchmarks
Generates throughput and latency benchmarks for AES-256-GCM, Groth16 ZKP proving/verification, and Hardhat gas costs:

```powershell
backend\venv\Scripts\python.exe benchmarks\benchmark.py
```
Benchmark outputs are saved to `benchmarks/results/metrics.csv` and `benchmarks/results/summary.md`.

---

## 6. Security & Cryptographic Parameters

| Component | Standard / Specification | Key Parameters |
|---|---|---|
| Symmetric Encryption | AES-256-GCM (NIST SP 800-38D) | 256-bit key, 96-bit CSPRNG IV, 128-bit authentication tag, UTF-8 `record_id` as AAD |
| Key Exchange | RSA-OAEP (RFC 8017) | 2048-bit modulus, SHA-256 hash function, MGF1 padding |
| Vault Protection | PBKDF2-HMAC-SHA256 (NIST SP 800-132) | 310,000 iterations, 16-byte salt, AES-256-GCM vault encryption |
| Zero-Knowledge Proofs | Groth16 over BN254 curve | Depth-8 Poseidon Merkle tree, quadratic signal bindings, atomic nullifiers |
| Hashing & Identity | SHA-256 & Keccak-256 | Canonical JSON sorting, pseudonymous on-chain references |
| Access Tokens | JWT (RFC 7519) | HS256 signature, 60-minute expiration, SameSite=Strict HttpOnly cookies |
| Password Storage | Bcrypt (RFC 7693) | Work factor 12, NIST SP 800-63B-4 blocklist screening |

---

## 7. License and Academic Notice

This project was developed as a final year academic capstone project in computer science and engineering. It demonstrates privacy-preserving decentralized architecture for clinical records. It is an educational prototype and is not certified for clinical production environments.
