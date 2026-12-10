import csv
import json
import os
import platform
import subprocess
import sys
import time
import uuid

sys.path.insert(0, os.path.abspath("backend"))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.config import settings
from app.services.blockchain_service import blockchain_service

def format_throughput(size_bytes: int, duration_sec: float) -> float:
    if duration_sec <= 0:
        return 0.0
    mb = size_bytes / (1024.0 * 1024.0)
    return round(mb / duration_sec, 2)

def run_crypto_benchmarks():
    payload_configs = [
        ("100 KiB", 100 * 1024, 10),
        ("1 MiB", 1024 * 1024, 10),
        ("5 MiB", 5 * 1024 * 1024, 5),
        ("10 MiB", 10 * 1024 * 1024, 5)
    ]
    results = []

    for label, size_bytes, iters in payload_configs:
        plaintext = os.urandom(size_bytes)
        key = AESGCM.generate_key(bit_length=256)
        aesgcm = AESGCM(key)
        record_id = str(uuid.uuid4())
        aad = record_id.encode("utf-8")

        enc_times = []
        ciphertexts = []
        ivs = []

        for _ in range(iters):
            iv = os.urandom(12)
            ivs.append(iv)
            t0 = time.perf_counter()
            ct = aesgcm.encrypt(iv, plaintext, aad)
            t1 = time.perf_counter()
            enc_times.append(t1 - t0)
            ciphertexts.append(ct)

        mean_enc_sec = sum(enc_times) / len(enc_times)
        mean_enc_ms = round(mean_enc_sec * 1000.0, 3)
        enc_throughput = format_throughput(size_bytes, mean_enc_sec)

        dec_times = []
        for i in range(iters):
            iv = ivs[i]
            ct = ciphertexts[i]
            t0 = time.perf_counter()
            decrypted = aesgcm.decrypt(iv, ct, aad)
            t1 = time.perf_counter()
            assert decrypted == plaintext
            dec_times.append(t1 - t0)

        mean_dec_sec = sum(dec_times) / len(dec_times)
        mean_dec_ms = round(mean_dec_sec * 1000.0, 3)
        dec_throughput = format_throughput(size_bytes, mean_dec_sec)

        results.append({
            "label": label,
            "size_bytes": size_bytes,
            "iterations": iters,
            "encrypt_ms": mean_enc_ms,
            "encrypt_throughput_mbps": enc_throughput,
            "decrypt_ms": mean_dec_ms,
            "decrypt_throughput_mbps": dec_throughput
        })

    return results

def run_zkp_benchmarks():
    record_id = str(uuid.uuid4())
    doctor_id = f"doc_{uuid.uuid4().hex[:8]}"
    prove_times = []
    sample_proof_file = os.path.abspath(f"zkp/build/bench_proof_{uuid.uuid4().hex[:6]}.json")

    for _ in range(3):
        t0 = time.perf_counter()
        cmd = ["node", "zkp/scripts/prove.js", record_id, doctor_id, "0", sample_proof_file]
        res = subprocess.run(cmd, capture_output=True, text=True)
        t1 = time.perf_counter()
        if res.returncode != 0:
            raise RuntimeError(f"ZKP prove benchmark failed: {res.stderr or res.stdout}")
        prove_times.append(t1 - t0)

    mean_prove_sec = sum(prove_times) / len(prove_times)
    mean_prove_ms = round(mean_prove_sec * 1000.0, 2)

    with open(sample_proof_file, "r", encoding="utf-8") as f:
        proof_data = json.load(f)

    public_signals = proof_data["publicSignals"]
    proof = proof_data["proof"]

    vk_path = os.path.abspath("zkp/build/verification_key.json")
    tmp_pub = os.path.abspath(f"zkp/build/bench_pub_{uuid.uuid4().hex[:6]}.json")
    tmp_proof = os.path.abspath(f"zkp/build/bench_prf_{uuid.uuid4().hex[:6]}.json")

    with open(tmp_pub, "w", encoding="utf-8") as f:
        json.dump(public_signals, f)
    with open(tmp_proof, "w", encoding="utf-8") as f:
        json.dump(proof, f)

    snarkjs_cli = os.path.abspath("blockchain/node_modules/snarkjs/build/cli.cjs")
    node_bin = "node"

    verify_times = []
    for _ in range(5):
        t0 = time.perf_counter()
        cmd = [node_bin, snarkjs_cli, "groth16", "verify", vk_path, tmp_pub, tmp_proof]
        res = subprocess.run(cmd, capture_output=True, text=True)
        t1 = time.perf_counter()
        if res.returncode != 0 or "OK!" not in res.stdout:
            raise RuntimeError(f"ZKP verify benchmark failed: {res.stderr or res.stdout}")
        verify_times.append(t1 - t0)

    for p in [sample_proof_file, tmp_pub, tmp_proof]:
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass

    mean_verify_sec = sum(verify_times) / len(verify_times)
    mean_verify_ms = round(mean_verify_sec * 1000.0, 2)

    return {
        "depth": 8,
        "circuit": "EmergencyTriage(8)",
        "curve": "BN254",
        "prove_ms": mean_prove_ms,
        "verify_ms": mean_verify_ms,
        "prove_iters": len(prove_times),
        "verify_iters": len(verify_times)
    }

def run_blockchain_benchmarks():
    if not blockchain_service.is_connected():
        raise RuntimeError(f"Local Hardhat node is not reachable at {settings.WEB3_PROVIDER_URI}.")

    w3 = blockchain_service.w3
    rec_id = str(uuid.uuid4())
    pkg_hash = "0x" + os.urandom(32).hex()
    owner_id = str(uuid.uuid4())
    doctor_id = str(uuid.uuid4())
    expires_at = int(time.time()) + 3600
    nullifier_str = str(int.from_bytes(os.urandom(31), "big"))

    reg_res = blockchain_service.register_record(rec_id, pkg_hash, owner_id)
    if not reg_res or not reg_res.get("tx_hash"):
        raise RuntimeError("registerRecord benchmark transaction failed.")
    receipt_reg = w3.eth.get_transaction_receipt(reg_res["tx_hash"])
    gas_register = receipt_reg.gasUsed

    grant_res = blockchain_service.log_grant(rec_id, doctor_id, expires_at)
    if not grant_res or not grant_res.get("tx_hash"):
        raise RuntimeError("logGrant benchmark transaction failed.")
    receipt_grant = w3.eth.get_transaction_receipt(grant_res["tx_hash"])
    gas_grant = receipt_grant.gasUsed

    rev_res = blockchain_service.log_revocation(rec_id, doctor_id)
    if not rev_res or not rev_res.get("tx_hash"):
        raise RuntimeError("logRevocation benchmark transaction failed.")
    receipt_rev = w3.eth.get_transaction_receipt(rev_res["tx_hash"])
    gas_revoke = receipt_rev.gasUsed

    em_res = blockchain_service.log_emergency(rec_id, doctor_id, nullifier_str, expires_at)
    if not em_res or not em_res.get("tx_hash"):
        raise RuntimeError("logEmergency benchmark transaction failed.")
    receipt_em = w3.eth.get_transaction_receipt(em_res["tx_hash"])
    gas_emergency = receipt_em.gasUsed

    return {
        "register_record_gas": int(gas_register),
        "log_grant_gas": int(gas_grant),
        "log_revocation_gas": int(gas_revoke),
        "log_emergency_gas": int(gas_emergency)
    }

def export_results(crypto_res, zkp_res, chain_res):
    os.makedirs("benchmarks/results", exist_ok=True)
    csv_path = os.path.abspath("benchmarks/results/metrics.csv")
    md_path = os.path.abspath("benchmarks/results/summary.md")

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Category", "Benchmark", "Payload_Size", "Iterations", "Latency_ms", "Throughput_MBps", "Gas_Used"])

        for row in crypto_res:
            writer.writerow(["Cryptography", "AES-256-GCM Encrypt", row["label"], row["iterations"], row["encrypt_ms"], row["encrypt_throughput_mbps"], "N/A"])
            writer.writerow(["Cryptography", "AES-256-GCM Decrypt", row["label"], row["iterations"], row["decrypt_ms"], row["decrypt_throughput_mbps"], "N/A"])

        writer.writerow(["ZKP", "Groth16 Merkle Prove", "Depth-8 Tree (256 Leaves)", zkp_res["prove_iters"], zkp_res["prove_ms"], "N/A", "N/A"])
        writer.writerow(["ZKP", "Groth16 Merkle Verify", "Depth-8 Tree (256 Leaves)", zkp_res["verify_iters"], zkp_res["verify_ms"], "N/A", "N/A"])

        writer.writerow(["Blockchain", "registerRecord", "bytes32 key, hash, owner", 1, "N/A", "N/A", chain_res["register_record_gas"]])
        writer.writerow(["Blockchain", "logGrant", "bytes32 key, doc, uint256 exp", 1, "N/A", "N/A", chain_res["log_grant_gas"]])
        writer.writerow(["Blockchain", "logRevocation", "bytes32 key, doc", 1, "N/A", "N/A", chain_res["log_revocation_gas"]])
        writer.writerow(["Blockchain", "logEmergency", "bytes32 key, doc, nullifier, exp", 1, "N/A", "N/A", chain_res["log_emergency_gas"]])

    system_info = f"{platform.system()} {platform.release()} ({platform.machine()}) | Python {platform.python_version()}"

    md_content = f"""# MedChain System Performance & Gas Benchmarks

**Execution Environment:** {system_info}  
**Date:** {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}  
**Reference:** Architecture §15, §16; phases.md Phase 10 (`DEC-29`, `FR-23`, `P10-T04`)

---

## 1. Cryptographic Latency & Throughput (AES-256-GCM)

All evaluations execute client-side compatible AES-256-GCM with authenticated associated data (`record_id` UUID UTF-8 bytes) and 12-byte CSPRNG IVs.

| Payload Size | Encrypt Latency (mean) | Encrypt Throughput | Decrypt Latency (mean) | Decrypt Throughput | Iterations |
|---|---|---|---|---|---|
"""
    for r in crypto_res:
        md_content += f"| {r['label']} | {r['encrypt_ms']} ms | {r['encrypt_throughput_mbps']} MB/s | {r['decrypt_ms']} ms | {r['decrypt_throughput_mbps']} MB/s | {r['iterations']} |\n"

    md_content += f"""
---

## 2. Zero-Knowledge Emergency Triage (Groth16 over BN254)

Evaluation of depth-8 Poseidon Merkle membership proof generation (`zkp/scripts/prove.js`) and pairing verification.

| Circuit | Constraints & Depth | Proving Latency (mean) | Verification Latency (mean) | Prover Engine |
|---|---|---|---|---|
| `{zkp_res['circuit']}` | Depth 8 (256 capacity, 5,283 constraints) | **{zkp_res['prove_ms']} ms** | **{zkp_res['verify_ms']} ms** | snarkjs Groth16 (BN254) |

- **Security Note:** Verification is sub-second ({zkp_res['verify_ms']} ms), allowing instantaneous break-glass evaluation while proving hides clinician identity among all 256 tree positions.

---

## 3. Blockchain Smart Contract Gas Consumption (`MedChainLedger.sol`)

Empirical gas consumption measured on local Ethereum node (Chain ID 31337).

| Function Call | Parameters Logged | Gas Used | Relative Cost (% of 30M Block Limit) |
|---|---|---|---|
| `registerRecord` | `bytes32 recordKey, bytes32 packageHash, bytes32 ownerRef` | **{chain_res['register_record_gas']:,}** | ~{(chain_res['register_record_gas'] / 30000000.0) * 100:.3f}% |
| `logGrant` | `bytes32 recordKey, bytes32 doctorRef, uint256 expiresAt` | **{chain_res['log_grant_gas']:,}** | ~{(chain_res['log_grant_gas'] / 30000000.0) * 100:.3f}% |
| `logRevocation` | `bytes32 recordKey, bytes32 doctorRef` | **{chain_res['log_revocation_gas']:,}** | ~{(chain_res['log_revocation_gas'] / 30000000.0) * 100:.3f}% |
| `logEmergency` | `bytes32 recordKey, bytes32 doctorRef, bytes32 nullifierHash, uint256 expiresAt` | **{chain_res['log_emergency_gas']:,}** | ~{(chain_res['log_emergency_gas'] / 30000000.0) * 100:.3f}% |

- **Security Note:** Zero personal health information (PHI) is written to the ledger; pseudonymous hashes ensure tamper-evidence with minimal gas overhead.
"""

    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_content)

def main():
    print("=" * 60)
    print("Starting MedChain System Benchmarking Suite (Phase 10)")
    print("=" * 60)

    print("\n[1/3] Benchmarking AES-256-GCM across payload sizes...")
    crypto_res = run_crypto_benchmarks()
    for r in crypto_res:
        print(f"  - {r['label']}: Encrypt {r['encrypt_ms']} ms ({r['encrypt_throughput_mbps']} MB/s), Decrypt {r['decrypt_ms']} ms ({r['decrypt_throughput_mbps']} MB/s)")

    print("\n[2/3] Benchmarking Groth16 ZKP Merkle prove and verify...")
    zkp_res = run_zkp_benchmarks()
    print(f"  - Groth16 Prove: {zkp_res['prove_ms']} ms")
    print(f"  - Groth16 Verify: {zkp_res['verify_ms']} ms")

    print("\n[3/3] Benchmarking MedChainLedger.sol gas consumption...")
    chain_res = run_blockchain_benchmarks()
    print(f"  - registerRecord: {chain_res['register_record_gas']} gas")
    print(f"  - logGrant:       {chain_res['log_grant_gas']} gas")
    print(f"  - logRevocation: {chain_res['log_revocation_gas']} gas")
    print(f"  - logEmergency:   {chain_res['log_emergency_gas']} gas")

    print("\n[Export] Generating metrics.csv and summary.md...")
    export_results(crypto_res, zkp_res, chain_res)
    print("  -> Saved to benchmarks/results/metrics.csv")
    print("  -> Saved to benchmarks/results/summary.md")

    print("\n" + "=" * 60)
    print("BENCHMARKS COMPLETED SUCCESSFULLY (P10-T04 PASS)")
    print("=" * 60)

if __name__ == "__main__":
    main()
