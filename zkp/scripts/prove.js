const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

function resolveModule(moduleName) {
  try {
    return require(moduleName);
  } catch (err) {
    const blockchainPath = path.resolve(__dirname, "../../blockchain/node_modules", moduleName);
    return require(blockchainPath);
  }
}

const snarkjs = resolveModule("snarkjs");

function computeFieldHash(value) {
  const hash = crypto.createHash("sha256").update(String(value), "utf8").digest();
  const hex = hash.subarray(0, 31).toString("hex");
  return BigInt("0x" + hex).toString();
}

async function generateProof({
  recordId,
  doctorId,
  credentialIndex = 0,
  customSecret = null,
  customSalt = null,
  customPathElements = null,
  customPathIndices = null,
  customMerkleRoot = null,
  issuedAt = null
} = {}) {
  const treePath = path.resolve(__dirname, "../build/merkle_tree.json");
  const wasmPath = path.resolve(__dirname, "../build/emergency_triage_js/emergency_triage.wasm");
  const zkeyPath = path.resolve(__dirname, "../build/emergency_triage_final.zkey");

  if (!fs.existsSync(treePath)) {
    throw new Error("merkle_tree.json not found");
  }

  const treeData = JSON.parse(fs.readFileSync(treePath, "utf8"));
  const creds = treeData.credentials || treeData.registered_credentials || [];
  const cred = creds[credentialIndex] || creds[0] || {};

  const now = issuedAt !== null && issuedAt !== undefined ? Number(issuedAt) : Math.floor(Date.now() / 1000);
  const recordIdHash = computeFieldHash(recordId);
  const doctorIdHash = computeFieldHash(doctorId);

  const credSecret = cred.secret || cred.credential_secret;
  const credSalt = cred.salt || cred.license_salt;

  const circuitInput = {
    credential_secret: customSecret !== null ? String(customSecret) : String(credSecret),
    license_salt: customSalt !== null ? String(customSalt) : String(credSalt),
    path_elements: customPathElements !== null ? customPathElements : cred.path_elements,
    path_indices: customPathIndices !== null ? customPathIndices : cred.path_indices,
    merkle_root: customMerkleRoot !== null ? String(customMerkleRoot) : String(treeData.merkle_root),
    record_id_hash: recordIdHash,
    doctor_id_hash: doctorIdHash,
    issued_at: String(now)
  };

  const { proof, publicSignals } = await snarkjs.groth16.fullProve(circuitInput, wasmPath, zkeyPath);

  return {
    proof,
    publicSignals,
    record_id: recordId,
    doctor_id: doctorId,
    issued_at: now,
    merkle_root: treeData.merkle_root,
    nullifier: publicSignals[0]
  };
}

async function main() {
  const args = process.argv.slice(2);
  const recordId = args[0] || "3f2b8c1e-9a4d-4e7b-8c21-5d6f7a8b9c0d";
  const doctorId = args[1] || "doc-emergency-001";
  const credentialIndex = args[2] ? parseInt(args[2], 10) : 0;

  const result = await generateProof({ recordId, doctorId, credentialIndex });

  const outPath = args[3];
  if (outPath) {
    fs.writeFileSync(path.resolve(outPath), JSON.stringify(result, null, 2), "utf8");
  } else {
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  }
}

if (require.main === module) {
  main().then(() => {
    process.exit(0);
  }).catch((err) => {
    process.stderr.write(err.stack || err.message);
    process.exit(1);
  });
}

module.exports = {
  generateProof,
  computeFieldHash
};
