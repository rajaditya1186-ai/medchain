#!/usr/bin/env bash
set -e

mkdir -p zkp/build
mkdir -p frontend/public/zkp

circom zkp/circuits/emergency_triage.circom --r1cs --wasm --sym -o zkp/build -l blockchain/node_modules/circomlib/circuits -l zkp/circuits

node zkp/scripts/build_tree.js

PTAU_ENTROPY="${ZKP_PTAU_ENTROPY:-$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')}"
PHASE2_ENTROPY="${ZKP_PHASE2_ENTROPY:-$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')}"

npx snarkjs powersoftau new bn128 14 zkp/build/pot14_0000.ptau -v
npx snarkjs powersoftau contribute zkp/build/pot14_0000.ptau zkp/build/pot14_0001.ptau --name="MedChain" -v -e="${PTAU_ENTROPY}"
npx snarkjs powersoftau prepare phase2 zkp/build/pot14_0001.ptau zkp/build/pot14_final.ptau -v

npx snarkjs groth16 setup zkp/build/emergency_triage.r1cs zkp/build/pot14_final.ptau zkp/build/emergency_triage_0000.zkey
npx snarkjs zkey contribute zkp/build/emergency_triage_0000.zkey zkp/build/emergency_triage_final.zkey --name="MedChain Phase 2" -v -e="${PHASE2_ENTROPY}"
npx snarkjs zkey export verificationkey zkp/build/emergency_triage_final.zkey zkp/build/verification_key.json
npx snarkjs zkey export solidityverifier zkp/build/emergency_triage_final.zkey blockchain/contracts/MedChainEmergencyVerifier.sol
# snarkjs only emits `contract Groth16Verifier`; tests and deployments use this named wrapper.
printf '\ncontract MedChainEmergencyVerifier is Groth16Verifier {}\n' >> blockchain/contracts/MedChainEmergencyVerifier.sol
# Regenerate the Hardhat verifier test proof so it matches the new zkey.
node zkp/scripts/prove.js 3f2b8c1e-9a4d-4e7b-8c21-5d6f7a8b9c0d doc-emergency-001 0 zkp/build/test_proof.json

cp zkp/build/verification_key.json frontend/public/zkp/verification_key.json
cp zkp/build/emergency_triage_final.zkey frontend/public/zkp/emergency_triage_final.zkey
cp zkp/build/emergency_triage_js/emergency_triage.wasm frontend/public/zkp/emergency_triage.wasm
cp zkp/build/merkle_tree.json frontend/public/zkp/merkle_tree.json
