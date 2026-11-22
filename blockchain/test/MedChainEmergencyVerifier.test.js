const { expect } = require("chai");
const { ethers } = require("hardhat");
const fs = require("fs");
const path = require("path");

describe("MedChainEmergencyVerifier Contract", function () {
  let verifier;
  let testProofData;

  before(async function () {
    const proofPath = path.resolve(__dirname, "../../zkp/build/test_proof.json");
    if (!fs.existsSync(proofPath)) {
      throw new Error("test_proof.json not found");
    }
    testProofData = JSON.parse(fs.readFileSync(proofPath, "utf8"));

    const VerifierFactory = await ethers.getContractFactory("MedChainEmergencyVerifier");
    verifier = await VerifierFactory.deploy();
    await verifier.waitForDeployment();
  });

  it("successfully verifies valid emergency triage Groth16 proof on-chain", async function () {
    const proof = testProofData.proof;
    const publicSignals = testProofData.publicSignals;

    const a = [proof.pi_a[0], proof.pi_a[1]];
    const b = [
      [proof.pi_b[0][1], proof.pi_b[0][0]],
      [proof.pi_b[1][1], proof.pi_b[1][0]]
    ];
    const c = [proof.pi_c[0], proof.pi_c[1]];

    const isValid = await verifier.verifyProof(a, b, c, publicSignals);
    expect(isValid).to.equal(true);
  });

  it("rejects proof with tampered public signals", async function () {
    const proof = testProofData.proof;
    const tamperedSignals = [...testProofData.publicSignals];
    tamperedSignals[1] = "1234567890123456789012345678901234567890";

    const a = [proof.pi_a[0], proof.pi_a[1]];
    const b = [
      [proof.pi_b[0][1], proof.pi_b[0][0]],
      [proof.pi_b[1][1], proof.pi_b[1][0]]
    ];
    const c = [proof.pi_c[0], proof.pi_c[1]];

    const isValid = await verifier.verifyProof(a, b, c, tamperedSignals);
    expect(isValid).to.equal(false);
  });
});
