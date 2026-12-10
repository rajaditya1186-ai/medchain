const { expect } = require("chai");
const { ethers } = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-toolbox/network-helpers");

describe("MedChainLedger Smart Contract (Phase 6 Architecture §16)", function () {
  let MedChainLedger;
  let ledger;
  let relayer;
  let doctor;
  let unauthorizedUser;

  const sampleRecordKey = ethers.sha256(ethers.toUtf8Bytes("record-uuid-1234"));
  const samplePackageHash = ethers.sha256(ethers.toUtf8Bytes("canonical-package-json-bytes"));
  const sampleOwnerRef = ethers.sha256(ethers.toUtf8Bytes("patient-uuid-5678"));
  const sampleDoctorRef = ethers.sha256(ethers.toUtf8Bytes("doctor-uuid-9999"));
  const sampleNullifierHash = ethers.sha256(ethers.toUtf8Bytes("zkp-nullifier-decimal-123456"));

  beforeEach(async function () {
    [relayer, doctor, unauthorizedUser] = await ethers.getSigners();
    MedChainLedger = await ethers.getContractFactory("MedChainLedger");
    ledger = await MedChainLedger.deploy();
    await ledger.waitForDeployment();
  });

  describe("1. Record Registration & Invariants (INV-05, INV-08)", function () {
    it("Should register a record when called by the authorized relayer", async function () {
      const tx = await ledger.connect(relayer).registerRecord(
        sampleRecordKey,
        samplePackageHash,
        sampleOwnerRef
      );

      await expect(tx)
        .to.emit(ledger, "RecordRegistered")
        .withArgs(
          sampleRecordKey,
          samplePackageHash,
          sampleOwnerRef,
          await time.latest()
        );

      const record = await ledger.getRecord(sampleRecordKey);
      expect(record.packageHash).to.equal(samplePackageHash);
      expect(record.ownerRef).to.equal(sampleOwnerRef);
      expect(record.exists).to.be.true;
      expect(record.registeredAt).to.be.gt(0);
    });

    it("Should reject duplicate registration of the same recordKey", async function () {
      await ledger.connect(relayer).registerRecord(
        sampleRecordKey,
        samplePackageHash,
        sampleOwnerRef
      );

      await expect(
        ledger.connect(relayer).registerRecord(
          sampleRecordKey,
          samplePackageHash,
          sampleOwnerRef
        )
      ).to.be.revertedWith("MedChain: Record already registered");
    });

    it("Should reject zero bytes32 values for recordKey, packageHash, or ownerRef", async function () {
      const zeroBytes32 = ethers.ZeroHash;

      await expect(
        ledger.connect(relayer).registerRecord(zeroBytes32, samplePackageHash, sampleOwnerRef)
      ).to.be.revertedWith("MedChain: Invalid record key");

      await expect(
        ledger.connect(relayer).registerRecord(sampleRecordKey, zeroBytes32, sampleOwnerRef)
      ).to.be.revertedWith("MedChain: Invalid package hash");

      await expect(
        ledger.connect(relayer).registerRecord(sampleRecordKey, samplePackageHash, zeroBytes32)
      ).to.be.revertedWith("MedChain: Invalid owner ref");
    });

    it("Should return exists=false for unregistered record queries", async function () {
      const unknownKey = ethers.sha256(ethers.toUtf8Bytes("unknown-record"));
      const record = await ledger.getRecord(unknownKey);
      expect(record.exists).to.be.false;
      expect(record.packageHash).to.equal(ethers.ZeroHash);
    });
  });

  describe("2. Access Grants & Revocations (Phase 6 Ledger Events)", function () {
    beforeEach(async function () {
      await ledger.connect(relayer).registerRecord(
        sampleRecordKey,
        samplePackageHash,
        sampleOwnerRef
      );
    });

    it("Should log access grant event with doctorRef and expiration timestamp", async function () {
      const latestTime = await time.latest();
      const expiresAt = latestTime + 86400;

      const tx = await ledger.connect(relayer).logGrant(
        sampleRecordKey,
        sampleDoctorRef,
        expiresAt
      );

      await expect(tx)
        .to.emit(ledger, "AccessGranted")
        .withArgs(
          sampleRecordKey,
          sampleDoctorRef,
          expiresAt,
          await time.latest()
        );
    });

    it("Should log access revocation event with doctorRef", async function () {
      const tx = await ledger.connect(relayer).logRevocation(
        sampleRecordKey,
        sampleDoctorRef
      );

      await expect(tx)
        .to.emit(ledger, "AccessRevoked")
        .withArgs(
          sampleRecordKey,
          sampleDoctorRef,
          await time.latest()
        );
    });

    it("Should revert logGrant and logRevocation on non-existent records", async function () {
      const unknownKey = ethers.sha256(ethers.toUtf8Bytes("unregistered-uuid"));

      await expect(
        ledger.connect(relayer).logGrant(unknownKey, sampleDoctorRef, 9999999999)
      ).to.be.revertedWith("MedChain: Record does not exist");

      await expect(
        ledger.connect(relayer).logRevocation(unknownKey, sampleDoctorRef)
      ).to.be.revertedWith("MedChain: Record does not exist");
    });

    it("Should track on-chain active access state and handle expiration and revocation", async function () {
      expect(await ledger.isAccessActive(sampleRecordKey, sampleDoctorRef)).to.be.false;

      const latestTime = await time.latest();
      const expiresAt = latestTime + 3600;
      await ledger.connect(relayer).logGrant(sampleRecordKey, sampleDoctorRef, expiresAt);
      expect(await ledger.isAccessActive(sampleRecordKey, sampleDoctorRef)).to.be.true;

      await ledger.connect(relayer).logRevocation(sampleRecordKey, sampleDoctorRef);
      expect(await ledger.isAccessActive(sampleRecordKey, sampleDoctorRef)).to.be.false;

      await ledger.connect(relayer).logGrant(sampleRecordKey, sampleDoctorRef, expiresAt);
      expect(await ledger.isAccessActive(sampleRecordKey, sampleDoctorRef)).to.be.true;
      await time.increaseTo(expiresAt + 1);
      expect(await ledger.isAccessActive(sampleRecordKey, sampleDoctorRef)).to.be.false;
    });

    it("Should preserve normal grant expiry when a shorter emergency grant is logged and reject zero doctorRef", async function () {
      const latestTime = await time.latest();
      const longGrantExpiry = latestTime + 86400;
      const shortEmergencyExpiry = latestTime + 3600;

      await ledger.connect(relayer).logGrant(sampleRecordKey, sampleDoctorRef, longGrantExpiry);
      await ledger.connect(relayer).logEmergency(sampleRecordKey, sampleDoctorRef, sampleNullifierHash, shortEmergencyExpiry);

      await time.increaseTo(shortEmergencyExpiry + 1);
      expect(await ledger.isAccessActive(sampleRecordKey, sampleDoctorRef)).to.be.true;

      await expect(
        ledger.connect(relayer).logGrant(sampleRecordKey, ethers.ZeroHash, longGrantExpiry)
      ).to.be.revertedWith("MedChain: Invalid doctor ref");

      await expect(
        ledger.connect(relayer).logRevocation(sampleRecordKey, ethers.ZeroHash)
      ).to.be.revertedWith("MedChain: Invalid doctor ref");

      await expect(
        ledger.connect(relayer).logEmergency(sampleRecordKey, ethers.ZeroHash, sampleNullifierHash, shortEmergencyExpiry)
      ).to.be.revertedWith("MedChain: Invalid doctor ref");
    });
  });

  describe("3. Emergency Break-Glass Ledger Event (Phase 9 Bridge)", function () {
    beforeEach(async function () {
      await ledger.connect(relayer).registerRecord(
        sampleRecordKey,
        samplePackageHash,
        sampleOwnerRef
      );
    });

    it("Should log emergency break-glass event with nullifier hash", async function () {
      const latestTime = await time.latest();
      const expiresAt = latestTime + 3600;

      const tx = await ledger.connect(relayer).logEmergency(
        sampleRecordKey,
        sampleDoctorRef,
        sampleNullifierHash,
        expiresAt
      );

      await expect(tx)
        .to.emit(ledger, "EmergencyAccess")
        .withArgs(
          sampleRecordKey,
          sampleDoctorRef,
          sampleNullifierHash,
          expiresAt,
          await time.latest()
        );
    });

    it("Should revert logEmergency on non-existent records", async function () {
      const unknownKey = ethers.sha256(ethers.toUtf8Bytes("unregistered-emergency"));
      await expect(
        ledger.connect(relayer).logEmergency(unknownKey, sampleDoctorRef, sampleNullifierHash, 3600)
      ).to.be.revertedWith("MedChain: Record does not exist");
    });
  });

  describe("4. Non-Relayer Rejection Guard (Security Rule SEC-27)", function () {
    beforeEach(async function () {
      await ledger.connect(relayer).registerRecord(
        sampleRecordKey,
        samplePackageHash,
        sampleOwnerRef
      );
    });

    it("Should reject registerRecord from a non-relayer caller", async function () {
      const freshKey = ethers.sha256(ethers.toUtf8Bytes("fresh-record"));
      await expect(
        ledger.connect(unauthorizedUser).registerRecord(
          freshKey,
          samplePackageHash,
          sampleOwnerRef
        )
      ).to.be.revertedWith("MedChain: Only relayer");
    });

    it("Should reject logGrant, logRevocation, and logEmergency from a non-relayer caller", async function () {
      await expect(
        ledger.connect(unauthorizedUser).logGrant(sampleRecordKey, sampleDoctorRef, 3600)
      ).to.be.revertedWith("MedChain: Only relayer");

      await expect(
        ledger.connect(unauthorizedUser).logRevocation(sampleRecordKey, sampleDoctorRef)
      ).to.be.revertedWith("MedChain: Only relayer");

      await expect(
        ledger.connect(unauthorizedUser).logEmergency(sampleRecordKey, sampleDoctorRef, sampleNullifierHash, 3600)
      ).to.be.revertedWith("MedChain: Only relayer");
    });
  });
});