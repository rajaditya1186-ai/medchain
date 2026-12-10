pragma solidity ^0.8.24;

contract MedChainLedger {
    struct RecordEntry {
        bytes32 packageHash;
        bytes32 ownerRef;
        uint256 registeredAt;
        bool exists;
    }

    address public relayer;

    mapping(bytes32 => RecordEntry) private records;
    mapping(bytes32 => mapping(bytes32 => uint256)) public grantExpiries;
    mapping(bytes32 => mapping(bytes32 => uint256)) public emergencyExpiries;

    event RecordRegistered(
        bytes32 indexed recordKey,
        bytes32 packageHash,
        bytes32 indexed ownerRef,
        uint256 timestamp
    );

    event AccessGranted(
        bytes32 indexed recordKey,
        bytes32 indexed doctorRef,
        uint256 expiresAt,
        uint256 timestamp
    );

    event AccessRevoked(
        bytes32 indexed recordKey,
        bytes32 indexed doctorRef,
        uint256 timestamp
    );

    event EmergencyAccess(
        bytes32 indexed recordKey,
        bytes32 indexed doctorRef,
        bytes32 nullifierHash,
        uint256 expiresAt,
        uint256 timestamp
    );

    modifier onlyRelayer() {
        require(msg.sender == relayer, "MedChain: Only relayer");
        _;
    }

    constructor() {
        relayer = msg.sender;
    }

    function registerRecord(
        bytes32 recordKey,
        bytes32 packageHash,
        bytes32 ownerRef
    ) external onlyRelayer {
        require(recordKey != bytes32(0), "MedChain: Invalid record key");
        require(packageHash != bytes32(0), "MedChain: Invalid package hash");
        require(ownerRef != bytes32(0), "MedChain: Invalid owner ref");
        require(!records[recordKey].exists, "MedChain: Record already registered");

        records[recordKey] = RecordEntry({
            packageHash: packageHash,
            ownerRef: ownerRef,
            registeredAt: block.timestamp,
            exists: true
        });

        emit RecordRegistered(recordKey, packageHash, ownerRef, block.timestamp);
    }

    function logGrant(
        bytes32 recordKey,
        bytes32 doctorRef,
        uint256 expiresAt
    ) external onlyRelayer {
        require(records[recordKey].exists, "MedChain: Record does not exist");
        require(doctorRef != bytes32(0), "MedChain: Invalid doctor ref");
        grantExpiries[recordKey][doctorRef] = expiresAt;
        emit AccessGranted(recordKey, doctorRef, expiresAt, block.timestamp);
    }

    function logRevocation(
        bytes32 recordKey,
        bytes32 doctorRef
    ) external onlyRelayer {
        require(records[recordKey].exists, "MedChain: Record does not exist");
        require(doctorRef != bytes32(0), "MedChain: Invalid doctor ref");
        grantExpiries[recordKey][doctorRef] = 0;
        emit AccessRevoked(recordKey, doctorRef, block.timestamp);
    }

    function logEmergency(
        bytes32 recordKey,
        bytes32 doctorRef,
        bytes32 nullifierHash,
        uint256 expiresAt
    ) external onlyRelayer {
        require(records[recordKey].exists, "MedChain: Record does not exist");
        require(doctorRef != bytes32(0), "MedChain: Invalid doctor ref");
        emergencyExpiries[recordKey][doctorRef] = expiresAt;
        emit EmergencyAccess(recordKey, doctorRef, nullifierHash, expiresAt, block.timestamp);
    }

    function isAccessActive(bytes32 recordKey, bytes32 doctorRef)
        external
        view
        returns (bool)
    {
        return records[recordKey].exists && (
            grantExpiries[recordKey][doctorRef] > block.timestamp ||
            emergencyExpiries[recordKey][doctorRef] > block.timestamp
        );
    }

    function getRecord(bytes32 recordKey)
        external
        view
        returns (
            bytes32 packageHash,
            bytes32 ownerRef,
            uint256 registeredAt,
            bool exists
        )
    {
        RecordEntry storage entry = records[recordKey];
        return (
            entry.packageHash,
            entry.ownerRef,
            entry.registeredAt,
            entry.exists
        );
    }
}
