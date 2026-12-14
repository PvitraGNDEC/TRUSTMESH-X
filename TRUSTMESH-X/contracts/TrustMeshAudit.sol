// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title TrustMeshAudit
 * @notice Immutable security event audit trail for TRUSTMESH-X IoT Security Platform.
 * @dev Designed for local Ganache development or EVM-compatible testnets via Web3.py.
 */
contract TrustMeshAudit {
    struct AuditRecord {
        bytes32 eventHash;
        string deviceId;
        string eventType;
        string severity;
        uint256 timestamp;
        address recorder;
    }

    address public owner;
    mapping(address => bool) public authorizedGateways;
    AuditRecord[] private auditRecords;
    mapping(bytes32 => uint256) private hashToIndexPlusOne;

    event SecurityEventRecorded(
        uint256 indexed index,
        bytes32 indexed eventHash,
        string deviceId,
        string eventType,
        string severity,
        uint256 timestamp
    );

    event GatewayAuthorized(address indexed gateway, bool authorized);

    modifier onlyOwner() {
        require(msg.sender == owner, "TrustMeshAudit: caller is not owner");
        _;
    }

    modifier onlyAuthorized() {
        require(
            msg.sender == owner || authorizedGateways[msg.sender],
            "TrustMeshAudit: caller is not authorized gateway"
        );
        _;
    }

    constructor() {
        owner = msg.sender;
        authorizedGateways[msg.sender] = true;
    }

    /**
     * @notice Authorize or revoke an IoT gateway address for recording audit events.
     */
    function setGatewayAuthorization(address _gateway, bool _authorized) external onlyOwner {
        authorizedGateways[_gateway] = _authorized;
        emit GatewayAuthorized(_gateway, _authorized);
    }

    /**
     * @notice Record a cryptographic SHA-256 hash of a TRUSTMESH-X security event on-chain.
     */
    function recordEvent(
        bytes32 _eventHash,
        string calldata _deviceId,
        string calldata _eventType,
        string calldata _severity
    ) external onlyAuthorized returns (uint256) {
        require(_eventHash != bytes32(0), "TrustMeshAudit: empty event hash");
        require(hashToIndexPlusOne[_eventHash] == 0, "TrustMeshAudit: duplicate event hash");

        uint256 index = auditRecords.length;
        auditRecords.push(
            AuditRecord({
                eventHash: _eventHash,
                deviceId: _deviceId,
                eventType: _eventType,
                severity: _severity,
                timestamp: block.timestamp,
                recorder: msg.sender
            })
        );

        hashToIndexPlusOne[_eventHash] = index + 1;

        emit SecurityEventRecorded(
            index,
            _eventHash,
            _deviceId,
            _eventType,
            _severity,
            block.timestamp
        );

        return index;
    }

    /**
     * @notice Total number of security events recorded in the audit trail.
     */
    function getEventCount() external view returns (uint256) {
        return auditRecords.length;
    }

    /**
     * @notice Retrieve a specific audit record by its array index.
     */
    function getEvent(uint256 _index)
        external
        view
        returns (
            bytes32 eventHash,
            string memory deviceId,
            string memory eventType,
            string memory severity,
            uint256 timestamp,
            address recorder
        )
    {
        require(_index < auditRecords.length, "TrustMeshAudit: index out of bounds");
        AuditRecord storage rec = auditRecords[_index];
        return (
            rec.eventHash,
            rec.deviceId,
            rec.eventType,
            rec.severity,
            rec.timestamp,
            rec.recorder
        );
    }

    /**
     * @notice Verify whether a given SHA-256 event hash exists on-chain.
     */
    function verifyEventHash(bytes32 _eventHash)
        external
        view
        returns (bool exists, uint256 index, uint256 timestamp)
    {
        uint256 idxPlusOne = hashToIndexPlusOne[_eventHash];
        if (idxPlusOne == 0) {
            return (false, 0, 0);
        }
        uint256 idx = idxPlusOne - 1;
        return (true, idx, auditRecords[idx].timestamp);
    }
}
