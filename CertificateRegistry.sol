// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title CertificateRegistry
/// @notice Stores tamper-evident hashes of issued certificates and their revocation status.
/// @dev Only hashes and opaque certificate IDs are stored. No personal data goes on-chain.
contract CertificateRegistry {
    struct Record {
        uint64 issuedAt;
        bool exists;
        bool revoked;
    }

    address public owner;
    mapping(bytes32 => Record) private records;

    event CertificateIssued(bytes32 indexed certHash, string certId, uint256 timestamp);
    event CertificateRevoked(bytes32 indexed certHash, uint256 timestamp);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    modifier onlyOwner() {
        require(msg.sender == owner, "Only the owner can do this");
        _;
    }

    constructor() {
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    /// @notice Register a certificate hash. Reverts if the hash is empty or already registered.
    function issueCertificate(string calldata certId, bytes32 certHash) external onlyOwner {
        require(certHash != bytes32(0), "Hash is empty");
        require(bytes(certId).length > 0, "Certificate ID is empty");
        require(!records[certHash].exists, "Certificate already registered");

        records[certHash] = Record({issuedAt: uint64(block.timestamp), exists: true, revoked: false});
        emit CertificateIssued(certHash, certId, block.timestamp);
    }

    /// @notice Mark a registered certificate as revoked. Reverts if unknown or already revoked.
    function revokeCertificate(bytes32 certHash) external onlyOwner {
        Record storage r = records[certHash];
        require(r.exists, "Certificate not found");
        require(!r.revoked, "Certificate already revoked");

        r.revoked = true;
        emit CertificateRevoked(certHash, block.timestamp);
    }

    /// @notice Read-only check. Costs no gas when called off-chain.
    function verifyCertificate(bytes32 certHash)
        external
        view
        returns (bool exists, bool revoked, uint256 issuedAt)
    {
        Record storage r = records[certHash];
        return (r.exists, r.revoked, r.issuedAt);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "New owner is the zero address");
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }
}
