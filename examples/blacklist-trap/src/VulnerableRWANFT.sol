// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title VulnerableRWANFT
/// @notice Minimal RWA-style NFT with a compliance blacklist that contains the
///         classic "inescapable blacklist" trap (knowledge base SK-01 / P-01a).
///
/// The bug: setApprovalForAll reverts for a blacklisted operator on BOTH grant
/// and revoke. A user who approved an operator before it was blacklisted can
/// never revoke that approval. The operator stays approved and can keep moving
/// the user's assets — the blacklist traps the victim instead of the operator.
contract VulnerableRWANFT {
    address public admin;
    mapping(address => bool) public isBlacklisted;
    mapping(address => mapping(address => bool)) private _operatorApprovals;
    mapping(uint256 => address) public ownerOf;

    constructor() {
        admin = msg.sender;
    }

    function mint(address to, uint256 tokenId) external {
        require(msg.sender == admin, "not admin");
        ownerOf[tokenId] = to;
    }

    function setBlacklist(address account, bool blacklisted) external {
        require(msg.sender == admin, "not admin");
        isBlacklisted[account] = blacklisted;
    }

    // BUG (P-01a): this guard blocks `approved == false` as well, so revocation
    // of a blacklisted operator is impossible.
    function setApprovalForAll(address operator, bool approved) external {
        require(!isBlacklisted[operator], "operator blacklisted");
        _operatorApprovals[msg.sender][operator] = approved;
    }

    function isApprovedForAll(address owner, address operator) external view returns (bool) {
        return _operatorApprovals[owner][operator];
    }

    function transferFrom(address from, address to, uint256 tokenId) external {
        require(ownerOf[tokenId] == from, "wrong owner");
        require(
            msg.sender == from || _operatorApprovals[from][msg.sender],
            "not approved"
        );
        ownerOf[tokenId] = to;
    }
}
