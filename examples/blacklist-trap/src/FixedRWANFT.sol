// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title FixedRWANFT
/// @notice The patched version of VulnerableRWANFT. The fix (SK-01 / P-01a):
///         only block a blacklisted operator on GRANT (`approved == true`).
///         Revocation is always permitted, so a user can never be trapped.
contract FixedRWANFT {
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

    // FIX: only block GRANT. Revocation (approved == false) always goes through.
    function setApprovalForAll(address operator, bool approved) external {
        if (approved) {
            require(!isBlacklisted[operator], "operator blacklisted");
        }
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
