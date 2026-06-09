// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {FixedRWANFT} from "../src/FixedRWANFT.sol";

interface Vm {
    function prank(address) external;
}

/// Control test. This runs the SAME exploit attempt as BlacklistTrap.t.sol, but
/// against the patched contract. The exploit does NOT reproduce — revocation
/// succeeds — so against this contract RwasKILL's PoC gate would DROP the
/// finding. That is the false-positive elimination, demonstrated.
contract BlacklistFixedTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    FixedRWANFT nft;
    address admin = address(0xA11CE);
    address user = address(0xB0B);
    address operator = address(0x0DD);

    function setUp() public {
        vm.prank(admin);
        nft = new FixedRWANFT();
        vm.prank(admin);
        nft.mint(user, 1);
    }

    function test_Fixed_RevocationAlwaysWorks() public {
        vm.prank(user);
        nft.setApprovalForAll(operator, true);

        vm.prank(admin);
        nft.setBlacklist(operator, true);

        // Revocation succeeds even though the operator is blacklisted.
        vm.prank(user);
        nft.setApprovalForAll(operator, false);

        // Operator can no longer move the asset. The trap does not exist here.
        assert(!nft.isApprovedForAll(user, operator));
    }
}
