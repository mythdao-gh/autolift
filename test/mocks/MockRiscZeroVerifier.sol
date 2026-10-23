// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {IRiscZeroVerifier, Receipt} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";

/// Minimal mock of IRiscZeroVerifier for unit tests: accepts or rejects by flag.
contract MockRiscZeroVerifier is IRiscZeroVerifier {
    bool public accept = true;

    function setAccept(bool a) external {
        accept = a;
    }

    function verify(bytes calldata, bytes32, bytes32) external view {
        require(accept, "mock: rejected proof");
    }

    function verifyIntegrity(Receipt calldata) external pure {
        revert("mock: unused");
    }
}
