// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

/// @title FundsDataV2 — decoder for the "ALT2" funding-statement envelope
/// @notice Canonical layout (CONTEXT-FUNDING-PLAN.md §A.1):
///   "ALT2" ‖ rpIdLen u16be ‖ rpId ‖ 0xff ‖ advance u128be ‖ coin addr20 ‖
///   refund u128be ‖ reward u128be ‖ expirySeconds u64be ‖ policyId bytes32 ‖
///   nonce u64be ‖ claimsCount u16be ‖ claims ‖ ops
/// Byte identity with deploy-kit/src/funds-data-v2.ts and crates/statement-v2 is
/// enforced by golden vectors (test/.vectors/funds-data-v2.json).
library FundsDataV2 {
    bytes4 internal constant MAGIC = "ALT2";

    struct Policy {
        uint128 advance; // native-ETH gas float (0 = none)
        address coin; // payout ERC20 held by the Store
        uint128 refund;
        uint128 reward;
        uint64 expirySeconds; // relative; Store adds block.timestamp
        bytes32 policyId; // guest policy program (0x0 = default imageId)
        uint64 nonce; // guest-visible id input
    }

    function isV2(bytes calldata d) internal pure returns (bool) {
        return d.length >= 4 && bytes4(d[0:4]) == MAGIC;
    }

    /// @return sepOffset the offset of the 0xff separator (one past the rpId).
    function separatorOffset(bytes calldata d) internal pure returns (uint256 sepOffset) {
        require(isV2(d), "FundsDataV2: not ALT2");
        uint256 rpIdLen = uint16(bytes2(d[4:6]));
        sepOffset = 6 + rpIdLen;
        require(d.length >= sepOffset + 1, "FundsDataV2: truncated rpId");
        require(d[sepOffset] == 0xff, "FundsDataV2: missing separator");
    }

    function rpIdOf(bytes calldata d) internal pure returns (string memory) {
        uint256 rpIdLen = uint16(bytes2(d[4:6]));
        return string(d[6:6 + rpIdLen]);
    }

    /// @dev Policy fields sit directly after the 0xff separator, fixed width 112 bytes.
    function parsePolicy(bytes calldata d) internal pure returns (Policy memory p) {
        uint256 o = separatorOffset(d) + 1;
        require(d.length >= o + 112, "FundsDataV2: truncated policy");
        p.advance = uint128(bytes16(d[o:o + 16]));
        p.coin = address(bytes20(d[o + 16:o + 36]));
        p.refund = uint128(bytes16(d[o + 36:o + 52]));
        p.reward = uint128(bytes16(d[o + 52:o + 68]));
        p.expirySeconds = uint64(bytes8(d[o + 68:o + 76]));
        p.policyId = bytes32(d[o + 76:o + 108]);
        p.nonce = uint64(bytes8(d[o + 108:o + 116]));
    }
}
