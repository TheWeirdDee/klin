// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {PrecompileUnavailable} from "./KilnTypes.sol";

// QoreChain post-quantum precompiles (lowercase addresses: Solidity rejects mixed-case literals).
address constant PQC_VERIFY = 0x0000000000000000000000000000000000000a01;
address constant PQC_KEY_STATUS = 0x0000000000000000000000000000000000000a02;
uint256 constant ML_DSA_87_PK_LEN = 2592;
uint256 constant ML_DSA_87_SIG_LEN = 4627;
uint8 constant ALG_ML_DSA_87 = 1;

/// pqcVerify(pubkey, signature, message) -> bool. An inactive precompile address returns success with empty
/// data, so a short or malformed return reverts instead of being read as "false".
function pqcVerify(bytes memory pk, bytes memory sig, bytes memory msg_) view returns (bool) {
    (bool ok, bytes memory ret) =
        PQC_VERIFY.staticcall(abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pk, sig, msg_));
    if (!ok || ret.length != 32) revert PrecompileUnavailable(PQC_VERIFY);
    uint256 v = abi.decode(ret, (uint256));
    if (v > 1) revert PrecompileUnavailable(PQC_VERIFY);
    return v == 1;
}

/// pqcKeyStatus(address) -> (registered, algorithmId, pubkey, possessionProven). The return is validated
/// structurally before decoding so that any malformed answer fails closed with PrecompileUnavailable.
function keyStatus(address a) view returns (bool registered, uint8 algId, bytes memory pk, bool proven) {
    (bool ok, bytes memory ret) = PQC_KEY_STATUS.staticcall(abi.encodeWithSignature("pqcKeyStatus(address)", a));
    if (!ok || ret.length < 160) revert PrecompileUnavailable(PQC_KEY_STATUS);
    uint256 w0 = 0;
    uint256 w1 = 0;
    uint256 w2 = 0;
    uint256 w3 = 0;
    uint256 len = 0;
    assembly ("memory-safe") {
        w0 := mload(add(ret, 32))
        w1 := mload(add(ret, 64))
        w2 := mload(add(ret, 96))
        w3 := mload(add(ret, 128))
        len := mload(add(ret, 160))
    }
    if (w0 > 1 || w1 > 255 || w2 != 128 || w3 > 1 || len > 4096 || ret.length < 160 + ((len + 31) / 32) * 32) {
        revert PrecompileUnavailable(PQC_KEY_STATUS);
    }
    return abi.decode(ret, (bool, uint8, bytes, bool));
}
