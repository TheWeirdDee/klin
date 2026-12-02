// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import "../src/KilnTypes.sol";
import {KilnRegistry} from "../src/KilnRegistry.sol";
import {PQC_VERIFY, PQC_KEY_STATUS} from "../src/PqcPrecompiles.sol";
import {PqcVerifyDouble, PqcKeyStatusDouble} from "./doubles/PqcDoubles.sol";

/// Fuzz/invariant base. Uses the precompile double's tag-signature mode (TEST DOUBLE ONLY) so registry logic
/// can be exercised over arbitrary statements; real ML-DSA-87 bytes are covered by Registry.t.sol.
abstract contract FuzzBase is Test {
    address internal constant LIB = address(uint160(0x004b494c4e53544d54000000000000000000000001));
    KilnRegistry internal reg;

    function _deploy() internal {
        vm.etch(PQC_VERIFY, address(new PqcVerifyDouble()).code);
        vm.etch(PQC_KEY_STATUS, address(new PqcKeyStatusDouble()).code);
        PqcVerifyDouble(PQC_VERIFY).setFuzzMode(true);
        vm.etch(LIB, vm.getDeployedCode("KilnStatements.sol:KilnStatements"));
        reg = new KilnRegistry("qorechain-diana");
    }

    function _pk(address a) internal pure returns (bytes memory out) {
        out = new bytes(2592);
        for (uint256 i = 0; i < 81; i++) {
            bytes32 w = keccak256(abi.encode(a, i));
            assembly ("memory-safe") {
                mstore(add(add(out, 32), mul(i, 32)), w)
            }
        }
    }

    function _register(address a) internal returns (bytes32 keyHash) {
        bytes memory k = _pk(a);
        PqcKeyStatusDouble(PQC_KEY_STATUS).setKey(a, true, 1, k, true);
        return sha256(k);
    }

    function _tag(address a, bytes memory data) internal view returns (bytes memory s) {
        bytes memory m = abi.encodePacked("qorechain-msg-v1|", reg.chainId(), "|", data);
        s = new bytes(4627);
        bytes32 t = keccak256(abi.encode(_pk(a), m));
        assembly ("memory-safe") {
            mstore(add(s, 32), t)
        }
    }

    function _members(uint256 n, uint256 seed) internal returns (address[] memory m, bytes32[] memory k) {
        m = new address[](n);
        k = new bytes32[](n);
        uint160 cur = uint160(uint256(keccak256(abi.encode(seed))) % 1e30) + 1000;
        for (uint256 i = 0; i < n; i++) {
            cur += uint160(1 + uint256(keccak256(abi.encode(seed, i))) % 1e12);
            m[i] = address(cur);
            k[i] = _register(m[i]);
        }
    }

    function _create(bytes8 fleet, address[] memory m, bytes32[] memory k, uint8 threshold, bytes32 beacon) internal {
        bytes memory d = reg.renderFleetSet(fleet, "Fuzz Fleet", 1, threshold, m, k, beacon, bytes32(0));
        bytes[] memory s = new bytes[](m.length);
        for (uint256 i = 0; i < m.length; i++) {
            s[i] = _tag(m[i], d);
        }
        reg.createFleet(fleet, "Fuzz Fleet", threshold, m, k, beacon, s);
    }

    function _input(uint32 counter, uint32 setVersion) internal pure returns (ReleaseInput memory r) {
        r.setVersion = setVersion;
        r.counter = counter;
        r.project = "fuzz-app";
        r.version = "1.0.0";
        r.imageSha256 = keccak256(abi.encode("img", counter));
        r.imageSize = 1000 + counter;
        r.payloadSha256 = r.imageSha256;
    }
}
