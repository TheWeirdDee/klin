// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import "../src/KilnTypes.sol";
import {KilnStatements} from "../src/KilnStatements.sol";

/// T-X03: the Solidity renderers must reproduce every shared vector byte for byte.
contract VectorsTest is Test {
    address internal constant LIB = address(uint160(0x004b494c4e53544d54000000000000000000000001));
    string internal json;
    string[] internal codes;

    function setUp() public {
        vm.etch(LIB, vm.getDeployedCode("KilnStatements.sol:KilnStatements"));
        json = vm.readFile("../spec/vectors/statements-v1.json");
        codes = vm.parseJsonStringArray(json, ".codes");
    }

    function _p(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".cases[", vm.toString(i), "].sol.", field);
    }

    function _s(uint256 i, string memory f) internal view returns (string memory) {
        return vm.parseJsonString(json, _p(i, f));
    }

    function _u(uint256 i, string memory f) internal view returns (uint256) {
        return vm.parseUint(vm.parseJsonString(json, _p(i, f)));
    }

    function _b(uint256 i, string memory f) internal view returns (bytes32) {
        return vm.parseJsonBytes32(json, _p(i, f));
    }

    function _a(uint256 i, string memory f) internal view returns (address) {
        return vm.parseJsonAddress(json, _p(i, f));
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function _domain(uint256 i) internal view returns (Domain memory d) {
        d.chain = _s(i, "chain");
        d.registry = _a(i, "registry");
        d.fleet = bytes8(vm.parseJsonBytes(json, string.concat(".cases[", vm.toString(i), "].sol.fleetHex")));
        d.name = _s(i, "name");
    }

    function _codeIndex(string memory c) internal view returns (uint8) {
        for (uint256 i = 0; i < codes.length; i++) {
            if (_eq(codes[i], c)) return uint8(i);
        }
        revert("unknown code");
    }

    function _render(uint256 i, string memory t) internal view returns (bytes memory) {
        Domain memory d = _domain(i);
        if (_eq(t, "fleet-set")) {
            address[] memory m = vm.parseJsonAddressArray(json, _p(i, "addresses"));
            bytes32[] memory k = vm.parseJsonBytes32Array(json, _p(i, "keyHashes"));
            return KilnStatements.fleetSet(
                d, uint32(_u(i, "setVersion")), uint8(_u(i, "threshold")), m, k, _b(i, "beacon"), _b(i, "previous")
            );
        }
        if (_eq(t, "release")) {
            ReleaseInput memory r;
            r.setVersion = uint32(_u(i, "setVersion"));
            r.counter = uint32(_u(i, "counter"));
            r.project = _s(i, "project");
            r.version = _s(i, "version");
            r.imageSha256 = _b(i, "imageSha256");
            r.imageSize = uint32(_u(i, "imageSize"));
            r.isSealed = _eq(_s(i, "payload"), "sealed");
            r.payloadSha256 = _b(i, "payloadSha256");
            r.epoch = uint32(_u(i, "epoch"));
            return KilnStatements.release(d, r);
        }
        if (_eq(t, "revoke")) {
            return KilnStatements.revoke(d, uint32(_u(i, "setVersion")), uint32(_u(i, "counter")), _s(i, "reason"));
        }
        if (_eq(t, "pause")) {
            return KilnStatements.pause(
                d, uint32(_u(i, "setVersion")), _eq(_s(i, "state"), "paused"), uint32(_u(i, "pauseSeq"))
            );
        }
        if (_eq(t, "device-enroll")) {
            return KilnStatements.deviceEnroll(
                d,
                uint32(_u(i, "setVersion")),
                _a(i, "device"),
                _b(i, "deviceKey"),
                _b(i, "kemKey"),
                uint32(_u(i, "enrollSeq"))
            );
        }
        if (_eq(t, "device-remove")) {
            return
                KilnStatements.deviceRemove(d, uint32(_u(i, "setVersion")), _a(i, "device"), uint32(_u(i, "newEpoch")));
        }
        if (_eq(t, "install")) {
            InstallInput memory r;
            r.device = _a(i, "device");
            r.setVersion = uint32(_u(i, "setVersion"));
            r.counter = uint32(_u(i, "counter"));
            r.version = _s(i, "version");
            r.imageSha256 = _b(i, "imageSha256");
            string memory res = _s(i, "result");
            r.result = _eq(res, "installed") ? 0 : _eq(res, "refused") ? 1 : _eq(res, "rolled-back") ? 2 : 3;
            r.code = _codeIndex(_s(i, "code"));
            r.bootSeq = uint32(_u(i, "bootSeq"));
            return KilnStatements.install(d, r);
        }
        BeaconInput memory b;
        b.beaconSeq = uint64(_u(i, "beaconSeq"));
        b.latestCounter = uint32(_u(i, "latestCounter"));
        b.revokedSha256 = _b(i, "revokedSha256");
        b.paused = vm.parseJsonBool(json, _p(i, "paused"));
        b.epoch = uint32(_u(i, "epoch"));
        b.registryBlock = uint64(_u(i, "registryBlock"));
        b.issued = uint64(_u(i, "issued"));
        b.expires = uint64(_u(i, "expires"));
        return KilnStatements.beacon(d, uint32(_u(i, "setVersion")), b);
    }

    function test_X03_solidityRenderersMatchEveryVector() public view {
        uint256 n = abi.decode(vm.parseJson(json, ".cases[*].id"), (string[])).length;
        assertGe(n, 40);
        for (uint256 i = 0; i < n; i++) {
            string memory t = vm.parseJsonString(json, string.concat(".cases[", vm.toString(i), "].type"));
            bytes memory want = vm.parseJsonBytes(json, string.concat(".cases[", vm.toString(i), "].dataHex"));
            bytes memory got = _render(i, t);
            assertEq(got, want, vm.parseJsonString(json, string.concat(".cases[", vm.toString(i), "].id")));
            assertEq(sha256(got), vm.parseJsonBytes32(json, string.concat(".cases[", vm.toString(i), "].sha256Hex")));
        }
    }
}
