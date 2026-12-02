// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import "../src/KilnTypes.sol";
import {KilnRegistry} from "../src/KilnRegistry.sol";
import {PQC_VERIFY, PQC_KEY_STATUS} from "../src/PqcPrecompiles.sol";
import {PqcVerifyDouble, PqcKeyStatusDouble} from "./doubles/PqcDoubles.sol";

struct Triple {
    bytes msg;
    bytes pk;
    bytes sig;
}

/// Shared set-up: precompile doubles, the linked statement library and a registry at a fixed address so the
/// fixture signatures (which name that registry in every statement) are valid in the tests.
abstract contract KilnBase is Test {
    address internal constant REGISTRY = address(uint160(0x004b494c4e00000000000000000000000000000001));
    address internal constant LIB = address(uint160(0x004b494c4e53544d54000000000000000000000001));
    bytes8 internal constant FLEET = 0x0123456789abcdef;
    string internal constant NAME = "Pond Sensors";

    KilnRegistry internal reg;
    string internal json;
    string[] internal v1Order;
    string[] internal v2Order;
    // Fixture caches: filled once in setUp so accessors are plain storage reads. (Reading files through
    // cheatcodes after vm.expectRevert would consume the expectation.)
    mapping(string => address) internal addrC;
    mapping(string => bytes) internal pkC;
    mapping(string => bytes32) internal khC;
    mapping(string => bytes) internal sigC;
    mapping(string => bytes) internal dataC;
    bytes32 internal beaconKh;
    mapping(uint256 => bytes32) internal imgC;
    mapping(string => bytes32) internal kemC;
    bytes32 internal sealed9C;

    function setUp() public virtual {
        vm.etch(PQC_VERIFY, address(new PqcVerifyDouble()).code);
        vm.etch(PQC_KEY_STATUS, address(new PqcKeyStatusDouble()).code);
        vm.etch(LIB, vm.getDeployedCode("KilnStatements.sol:KilnStatements"));
        deployCodeTo("KilnRegistry.sol:KilnRegistry", abi.encode("qorechain-diana"), REGISTRY);
        reg = KilnRegistry(REGISTRY);
        json = vm.readFile("test/fixtures/meta.json");
        string[7] memory names = ["ada", "tolu", "musa", "musa2", "dev1", "dev2", "mallory"];
        for (uint256 i = 0; i < names.length; i++) {
            string memory p = string.concat(".actors.", names[i]);
            addrC[names[i]] = vm.parseJsonAddress(json, string.concat(p, ".address"));
            pkC[names[i]] = vm.parseJsonBytes(json, string.concat(p, ".pk"));
            khC[names[i]] = vm.parseJsonBytes32(json, string.concat(p, ".keyHash"));
            PqcKeyStatusDouble(PQC_KEY_STATUS).setKey(addrC[names[i]], true, 1, pkC[names[i]], true);
        }
        beaconKh = vm.parseJsonBytes32(json, ".beaconKeyHash");
        for (uint256 c = 1; c <= 9; c++) {
            imgC[c] = vm.parseJsonBytes32(json, string.concat(".images.", vm.toString(c)));
        }
        sealed9C = vm.parseJsonBytes32(json, ".sealed9");
        kemC["dev1"] = vm.parseJsonBytes32(json, ".kem.dev1");
        kemC["dev2"] = vm.parseJsonBytes32(json, ".kem.dev2");
        // every fixture signature is a real ML-DSA-87 signature; register (pk, sig, message) for the double
        string[] memory rows = vm.split(vm.trim(vm.readFile("test/fixtures/index.txt")), "\n");
        for (uint256 i = 0; i < rows.length; i++) {
            string[] memory c = vm.split(rows[i], " ");
            string memory path = string.concat("test/fixtures/sigs/", c[0], "_", c[1], ".hex");
            bytes memory s_ = vm.parseBytes(vm.trim(vm.readFile(path)));
            sigC[string.concat(c[0], "_", c[1])] = s_;
            if (dataC[c[0]].length == 0) {
                dataC[c[0]] = vm.parseBytes(vm.trim(vm.readFile(string.concat("test/fixtures/data/", c[0], ".hex"))));
            }
            bytes memory msg_ = abi.encodePacked("qorechain-msg-v1|", c[2], "|", dataC[c[0]]);
            PqcVerifyDouble(PQC_VERIFY).allow(pkC[c[1]], s_, msg_);
        }

        // statements that are rendered from inputs but never signed in the fixtures
        v1Order = vm.parseJsonStringArray(json, ".v1Order");
        v2Order = vm.parseJsonStringArray(json, ".v2Order");
    }

    // ---- fixture accessors (storage reads)
    function addr(string memory who) internal view returns (address) {
        return addrC[who];
    }

    function pk(string memory who) internal view returns (bytes memory) {
        return pkC[who];
    }

    function keyHash(string memory who) internal view returns (bytes32) {
        return khC[who];
    }

    function sig(string memory label, string memory who) internal view returns (bytes memory) {
        bytes memory s = sigC[string.concat(label, "_", who)];
        require(s.length == 4627, string.concat("no fixture signature ", label, "_", who));
        return s;
    }

    function data(string memory label) internal view returns (bytes memory) {
        return dataC[label];
    }

    function beaconKeyHash() internal view returns (bytes32) {
        return beaconKh;
    }

    function imgHash(uint256 counter) internal view returns (bytes32) {
        return imgC[counter];
    }

    function kemHash(string memory dev) internal view returns (bytes32) {
        return kemC[dev];
    }

    function sealedHash() internal view returns (bytes32) {
        return sealed9C;
    }

    function _str(uint256 v) internal pure returns (string memory) {
        if (v == 0) return "0";
        uint256 t = v;
        uint256 d;
        while (t != 0) {
            d++;
            t /= 10;
        }
        bytes memory b = new bytes(d);
        while (v != 0) {
            b[--d] = bytes1(uint8(48 + (v % 10)));
            v /= 10;
        }
        return string(b);
    }

    function members(string[] storage order) internal view returns (address[] memory m, bytes32[] memory k) {
        m = new address[](order.length);
        k = new bytes32[](order.length);
        for (uint256 i = 0; i < order.length; i++) {
            m[i] = addr(order[i]);
            k[i] = keyHash(order[i]);
        }
    }

    function idxOf(string[] storage order, string memory who) internal view returns (uint8) {
        for (uint256 i = 0; i < order.length; i++) {
            if (keccak256(bytes(order[i])) == keccak256(bytes(who))) return uint8(i);
        }
        revert("actor not in set");
    }

    // ---- scenario actions
    function createV1() internal {
        (address[] memory m, bytes32[] memory k) = members(v1Order);
        bytes[] memory s = new bytes[](3);
        for (uint256 i = 0; i < 3; i++) {
            s[i] = sig("gen", v1Order[i]);
        }
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), s);
    }

    function releaseInput(uint32 counter, uint32 setVersion) internal view returns (ReleaseInput memory r) {
        r.setVersion = setVersion;
        r.counter = counter;
        r.project = "kiln-demo-sensor";
        r.version = string.concat("1.4.", _str(counter));
        r.imageSha256 = imgC[counter];
        r.imageSize = 800000 + counter;
        r.payloadSha256 = r.imageSha256;
    }

    function propose(uint32 counter, string memory who) internal {
        string memory label = string.concat("rel", _str(counter));
        reg.proposeRelease(FLEET, releaseInput(counter, 1), idxOf(v1Order, who), sig(label, who));
    }

    function approve(uint32 counter, string memory who) internal {
        string memory label = string.concat("rel", _str(counter));
        reg.approveRelease(FLEET, counter, idxOf(v1Order, who), sig(label, who));
    }

    // Revert-expecting variants: arguments (which read fixture files through cheatcodes) are prepared first, so
    // vm.expectRevert applies to the registry call itself.
    function proposeRevert(bytes memory err, uint32 counter, string memory who) internal {
        ReleaseInput memory r = releaseInput(counter, 1);
        uint8 i = idxOf(v1Order, who);
        bytes memory s = sig(string.concat("rel", _str(counter)), who);
        vm.expectRevert(err);
        reg.proposeRelease(FLEET, r, i, s);
    }

    function approveRevert(bytes memory err, uint32 counter, string memory who) internal {
        uint8 i = idxOf(v1Order, who);
        bytes memory s = sig(string.concat("rel", _str(counter)), who);
        vm.expectRevert(err);
        reg.approveRelease(FLEET, counter, i, s);
    }

    function enrollRevert(bytes memory err, string memory dev, string memory label) internal {
        address d = addr(dev);
        bytes32 kh = keyHash(dev);
        bytes memory ds = sig(label, dev);
        uint8 mi = idxOf(v1Order, "ada");
        bytes memory ms = sig(label, "ada");
        vm.expectRevert(err);
        reg.enrollDevice(FLEET, d, kh, kemC[dev], 1, ds, mi, ms);
    }

    function ready(uint32 counter) internal {
        propose(counter, "ada");
        approve(counter, "tolu");
    }

    function two(string memory label, string memory a, string memory b)
        internal
        view
        returns (uint8[] memory idx, bytes[] memory s)
    {
        idx = new uint8[](2);
        s = new bytes[](2);
        idx[0] = idxOf(v1Order, a);
        idx[1] = idxOf(v1Order, b);
        s[0] = sig(label, a);
        s[1] = sig(label, b);
    }

    function updateToV2() internal {
        (address[] memory m, bytes32[] memory k) = members(v2Order);
        (uint8[] memory oi, bytes[] memory os) = two("set2", "ada", "tolu");
        uint8[] memory ni = new uint8[](2);
        bytes[] memory ns = new bytes[](2);
        ni[0] = idxOf(v2Order, "ada");
        ni[1] = idxOf(v2Order, "musa2");
        ns[0] = sig("set2", "ada");
        ns[1] = sig("set2", "musa2");
        reg.updateSet(FLEET, 2, m, k, beaconKeyHash(), oi, os, ni, ns);
    }

    function enroll(string memory dev, string memory label) internal {
        reg.enrollDevice(
            FLEET, addr(dev), keyHash(dev), kemC[dev], 1, sig(label, dev), idxOf(v1Order, "ada"), sig(label, "ada")
        );
    }

    function setKeyStatus(string memory who, bool registered, uint8 alg, bytes memory key, bool proven) internal {
        PqcKeyStatusDouble(PQC_KEY_STATUS).setKey(addr(who), registered, alg, key, proven);
    }
}
