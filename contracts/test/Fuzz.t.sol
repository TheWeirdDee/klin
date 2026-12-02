// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import "./FuzzBase.t.sol";

contract FuzzTest is FuzzBase {
    function setUp() public {
        _deploy();
    }

    /// T-C50: random member sets and thresholds. A fleet is created if and only if 2 <= k <= n <= 7 and the
    /// members are strictly ascending; every other shape reverts with the matching custom error.
    function testFuzz_C50_memberSetsAndThresholds(uint8 nRaw, uint8 kRaw, uint256 seed, bool breakOrder) public {
        uint256 n = bound(nRaw, 0, 10);
        uint8 k = uint8(bound(kRaw, 0, 12));
        (address[] memory m, bytes32[] memory kh) = _members(n, seed);
        if (breakOrder && n >= 2) (m[0], m[1]) = (m[1], m[0]);
        bytes[] memory s = new bytes[](n);
        bytes8 fleet = bytes8(uint64(seed));
        bool shapeOk = n >= 2 && n <= 7 && k >= 2 && k <= n && !(breakOrder && n >= 2);
        if (!shapeOk) {
            vm.expectRevert();
            reg.createFleet(fleet, "Fuzz Fleet", k, m, kh, bytes32(0), s);
            assertFalse(reg.getFleet(fleet).exists);
            return;
        }
        _create(fleet, m, kh, k, bytes32(uint256(1)));
        KilnRegistry.Fleet memory f = reg.getFleet(fleet);
        assertTrue(f.exists);
        assertEq(reg.getSet(fleet, 1).threshold, k);
        assertEq(reg.getSet(fleet, 1).members.length, n);
    }

    /// T-C51: random approval orders and duplicate attempts. Ready is reached exactly at the k-th distinct
    /// approval, duplicates always revert, and nothing is accepted after Ready.
    function testFuzz_C51_approvalOrders(uint8 nRaw, uint8 kRaw, uint256 seed) public {
        uint256 n = bound(nRaw, 2, 7);
        uint8 k = uint8(bound(kRaw, 2, n));
        (address[] memory m, bytes32[] memory kh) = _members(n, seed);
        bytes8 fleet = bytes8(uint64(seed | 1));
        _create(fleet, m, kh, k, bytes32(uint256(2)));
        // random permutation of member indices
        uint8[] memory order = new uint8[](n);
        for (uint256 i = 0; i < n; i++) {
            order[i] = uint8(i);
        }
        for (uint256 i = n - 1; i > 0; i--) {
            uint256 j = uint256(keccak256(abi.encode(seed, i))) % (i + 1);
            (order[i], order[j]) = (order[j], order[i]);
        }
        ReleaseInput memory r = _input(1, 1);
        bytes memory d = reg.renderRelease(fleet, "Fuzz Fleet", r);
        reg.proposeRelease(fleet, r, order[0], _tag(m[order[0]], d));
        uint256 approvals = 1;
        for (uint256 i = 1; i < n; i++) {
            // a duplicate attempt before each new approval
            uint8 dupIdx = order[uint256(keccak256(abi.encode(seed, "dup", i))) % i];
            if (approvals < k) {
                bytes memory ds = _tag(m[dupIdx], d);
                vm.expectRevert(abi.encodeWithSelector(DuplicateSigner.selector, m[dupIdx]));
                reg.approveRelease(fleet, 1, dupIdx, ds);
            }
            bytes memory s = _tag(m[order[i]], d);
            if (approvals >= k) {
                vm.expectRevert(ReleaseNotProposed.selector);
                reg.approveRelease(fleet, 1, order[i], s);
                continue;
            }
            reg.approveRelease(fleet, 1, order[i], s);
            approvals++;
            KilnRegistry.Release memory rel = reg.getRelease(fleet, 1);
            assertEq(rel.approvals, approvals);
            assertEq(uint8(rel.status) == uint8(KilnRegistry.Status.Ready), approvals == k);
        }
        assertEq(uint8(reg.getRelease(fleet, 1).status), uint8(KilnRegistry.Status.Ready));
        assertEq(reg.getFleet(fleet).latestReadyCounter, 1);
    }

    function _validProject(bytes memory b) internal pure returns (bool) {
        if (b.length == 0 || b.length > 32) return false;
        for (uint256 i = 0; i < b.length; i++) {
            uint8 c = uint8(b[i]);
            bool ok =
                (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 46 || c == 95 || c == 45;
            if (!ok) return false;
        }
        return true;
    }

    function _validVersion(bytes memory b) internal pure returns (bool) {
        if (b.length == 0 || b.length > 32) return false;
        for (uint256 i = 0; i < b.length; i++) {
            uint8 c = uint8(b[i]);
            bool ok =
                (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 46 || c == 43 || c == 45;
            if (!ok) return false;
        }
        return true;
    }

    function _validName(bytes memory b) internal pure returns (bool) {
        if (b.length == 0 || b.length > 48 || b[0] == 0x20 || b[b.length - 1] == 0x20) return false;
        for (uint256 i = 0; i < b.length; i++) {
            uint8 c = uint8(b[i]);
            bool ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 32 || c == 46
                || c == 95 || c == 45;
            if (!ok) return false;
        }
        return true;
    }

    /// T-C52: random field strings against the format rules. The registry renders a statement iff every
    /// field matches the specified regular expression (checked here by an independent implementation).
    function testFuzz_C52_fieldStringsFollowFormatRules(
        string calldata project,
        string calldata version,
        string calldata name
    ) public {
        ReleaseInput memory r = _input(3, 1);
        r.project = project;
        r.version = version;
        bool expected = _validProject(bytes(project)) && _validVersion(bytes(version)) && _validName(bytes(name));
        try reg.renderRelease(bytes8(uint64(7)), name, r) returns (bytes memory out) {
            assertTrue(expected, "accepted an invalid field");
            assertLe(out.length, 4096);
            // the statement contains the exact lines
            assertTrue(_contains(out, abi.encodePacked("\nproject: ", project, "\n")));
            assertTrue(_contains(out, abi.encodePacked("\nname: ", name, "\n")));
        } catch {
            assertFalse(expected, "rejected a valid field");
        }
    }

    function _contains(bytes memory hay, bytes memory needle) internal pure returns (bool) {
        if (needle.length > hay.length) return false;
        for (uint256 i = 0; i <= hay.length - needle.length; i++) {
            bool ok = true;
            for (uint256 j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) {
                    ok = false;
                    break;
                }
            }
            if (ok) return true;
        }
        return false;
    }

    function _fromAlphabet(uint256 seed, uint256 len, bytes memory alphabet) internal pure returns (string memory) {
        bytes memory out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = alphabet[uint256(keccak256(abi.encode(seed, i))) % alphabet.length];
        }
        return string(out);
    }

    /// T-C52 (positive side): strings built only from the allowed alphabets are always accepted and appear
    /// verbatim in the rendered statement.
    function testFuzz_C52b_validFieldStringsAreAccepted(uint256 seed, uint8 pl, uint8 vl, uint8 nl) public view {
        ReleaseInput memory r = _input(3, 1);
        r.project = _fromAlphabet(seed, bound(pl, 1, 32), "abcXYZ019._-");
        r.version = _fromAlphabet(uint256(keccak256(abi.encode(seed, 1))), bound(vl, 1, 32), "09aZ.+-");
        string memory name = _fromAlphabet(uint256(keccak256(abi.encode(seed, 2))), bound(nl, 1, 48), "Pond Sens0r._-");
        bytes memory nb = bytes(name);
        if (nb[0] == 0x20) nb[0] = "P";
        if (nb[nb.length - 1] == 0x20) nb[nb.length - 1] = "x";
        bytes memory out = reg.renderRelease(bytes8(uint64(7)), name, r);
        assertTrue(_contains(out, abi.encodePacked("\nproject: ", r.project, "\n")));
        assertTrue(_contains(out, abi.encodePacked("\nversion: ", r.version, "\n")));
        assertTrue(_contains(out, abi.encodePacked("\nname: ", name, "\n")));
    }
}
