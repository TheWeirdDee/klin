// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import "./FuzzBase.t.sol";

/// Drives random actions against one fleet. Ghost variables record what the handler observed.
contract Handler is FuzzBase {
    bytes8 internal constant FLEET = 0xfeedfeedfeedfeed;
    address[] internal m;
    bytes32[] internal kh;
    uint32[] public counters;
    uint32 public ghostLatestReady;
    bool public latestReadyDecreased;
    bool public approvedWhilePaused;
    uint256 public readyEvents;
    mapping(uint32 => bool) internal seenCounter;

    constructor() {
        _deploy();
        (m, kh) = _members(5, 99);
        _create(FLEET, m, kh, 3, bytes32(uint256(5)));
    }

    function registry() external view returns (KilnRegistry) {
        return reg;
    }

    function _track(uint32 c) internal {
        if (!seenCounter[c]) {
            seenCounter[c] = true;
            counters.push(c);
        }
    }

    function _post(bool wasPaused, uint256 approvalsBefore) internal {
        KilnRegistry.Fleet memory f = reg.getFleet(FLEET);
        if (f.latestReadyCounter < ghostLatestReady) latestReadyDecreased = true;
        ghostLatestReady = f.latestReadyCounter;
        if (wasPaused && f.paused && _totalApprovals() > approvalsBefore) approvedWhilePaused = true;
    }

    function _totalApprovals() internal view returns (uint256 t) {
        for (uint256 i = 0; i < counters.length; i++) {
            t += reg.getRelease(FLEET, counters[i]).approvals;
        }
    }

    function propose(uint32 counterRaw, uint8 who) external {
        uint32 c = uint32(bound(counterRaw, 1, 12));
        uint8 i = uint8(bound(who, 0, m.length - 1));
        KilnRegistry.Fleet memory f = reg.getFleet(FLEET);
        ReleaseInput memory r = _input(c, f.setVersion);
        bytes memory d = reg.renderRelease(FLEET, "Fuzz Fleet", r);
        bool wasPaused = f.paused;
        uint256 before = _totalApprovals();
        try reg.proposeRelease(FLEET, r, i, _tag(reg.getSet(FLEET, f.setVersion).members[i], d)) {
            _track(c);
        } catch {}
        _post(wasPaused, before);
    }

    function approve(uint32 counterRaw, uint8 who) external {
        uint32 c = uint32(bound(counterRaw, 1, 12));
        KilnRegistry.Fleet memory f = reg.getFleet(FLEET);
        KilnRegistry.MaintainerSet memory s = reg.getSet(FLEET, f.setVersion);
        uint8 i = uint8(bound(who, 0, s.members.length - 1));
        KilnRegistry.Release memory rel = reg.getRelease(FLEET, c);
        if (rel.status == KilnRegistry.Status.None) return;
        ReleaseInput memory r = _input(c, rel.setVersion);
        bytes memory d = reg.renderRelease(FLEET, "Fuzz Fleet", r);
        bool wasPaused = f.paused;
        uint256 before = _totalApprovals();
        try reg.approveRelease(FLEET, c, i, _tag(s.members[i], d)) {
            if (reg.getRelease(FLEET, c).status == KilnRegistry.Status.Ready) readyEvents++;
        } catch {}
        _post(wasPaused, before);
    }

    function pause(uint8 who) external {
        KilnRegistry.Fleet memory f = reg.getFleet(FLEET);
        KilnRegistry.MaintainerSet memory s = reg.getSet(FLEET, f.setVersion);
        uint8 i = uint8(bound(who, 0, s.members.length - 1));
        bytes memory d = reg.renderPause(FLEET, "Fuzz Fleet", f.setVersion, true, f.pauseSeq + 1);
        try reg.pauseFleet(FLEET, f.pauseSeq + 1, i, _tag(s.members[i], d)) {} catch {}
    }

    function resume() external {
        KilnRegistry.Fleet memory f = reg.getFleet(FLEET);
        KilnRegistry.MaintainerSet memory s = reg.getSet(FLEET, f.setVersion);
        bytes memory d = reg.renderPause(FLEET, "Fuzz Fleet", f.setVersion, false, f.pauseSeq + 1);
        uint8[] memory idx = new uint8[](s.threshold);
        bytes[] memory sigs = new bytes[](s.threshold);
        for (uint8 i = 0; i < s.threshold; i++) {
            idx[i] = i;
            sigs[i] = _tag(s.members[i], d);
        }
        try reg.resumeFleet(FLEET, f.pauseSeq + 1, idx, sigs) {} catch {}
    }

    function revoke(uint32 counterRaw) external {
        uint32 c = uint32(bound(counterRaw, 1, 12));
        KilnRegistry.Fleet memory f = reg.getFleet(FLEET);
        KilnRegistry.MaintainerSet memory s = reg.getSet(FLEET, f.setVersion);
        bytes memory d = reg.renderRevoke(FLEET, "Fuzz Fleet", f.setVersion, c, "fuzz revoke");
        uint8[] memory idx = new uint8[](s.threshold);
        bytes[] memory sigs = new bytes[](s.threshold);
        for (uint8 i = 0; i < s.threshold; i++) {
            idx[i] = i;
            sigs[i] = _tag(s.members[i], d);
        }
        try reg.revokeRelease(FLEET, c, "fuzz revoke", idx, sigs) {
            _track(c);
        } catch {}
    }

    /// Changes the threshold (same members): old quorum and new quorum are the same keys.
    function updateThreshold(uint8 kRaw) external {
        uint8 k = uint8(bound(kRaw, 2, 5));
        KilnRegistry.Fleet memory f = reg.getFleet(FLEET);
        KilnRegistry.MaintainerSet memory old = reg.getSet(FLEET, f.setVersion);
        bytes memory d =
            reg.renderFleetSet(FLEET, "Fuzz Fleet", f.setVersion + 1, k, m, kh, bytes32(uint256(5)), old.dataHash);
        uint8[] memory oi = new uint8[](old.threshold);
        bytes[] memory os = new bytes[](old.threshold);
        for (uint8 i = 0; i < old.threshold; i++) {
            oi[i] = i;
            os[i] = _tag(m[i], d);
        }
        uint8[] memory ni = new uint8[](k);
        bytes[] memory ns = new bytes[](k);
        for (uint8 i = 0; i < k; i++) {
            ni[i] = i;
            ns[i] = _tag(m[i], d);
        }
        try reg.updateSet(FLEET, k, m, kh, bytes32(uint256(5)), oi, os, ni, ns) {} catch {}
    }

    function popcount(uint8 b) public pure returns (uint8 c) {
        while (b != 0) {
            c += b & 1;
            b >>= 1;
        }
    }

    function counterCount() external view returns (uint256) {
        return counters.length;
    }
}

/// T-C60 invariants.
contract InvariantTest is Test {
    Handler internal h;

    function setUp() public {
        h = new Handler();
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](6);
        sel[0] = Handler.propose.selector;
        sel[1] = Handler.approve.selector;
        sel[2] = Handler.pause.selector;
        sel[3] = Handler.resume.selector;
        sel[4] = Handler.revoke.selector;
        sel[5] = Handler.updateThreshold.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    /// Sanity: the handler's actions really succeed, so the invariants are not vacuous.
    function test_handlerActionsMakeProgress() public {
        h.propose(1, 0);
        h.approve(1, 1);
        h.approve(1, 2);
        KilnRegistry r = h.registry();
        assertEq(uint8(r.getRelease(0xfeedfeedfeedfeed, 1).status), uint8(KilnRegistry.Status.Ready));
        h.pause(3);
        assertTrue(r.getFleet(0xfeedfeedfeedfeed).paused);
        h.resume();
        assertFalse(r.getFleet(0xfeedfeedfeedfeed).paused);
        h.updateThreshold(4);
        assertEq(r.getFleet(0xfeedfeedfeedfeed).setVersion, 2);
        h.revoke(1);
        assertEq(uint8(r.getRelease(0xfeedfeedfeedfeed, 1).status), uint8(KilnRegistry.Status.Revoked));
    }

    function invariant_approvalsNeverExceedMembersAndMatchBitmap() public view {
        KilnRegistry reg = h.registry();
        for (uint256 i = 0; i < h.counterCount(); i++) {
            KilnRegistry.Release memory r = reg.getRelease(0xfeedfeedfeedfeed, h.counters(i));
            KilnRegistry.MaintainerSet memory s = reg.getSet(0xfeedfeedfeedfeed, r.setVersion);
            assertLe(r.approvals, s.members.length);
            assertEq(r.approvals, h.popcount(r.approvalBitmap));
        }
    }

    function invariant_latestReadyCounterNeverDecreases() public view {
        assertFalse(h.latestReadyDecreased());
    }

    function invariant_readyReleaseHadAtLeastKDistinctSigners() public view {
        KilnRegistry reg = h.registry();
        for (uint256 i = 0; i < h.counterCount(); i++) {
            KilnRegistry.Release memory r = reg.getRelease(0xfeedfeedfeedfeed, h.counters(i));
            if (r.status == KilnRegistry.Status.Ready || (r.status == KilnRegistry.Status.Revoked && r.approvals >= 2))
            {
                KilnRegistry.MaintainerSet memory s = reg.getSet(0xfeedfeedfeedfeed, r.setVersion);
                if (r.status == KilnRegistry.Status.Ready) assertGe(h.popcount(r.approvalBitmap), s.threshold);
            }
        }
    }

    function invariant_pausedFleetNeverGainsApprovals() public view {
        assertFalse(h.approvedWhilePaused());
    }
}
