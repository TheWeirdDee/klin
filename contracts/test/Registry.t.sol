// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import "./Base.t.sol";
import {PqcKeyStatusDouble, PqcVerifyDouble, EmptyReturnDouble, RawReturnDouble} from "./doubles/PqcDoubles.sol";

contract RegistryTest is KilnBase {
    // ================================================================ K-01 fleet creation
    function test_C01_refusesBadShapes() public {
        (address[] memory m, bytes32[] memory k) = members(v1Order);
        bytes[] memory s = new bytes[](3);
        // n < 2
        address[] memory m1 = new address[](1);
        bytes32[] memory k1 = new bytes32[](1);
        m1[0] = m[0];
        k1[0] = k[0];
        vm.expectRevert(BadMemberCount.selector);
        reg.createFleet(FLEET, NAME, 2, m1, k1, beaconKeyHash(), new bytes[](1));
        // n > 7
        address[] memory m8 = new address[](8);
        bytes32[] memory k8 = new bytes32[](8);
        for (uint256 i = 0; i < 8; i++) {
            m8[i] = address(uint160(i + 1));
        }
        vm.expectRevert(BadMemberCount.selector);
        reg.createFleet(FLEET, NAME, 2, m8, k8, beaconKeyHash(), new bytes[](8));
        // k < 2 and k > n
        vm.expectRevert(BadThreshold.selector);
        reg.createFleet(FLEET, NAME, 1, m, k, beaconKeyHash(), s);
        vm.expectRevert(BadThreshold.selector);
        reg.createFleet(FLEET, NAME, 4, m, k, beaconKeyHash(), s);
        // duplicate and unsorted members
        address[] memory dup = new address[](3);
        dup[0] = m[0];
        dup[1] = m[0];
        dup[2] = m[2];
        vm.expectRevert(MembersNotSorted.selector);
        reg.createFleet(FLEET, NAME, 2, dup, k, beaconKeyHash(), s);
        address[] memory uns = new address[](3);
        uns[0] = m[1];
        uns[1] = m[0];
        uns[2] = m[2];
        vm.expectRevert(MembersNotSorted.selector);
        reg.createFleet(FLEET, NAME, 2, uns, k, beaconKeyHash(), s);
    }

    function test_C02_refusesBadKeyStatus() public {
        (address[] memory m, bytes32[] memory k) = members(v1Order);
        bytes[] memory s = new bytes[](3);
        for (uint256 i = 0; i < 3; i++) {
            s[i] = sig("gen", v1Order[i]);
        }
        string memory who = v1Order[1];
        bytes memory key = pk(who);
        setKeyStatus(who, false, 0, "", false);
        vm.expectRevert(abi.encodeWithSelector(KeyNotRegistered.selector, addr(who)));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), s);
        setKeyStatus(who, true, 2, key, true);
        vm.expectRevert(abi.encodeWithSelector(WrongAlgorithm.selector, addr(who)));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), s);
        setKeyStatus(who, true, 1, key, false);
        vm.expectRevert(abi.encodeWithSelector(KeyNotProven.selector, addr(who)));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), s);
        setKeyStatus(who, true, 1, pk("mallory"), true);
        vm.expectRevert(abi.encodeWithSelector(KeyDrift.selector, addr(who)));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), s);
    }

    function test_C03_requiresEveryMemberSignatureOverExactStatement() public {
        (address[] memory m, bytes32[] memory k) = members(v1Order);
        bytes[] memory s = new bytes[](3);
        for (uint256 i = 0; i < 3; i++) {
            s[i] = sig("gen", v1Order[i]);
        }
        // missing signature
        bytes[] memory two_ = new bytes[](2);
        two_[0] = s[0];
        two_[1] = s[1];
        vm.expectRevert(abi.encodeWithSelector(BadField.selector, "sigs"));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), two_);
        // a signature from another member's key
        bytes[] memory swapped = new bytes[](3);
        swapped[0] = s[1];
        swapped[1] = s[0];
        swapped[2] = s[2];
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, m[0]));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), swapped);
        // truncated signature
        bytes[] memory trunc = new bytes[](3);
        trunc[0] = s[0];
        trunc[1] = s[1];
        trunc[2] = new bytes(4626);
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, m[2]));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), trunc);
        // different fleet name changes the statement, so the signatures no longer verify
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, m[0]));
        reg.createFleet(FLEET, "Pond Sensorz", 2, m, k, beaconKeyHash(), s);
        // valid
        vm.expectEmit(true, false, false, false);
        emit KilnRegistry.FleetCreated(FLEET, NAME, 1, 2, m, k, beaconKeyHash(), bytes32(0));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), s);
        KilnRegistry.Fleet memory f = reg.getFleet(FLEET);
        assertTrue(f.exists);
        assertEq(f.setVersion, 1);
        assertEq(f.epoch, 1);
        KilnRegistry.MaintainerSet memory set = reg.getSet(FLEET, 1);
        assertEq(set.threshold, 2);
        assertEq(set.dataHash, sha256(data("gen")));
    }

    function test_C03b_crossDomainSignaturesAreRefused() public {
        (address[] memory m, bytes32[] memory k) = members(v1Order);
        bytes[] memory s = new bytes[](3);
        for (uint256 i = 0; i < 3; i++) {
            s[i] = sig("gen", v1Order[i]);
        }
        // ada's signature over the same statement but for chain qorechain-vladi
        uint256 ai = idxOf(v1Order, "ada");
        s[ai] = sig("gen_vladi", "ada");
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr("ada")));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), s);
        // ada's signature over a statement that names another registry
        s[ai] = sig("gen_otherreg", "ada");
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr("ada")));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), s);
    }

    function test_C04_fleetIdMustBeUnused() public {
        createV1();
        (address[] memory m, bytes32[] memory k) = members(v1Order);
        bytes[] memory s = new bytes[](3);
        vm.expectRevert(FleetExists.selector);
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), s);
    }

    function test_noOwnerAnyCallerWithValidSignatures() public {
        vm.prank(address(0xBEEF));
        createV1();
        assertTrue(reg.getFleet(FLEET).exists);
    }

    // ================================================================ K-02 release proposal and approval
    function test_C10_firstApprovalProposesThenDistinctApprovals() public {
        createV1();
        vm.expectEmit(true, true, true, true);
        emit KilnRegistry.ApprovalRecorded(FLEET, 1, addr("ada"), 1);
        propose(1, "ada");
        KilnRegistry.Release memory r = reg.getRelease(FLEET, 1);
        assertEq(uint8(r.status), uint8(KilnRegistry.Status.Proposed));
        assertEq(r.approvals, 1);
        approve(1, "tolu");
        r = reg.getRelease(FLEET, 1);
        assertEq(r.approvals, 2);
        assertEq(uint8(r.status), uint8(KilnRegistry.Status.Ready));
        assertEq(reg.getFleet(FLEET).latestReadyCounter, 1);
    }

    function test_C11_duplicateApprovalReverts() public {
        createV1();
        propose(1, "ada");
        approveRevert(abi.encodeWithSelector(DuplicateSigner.selector, addr("ada")), 1, "ada");
    }

    function test_C12_counterMustBeNewer() public {
        createV1();
        ready(3);
        // proposing an older or equal counter
        proposeRevert(abi.encodeWithSelector(CounterNotNewer.selector, 2, 3), 2, "ada");
        proposeRevert(abi.encodeWithSelector(CounterNotNewer.selector, 3, 3), 3, "tolu");
        // a release proposed earlier cannot be approved once a newer one is ready
        // (counter 4 proposed first, 5 becomes ready, 4 can no longer be approved)
        propose(4, "ada");
        ready(5);
        approveRevert(abi.encodeWithSelector(CounterNotNewer.selector, 4, 5), 4, "tolu");
    }

    function test_C13_staleSetVersionReverts() public {
        createV1();
        propose(6, "ada");
        updateToV2();
        approveRevert(abi.encodeWithSelector(StaleSetVersion.selector, 1, 2), 6, "tolu");
        (KilnRegistry.Status st, bool stale) = reg.releaseState(FLEET, 6);
        assertEq(uint8(st), uint8(KilnRegistry.Status.Proposed));
        assertTrue(stale);
        // a proposal still carrying the old set version is refused too
        vm.expectRevert(abi.encodeWithSelector(StaleSetVersion.selector, 1, 2));
        reg.proposeRelease(FLEET, releaseInput(7, 1), idxOf(v1Order, "ada"), sig("rel7", "ada"));
    }

    function test_C13b_staleReleaseCanBeProposedAgainUnderNewSet() public {
        createV1();
        propose(6, "ada");
        updateToV2();
        reg.proposeRelease(FLEET, releaseInput(6, 2), idxOf(v2Order, "ada"), sig("rel6v2", "ada"));
        reg.approveRelease(FLEET, 6, idxOf(v2Order, "musa2"), sig("rel6v2", "musa2"));
        assertEq(uint8(reg.getRelease(FLEET, 6).status), uint8(KilnRegistry.Status.Ready));
        // a Ready release's counter cannot be reused
        vm.expectRevert(abi.encodeWithSelector(CounterNotNewer.selector, 6, 6));
        reg.proposeRelease(FLEET, releaseInput(6, 2), idxOf(v2Order, "tolu"), sig("rel6v2", "tolu"));
    }

    function test_C14_releaseReadyEmittedExactlyAtThreshold() public {
        createV1();
        vm.recordLogs();
        propose(1, "ada");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            assertTrue(logs[i].topics[0] != KilnRegistry.ReleaseReady.selector, "ready too early");
        }
        vm.expectEmit(true, true, false, false);
        emit KilnRegistry.ReleaseReady(FLEET, 1);
        approve(1, "musa");
        // a third approval after Ready is refused
        approveRevert(abi.encodePacked(ReleaseNotProposed.selector), 1, "tolu");
    }

    function test_C15_maxSizeStatementStaysWithinLimit() public {
        createV1();
        ReleaseInput memory r = releaseInput(1, 1);
        r.project = "p123456789012345678901234567890p";
        r.version = "v123456789012345678901234567890v";
        bytes memory d = reg.renderRelease(FLEET, NAME, r);
        assertLt(d.length, 4096);
        r.project = "bad project";
        vm.expectRevert(abi.encodeWithSelector(BadField.selector, "project"));
        reg.renderRelease(FLEET, NAME, r);
    }

    function test_proposeFieldChecks() public {
        createV1();
        ReleaseInput memory r = releaseInput(1, 1);
        r.imageSize = 0;
        vm.expectRevert(abi.encodeWithSelector(BadField.selector, "image-size"));
        reg.proposeRelease(FLEET, r, 0, sig("rel1", "ada"));
        r = releaseInput(1, 1);
        r.payloadSha256 = bytes32(uint256(1));
        vm.expectRevert(abi.encodeWithSelector(BadField.selector, "payload"));
        reg.proposeRelease(FLEET, r, 0, sig("rel1", "ada"));
        // a non-member signer index
        vm.expectRevert(abi.encodeWithSelector(BadField.selector, "memberIdx"));
        reg.proposeRelease(FLEET, releaseInput(1, 1), 3, sig("rel1", "ada"));
        // a signature by a key outside the set (mallory) under a member's index
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr(v1Order[0])));
        reg.proposeRelease(FLEET, releaseInput(1, 1), 0, sig("rel1", "mallory"));
        vm.expectRevert(abi.encodeWithSelector(FleetNotFound.selector));
        reg.proposeRelease(bytes8(uint64(1)), releaseInput(1, 1), 0, sig("rel1", "ada"));
    }

    function test_sealedReleaseApproval() public {
        createV1();
        ReleaseInput memory r = releaseInput(9, 1);
        r.isSealed = true;
        r.epoch = 1;
        r.payloadSha256 = sealedHash();
        reg.proposeRelease(FLEET, r, idxOf(v1Order, "ada"), sig("rel9", "ada"));
        reg.approveRelease(FLEET, 9, idxOf(v1Order, "musa"), sig("rel9", "musa"));
        KilnRegistry.Release memory rel = reg.getRelease(FLEET, 9);
        assertTrue(rel.isSealed);
        assertEq(rel.epoch, 1);
    }

    // ================================================================ K-07 revocation
    function test_C20_revocationNeedsQuorum() public {
        createV1();
        ready(1);
        (uint8[] memory i1, bytes[] memory s1) = two("revoke1", "ada", "tolu");
        uint8[] memory one = new uint8[](1);
        bytes[] memory oneSig = new bytes[](1);
        one[0] = i1[0];
        oneSig[0] = s1[0];
        vm.expectRevert(abi.encodeWithSelector(QuorumNotMet.selector, 1, 2));
        reg.revokeRelease(FLEET, 1, "Bad firmware", one, oneSig);
        // duplicate signer counts once
        uint8[] memory dupI = new uint8[](2);
        bytes[] memory dupS = new bytes[](2);
        dupI[0] = i1[0];
        dupI[1] = i1[0];
        dupS[0] = s1[0];
        dupS[1] = s1[0];
        vm.expectRevert(abi.encodeWithSelector(DuplicateSigner.selector, addr(v1Order[i1[0]])));
        reg.revokeRelease(FLEET, 1, "Bad firmware", dupI, dupS);
        // a different reason is a different statement
        vm.expectRevert();
        reg.revokeRelease(FLEET, 1, "Other reason", i1, s1);
        vm.expectEmit(true, true, false, true);
        emit KilnRegistry.ReleaseRevoked(FLEET, 1, "Bad firmware");
        reg.revokeRelease(FLEET, 1, "Bad firmware", i1, s1);
        assertEq(uint8(reg.getRelease(FLEET, 1).status), uint8(KilnRegistry.Status.Revoked));
        assertEq(reg.getRevoked(FLEET).length, 1);
        vm.expectRevert(ReleaseRevokedAlready.selector);
        reg.revokeRelease(FLEET, 1, "Bad firmware", i1, s1);
        // an unknown counter
        vm.expectRevert(ReleaseNotProposed.selector);
        reg.revokeRelease(FLEET, 77, "Bad firmware", i1, s1);
    }

    function test_revocationWorksWhilePaused() public {
        createV1();
        ready(1);
        reg.pauseFleet(FLEET, 1, idxOf(v1Order, "musa"), sig("pause1", "musa"));
        (uint8[] memory i1, bytes[] memory s1) = two("revoke1", "ada", "tolu");
        reg.revokeRelease(FLEET, 1, "Bad firmware", i1, s1);
        assertEq(uint8(reg.getRelease(FLEET, 1).status), uint8(KilnRegistry.Status.Revoked));
    }

    // ================================================================ K-08 pause / resume
    function test_C21_anyOneMemberCanPause() public {
        createV1();
        vm.expectEmit(true, false, false, true);
        emit KilnRegistry.FleetPaused(FLEET, addr("musa"), 1);
        reg.pauseFleet(FLEET, 1, idxOf(v1Order, "musa"), sig("pause1", "musa"));
        assertTrue(reg.getFleet(FLEET).paused);
        vm.expectRevert(FleetPausedErr.selector);
        reg.pauseFleet(FLEET, 2, idxOf(v1Order, "musa"), sig("pause1", "musa"));
        // an outsider cannot pause
        KilnRegistry.Fleet memory f = reg.getFleet(FLEET);
        assertEq(f.pauseSeq, 1);
    }

    function test_C21b_outsiderAndWrongSeqCannotPause() public {
        createV1();
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr(v1Order[0])));
        reg.pauseFleet(FLEET, 1, 0, sig("pause1", "mallory"));
        vm.expectRevert(abi.encodeWithSelector(BadPauseSeq.selector, 5, 1));
        reg.pauseFleet(FLEET, 5, 0, sig("pause1", "ada"));
    }

    function test_C22_resumeNeedsQuorumAndFreshSeq() public {
        createV1();
        vm.expectRevert(FleetNotPaused.selector);
        (uint8[] memory ri, bytes[] memory rs) = two("resume2", "ada", "tolu");
        reg.resumeFleet(FLEET, 2, ri, rs);
        reg.pauseFleet(FLEET, 1, idxOf(v1Order, "ada"), sig("pause1", "ada"));
        uint8[] memory one = new uint8[](1);
        bytes[] memory oneS = new bytes[](1);
        one[0] = ri[0];
        oneS[0] = rs[0];
        vm.expectRevert(abi.encodeWithSelector(QuorumNotMet.selector, 1, 2));
        reg.resumeFleet(FLEET, 2, one, oneS);
        // replaying the pause signature as a resume is a different statement
        uint8[] memory pi = new uint8[](2);
        bytes[] memory ps = new bytes[](2);
        pi[0] = ri[0];
        pi[1] = ri[1];
        ps[0] = sig("pause1", "ada");
        ps[1] = sig("pause1", "tolu");
        vm.expectRevert();
        reg.resumeFleet(FLEET, 2, pi, ps);
        vm.expectRevert(abi.encodeWithSelector(BadPauseSeq.selector, 3, 2));
        reg.resumeFleet(FLEET, 3, ri, rs);
        reg.resumeFleet(FLEET, 2, ri, rs);
        assertFalse(reg.getFleet(FLEET).paused);
        // the same resume cannot be replayed (fleet is no longer paused)
        vm.expectRevert(FleetNotPaused.selector);
        reg.resumeFleet(FLEET, 2, ri, rs);
        // and pause-seq 3 pauses again
        reg.pauseFleet(FLEET, 3, idxOf(v1Order, "ada"), sig("pause3", "ada"));
        assertEq(reg.getFleet(FLEET).pauseSeq, 3);
    }

    function test_C23_pausedFleetRefusesProposalsAndApprovals() public {
        createV1();
        propose(1, "ada");
        reg.pauseFleet(FLEET, 1, idxOf(v1Order, "ada"), sig("pause1", "ada"));
        approveRevert(abi.encodePacked(FleetPausedErr.selector), 1, "tolu");
        proposeRevert(abi.encodePacked(FleetPausedErr.selector), 2, "ada");
    }

    // ================================================================ K-09 / K-10 set update and drift
    function test_C30_updateSetNeedsOldAndNewQuorum() public {
        createV1();
        (address[] memory m, bytes32[] memory k) = members(v2Order);
        (uint8[] memory oi, bytes[] memory os) = two("set2", "ada", "tolu");
        uint8[] memory ni = new uint8[](2);
        bytes[] memory ns = new bytes[](2);
        ni[0] = idxOf(v2Order, "ada");
        ni[1] = idxOf(v2Order, "musa2");
        ns[0] = sig("set2", "ada");
        ns[1] = sig("set2", "musa2");
        // old quorum short
        uint8[] memory oneI = new uint8[](1);
        bytes[] memory oneS = new bytes[](1);
        oneI[0] = oi[0];
        oneS[0] = os[0];
        vm.expectRevert(abi.encodeWithSelector(QuorumNotMet.selector, 1, 2));
        reg.updateSet(FLEET, 2, m, k, beaconKeyHash(), oneI, oneS, ni, ns);
        // new quorum short: musa2 is new and must sign (only ada signs)
        uint8[] memory nOne = new uint8[](1);
        bytes[] memory nOneS = new bytes[](1);
        nOne[0] = ni[0];
        nOneS[0] = ns[0];
        vm.expectRevert(abi.encodeWithSelector(QuorumNotMet.selector, 1, 2));
        reg.updateSet(FLEET, 2, m, k, beaconKeyHash(), oi, os, nOne, nOneS);
        // old signatures presented as the new quorum fail: tolu is not in the new set, musa2 never signed
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr("musa2")));
        reg.updateSet(FLEET, 2, m, k, beaconKeyHash(), oi, os, ni, os);
        // valid
        vm.expectEmit(true, true, false, false);
        emit KilnRegistry.SetUpdated(FLEET, 2, 2, m, k, beaconKeyHash(), bytes32(0), bytes32(0));
        reg.updateSet(FLEET, 2, m, k, beaconKeyHash(), oi, os, ni, ns);
        assertEq(reg.getFleet(FLEET).setVersion, 2);
        KilnRegistry.MaintainerSet memory s2 = reg.getSet(FLEET, 2);
        assertEq(s2.dataHash, sha256(data("set2")));
        assertEq(reg.getSet(FLEET, 1).dataHash, sha256(data("gen")));
    }

    function test_C30b_updateSetRefusesUnprovenNewMemberAndBadShape() public {
        createV1();
        (address[] memory m, bytes32[] memory k) = members(v2Order);
        (uint8[] memory oi, bytes[] memory os) = two("set2", "ada", "tolu");
        uint8[] memory ni = new uint8[](2);
        bytes[] memory ns = new bytes[](2);
        ni[0] = idxOf(v2Order, "ada");
        ni[1] = idxOf(v2Order, "musa2");
        ns[0] = sig("set2", "ada");
        ns[1] = sig("set2", "musa2");
        setKeyStatus("musa2", true, 1, pk("musa2"), false);
        vm.expectRevert(abi.encodeWithSelector(KeyNotProven.selector, addr("musa2")));
        reg.updateSet(FLEET, 2, m, k, beaconKeyHash(), oi, os, ni, ns);
        setKeyStatus("musa2", true, 1, pk("musa2"), true);
        vm.expectRevert(BadThreshold.selector);
        reg.updateSet(FLEET, 1, m, k, beaconKeyHash(), oi, os, ni, ns);
    }

    function test_C31_removedKeyApprovalsRefusedAfterUpdate() public {
        createV1();
        updateToV2();
        // musa's old signature, presented under any index of the new set, is refused
        for (uint8 i = 0; i < 3; i++) {
            vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, reg.getSet(FLEET, 2).members[i]));
            reg.proposeRelease(FLEET, releaseInput(7, 2), i, sig("rel7v2", "musa"));
        }
        reg.proposeRelease(FLEET, releaseInput(7, 2), idxOf(v2Order, "ada"), sig("rel7v2", "ada"));
    }

    function test_C32_keyDriftRevertsMemberSignatures() public {
        createV1();
        propose(1, "ada");
        // musa rotates the on-chain key (MsgRotatePQCKey): the key hash no longer matches the pinned one
        setKeyStatus("musa", true, 1, pk("mallory"), true);
        approveRevert(abi.encodeWithSelector(KeyDrift.selector, addr("musa")), 1, "musa");
        // the other members are unaffected
        approve(1, "tolu");
        // and drift blocks pausing by the drifted member
        vm.expectRevert(abi.encodeWithSelector(KeyDrift.selector, addr("musa")));
        reg.pauseFleet(FLEET, 1, idxOf(v1Order, "musa"), sig("pause1", "musa"));
    }

    function test_keyRevocationAfterApprovalIsRevalidatedAtNextBoundary() public {
        createV1();
        propose(1, "ada");
        approve(1, "tolu"); // ready
        setKeyStatus("ada", false, 0, "", false);
        // later actions by ada are refused because the key status is re-read on every call
        vm.expectRevert(abi.encodeWithSelector(KeyNotRegistered.selector, addr("ada")));
        reg.pauseFleet(FLEET, 1, idxOf(v1Order, "ada"), sig("pause1", "ada"));
    }

    // ================================================================ K-12 / K-13 devices and receipts
    function test_C40_enrollRequiresDeviceKeyDeviceSigAndMemberSig() public {
        createV1();
        // unregistered / unproven / drifted device key
        setKeyStatus("dev1", false, 0, "", false);
        enrollRevert(abi.encodeWithSelector(KeyNotRegistered.selector, addr("dev1")), "dev1", "enroll_dev1");
        setKeyStatus("dev1", true, 1, pk("dev1"), false);
        enrollRevert(abi.encodeWithSelector(KeyNotProven.selector, addr("dev1")), "dev1", "enroll_dev1");
        setKeyStatus("dev1", true, 1, pk("mallory"), true);
        enrollRevert(abi.encodeWithSelector(KeyDrift.selector, addr("dev1")), "dev1", "enroll_dev1");
        setKeyStatus("dev1", true, 1, pk("dev1"), true);
        // bad device signature (mallory signed instead of the device)
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr("dev1")));
        reg.enrollDevice(
            FLEET,
            addr("dev1"),
            keyHash("dev1"),
            kemHash("dev1"),
            1,
            sig("enroll_dev1", "mallory"),
            idxOf(v1Order, "ada"),
            sig("enroll_dev1", "ada")
        );
        // bad member signature
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr("ada")));
        reg.enrollDevice(
            FLEET,
            addr("dev1"),
            keyHash("dev1"),
            kemHash("dev1"),
            1,
            sig("enroll_dev1", "dev1"),
            idxOf(v1Order, "ada"),
            sig("enroll_dev1", "mallory")
        );
        // another KEM key hash changes the statement
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr("dev1")));
        reg.enrollDevice(
            FLEET,
            addr("dev1"),
            keyHash("dev1"),
            keccak256("other"),
            1,
            sig("enroll_dev1", "dev1"),
            idxOf(v1Order, "ada"),
            sig("enroll_dev1", "ada")
        );
        vm.expectEmit(true, true, false, true);
        emit KilnRegistry.DeviceEnrolled(FLEET, addr("dev1"), keyHash("dev1"), kemHash("dev1"), 1);
        enroll("dev1", "enroll_dev1");
        assertEq(reg.getFleet(FLEET).deviceCount, 1);
        enrollRevert(abi.encodeWithSelector(DeviceAlreadyEnrolled.selector, addr("dev1")), "dev1", "enroll_dev1");
    }

    function test_removeDeviceRotatesEpochAndAllowsReenrolWithHigherSeq() public {
        createV1();
        enroll("dev1", "enroll_dev1");
        (uint8[] memory i1, bytes[] memory s1) = two("remove_dev1", "ada", "tolu");
        vm.expectRevert(abi.encodeWithSelector(BadEpoch.selector, 3, 2));
        reg.removeDevice(FLEET, addr("dev1"), 3, i1, s1);
        vm.expectRevert(DeviceNotEnrolled.selector);
        reg.removeDevice(FLEET, addr("dev2"), 2, i1, s1);
        uint8[] memory one = new uint8[](1);
        bytes[] memory oneS = new bytes[](1);
        one[0] = i1[0];
        oneS[0] = s1[0];
        vm.expectRevert(abi.encodeWithSelector(QuorumNotMet.selector, 1, 2));
        reg.removeDevice(FLEET, addr("dev1"), 2, one, oneS);
        reg.removeDevice(FLEET, addr("dev1"), 2, i1, s1);
        assertEq(reg.getFleet(FLEET).epoch, 2);
        assertEq(reg.getFleet(FLEET).deviceCount, 0);
        vm.expectRevert(DeviceRemovedErr.selector);
        reg.removeDevice(FLEET, addr("dev1"), 3, i1, s1);
        // re-enrol with the same seq is refused; a higher one works
        enrollRevert(abi.encodeWithSelector(BadField.selector, "enroll-seq"), "dev1", "enroll_dev1");
        reg.enrollDevice(
            FLEET,
            addr("dev1"),
            keyHash("dev1"),
            kemHash("dev1"),
            2,
            sig("enroll_dev1_again", "dev1"),
            idxOf(v1Order, "ada"),
            sig("enroll_dev1_again", "ada")
        );
        assertEq(reg.getFleet(FLEET).deviceCount, 1);
    }

    function _install(uint32 counter, uint32 seq, uint8 result, uint8 code)
        internal
        view
        returns (InstallInput memory r)
    {
        r.device = addr("dev1");
        r.setVersion = 1;
        r.counter = counter;
        r.version = string.concat("1.4.", vm.toString(counter));
        r.imageSha256 = imgHash(counter);
        r.result = result;
        r.code = code;
        r.bootSeq = seq;
    }

    function test_C41_C42_receiptsVerifiedAndBootSeqStrictlyIncreases() public {
        createV1();
        ready(1);
        ready(2);
        enroll("dev1", "enroll_dev1");
        reg.recordInstall(FLEET, _install(1, 1, 0, 0), sig("inst_dev1_1", "dev1"));
        assertEq(reg.getDevice(FLEET, addr("dev1")).lastBootSeq, 1);
        // replay of the same receipt and a lower boot-seq are refused
        vm.expectRevert(abi.encodeWithSelector(BootSeqNotNewer.selector, 1, 1));
        reg.recordInstall(FLEET, _install(1, 1, 0, 0), sig("inst_dev1_1", "dev1"));
        // a refused receipt (E_QUORUM = code 14)
        vm.expectEmit(true, true, true, true);
        emit KilnRegistry.InstallRecorded(FLEET, addr("dev1"), 1, 1, 14, 2);
        reg.recordInstall(FLEET, _install(1, 2, 1, 14), sig("inst_dev1_2", "dev1"));
        // forged receipt: signed by a different key
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr("dev1")));
        reg.recordInstall(FLEET, _install(2, 3, 0, 0), sig("inst_dev1_1", "mallory"));
        // receipt content differs from what the device signed
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr("dev1")));
        reg.recordInstall(FLEET, _install(2, 3, 0, 0), sig("inst_dev1_2", "dev1"));
        reg.recordInstall(FLEET, _install(2, 3, 0, 0), sig("inst_dev1_3", "dev1"));
        // unenrolled device
        InstallInput memory r = _install(1, 9, 0, 0);
        r.device = addr("dev2");
        vm.expectRevert(DeviceNotEnrolled.selector);
        reg.recordInstall(FLEET, r, sig("inst_dev1_1", "dev1"));
    }

    function test_installedReceiptMustNameAnApprovedRelease() public {
        createV1();
        enroll("dev1", "enroll_dev1");
        // counter 1 was never made Ready
        vm.expectRevert(abi.encodeWithSelector(BadField.selector, "counter"));
        reg.recordInstall(FLEET, _install(1, 1, 0, 0), sig("inst_dev1_1", "dev1"));
        ready(1);
        InstallInput memory r = _install(1, 5, 0, 0);
        r.imageSha256 = bytes32(uint256(0xee));
        vm.expectRevert(abi.encodeWithSelector(BadField.selector, "counter"));
        reg.recordInstall(FLEET, r, sig("inst_dev1_badhash", "dev1"));
    }

    function test_removedDeviceCannotRecord() public {
        createV1();
        ready(1);
        enroll("dev1", "enroll_dev1");
        (uint8[] memory i1, bytes[] memory s1) = two("remove_dev1", "ada", "tolu");
        reg.removeDevice(FLEET, addr("dev1"), 2, i1, s1);
        vm.expectRevert(DeviceRemovedErr.selector);
        reg.recordInstall(FLEET, _install(1, 1, 0, 0), sig("inst_dev1_1", "dev1"));
    }

    // ================================================================ malformed precompiles fail closed
    function test_inactiveVerifyPrecompileReverts() public {
        createV1();
        vm.etch(PQC_VERIFY, address(new EmptyReturnDouble()).code);
        proposeRevert(abi.encodeWithSelector(PrecompileUnavailable.selector, PQC_VERIFY), 1, "ada");
    }

    function test_inactiveKeyStatusPrecompileReverts() public {
        vm.etch(PQC_KEY_STATUS, address(new EmptyReturnDouble()).code);
        (address[] memory m, bytes32[] memory k) = members(v1Order);
        bytes[] memory s = new bytes[](3);
        vm.expectRevert(abi.encodeWithSelector(PrecompileUnavailable.selector, PQC_KEY_STATUS));
        reg.createFleet(FLEET, NAME, 2, m, k, beaconKeyHash(), s);
    }

    function test_malformedPrecompileReturnsFailClosed() public {
        createV1();
        vm.etch(PQC_VERIFY, address(new RawReturnDouble()).code);
        // 31 bytes, 33 bytes and a non-boolean word
        bytes[3] memory bad = [new bytes(31), new bytes(33), abi.encode(uint256(2))];
        for (uint256 i = 0; i < 3; i++) {
            RawReturnDouble(PQC_VERIFY).set(bad[i]);
            proposeRevert(abi.encodeWithSelector(PrecompileUnavailable.selector, PQC_VERIFY), 1, "ada");
        }
        // key status: wrong offset word, truncated tail and an out-of-range bool all fail closed
        vm.etch(PQC_KEY_STATUS, address(new RawReturnDouble()).code);
        bytes[3] memory badKs = [
            abi.encode(true, uint256(1), uint256(64), true, uint256(0)),
            abi.encodePacked(abi.encode(true, uint256(1), uint256(128), true, uint256(2592))),
            abi.encode(uint256(7), uint256(1), uint256(128), true, uint256(0))
        ];
        for (uint256 i = 0; i < 3; i++) {
            RawReturnDouble(PQC_KEY_STATUS).set(badKs[i]);
            proposeRevert(abi.encodeWithSelector(PrecompileUnavailable.selector, PQC_KEY_STATUS), 2, "ada");
        }
    }

    function test_verifyReturningFalseIsBadSignatureNotRevertOfPrecompile() public {
        createV1();
        vm.expectRevert(abi.encodeWithSelector(BadSignature.selector, addr(v1Order[0])));
        reg.proposeRelease(FLEET, releaseInput(1, 1), 0, new bytes(4627));
    }

    // ================================================================ views
    function test_renderViewsReturnSignedBytes() public {
        createV1();
        (address[] memory m, bytes32[] memory k) = members(v1Order);
        assertEq(reg.renderFleetSet(FLEET, NAME, 1, 2, m, k, beaconKeyHash(), bytes32(0)), data("gen"));
        assertEq(reg.renderRelease(FLEET, NAME, releaseInput(1, 1)), data("rel1"));
        assertEq(reg.renderRevoke(FLEET, NAME, 1, 1, "Bad firmware"), data("revoke1"));
        assertEq(reg.renderPause(FLEET, NAME, 1, true, 1), data("pause1"));
        assertEq(reg.renderPause(FLEET, NAME, 1, false, 2), data("resume2"));
        assertEq(
            reg.renderEnroll(FLEET, NAME, 1, addr("dev1"), keyHash("dev1"), kemHash("dev1"), 1), data("enroll_dev1")
        );
        assertEq(reg.renderRemove(FLEET, NAME, 1, addr("dev1"), 2), data("remove_dev1"));
        assertEq(reg.renderInstall(FLEET, NAME, _install(1, 1, 0, 0)), data("inst_dev1_1"));
    }

    function test_constructorRejectsBadChainId() public {
        vm.expectRevert(abi.encodeWithSelector(BadField.selector, "chain"));
        new KilnRegistry("QoreChain Diana");
        assertEq(reg.chainId(), "qorechain-diana");
    }
}
