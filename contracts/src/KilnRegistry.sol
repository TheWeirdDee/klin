// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import "./KilnTypes.sol";
import {KilnStatements} from "./KilnStatements.sol";
import {pqcVerify, keyStatus, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, ALG_ML_DSA_87} from "./PqcPrecompiles.sol";

/// KilnRegistry: on-chain record of fleets, maintainer sets, releases, approvals, revocations, pauses,
/// device enrolments and install receipts. There is no owner, no admin, no proxy and no upgrade path.
/// `msg.sender` is never an authority: every state change needs ML-DSA-87 signatures that `pqcVerify`
/// accepts for keys that `pqcKeyStatus` reports as registered, possession-proven and equal to the key
/// hash pinned in the fleet's maintainer set.
contract KilnRegistry {
    enum Status {
        None,
        Proposed,
        Ready,
        Revoked
    }

    struct MaintainerSet {
        uint32 version;
        uint8 threshold;
        address[] members;
        bytes32[] keyHashes;
        bytes32 beaconKeyHash;
        bytes32 dataHash; // SHA-256 of the set statement data (the next set's `previous`)
    }

    struct Fleet {
        bool exists;
        string name;
        uint32 setVersion;
        uint32 latestReadyCounter;
        bool paused;
        uint32 pauseSeq;
        uint32 epoch;
        uint32 deviceCount;
    }

    struct Release {
        uint32 setVersion;
        string project;
        string version;
        bytes32 imageSha256;
        uint32 imageSize;
        bool isSealed;
        bytes32 payloadSha256;
        uint32 epoch;
        uint8 approvalBitmap;
        uint8 approvals;
        Status status;
    }

    struct Device {
        bool enrolled;
        bool removed;
        bytes32 deviceKeyHash;
        bytes32 kemKeyHash;
        uint32 enrollSeq;
        uint32 lastBootSeq;
        uint32 lastCounter;
        uint8 lastResult;
    }

    event FleetCreated(
        bytes8 indexed fleet,
        string name,
        uint32 setVersion,
        uint8 threshold,
        address[] members,
        bytes32[] keyHashes,
        bytes32 beaconKeyHash,
        bytes32 dataHash
    );
    event SetUpdated(
        bytes8 indexed fleet,
        uint32 indexed setVersion,
        uint8 threshold,
        address[] members,
        bytes32[] keyHashes,
        bytes32 beaconKeyHash,
        bytes32 previous,
        bytes32 dataHash
    );
    event ReleaseProposed(
        bytes8 indexed fleet,
        uint32 indexed counter,
        uint32 setVersion,
        string project,
        string version,
        bytes32 imageSha256,
        uint32 imageSize,
        bool isSealed,
        bytes32 payloadSha256,
        uint32 epoch
    );
    event ApprovalRecorded(bytes8 indexed fleet, uint32 indexed counter, address indexed member, uint8 approvals);
    event ReleaseReady(bytes8 indexed fleet, uint32 indexed counter);
    event ReleaseRevoked(bytes8 indexed fleet, uint32 indexed counter, string reason);
    event FleetPaused(bytes8 indexed fleet, address member, uint32 pauseSeq);
    event FleetResumed(bytes8 indexed fleet, uint32 pauseSeq);
    event DeviceEnrolled(
        bytes8 indexed fleet, address indexed device, bytes32 deviceKeyHash, bytes32 kemKeyHash, uint32 enrollSeq
    );
    event DeviceRemoved(bytes8 indexed fleet, address indexed device, uint32 newEpoch);
    event InstallRecorded(
        bytes8 indexed fleet, address indexed device, uint32 indexed counter, uint8 result, uint8 code, uint32 bootSeq
    );

    uint8 internal constant MAX_MEMBERS = 7;

    /// Chain identifier every statement is bound to (for example "qorechain-diana").
    string public chainId;

    mapping(bytes8 => Fleet) internal fleets;
    mapping(bytes8 => mapping(uint32 => MaintainerSet)) internal sets;
    mapping(bytes8 => mapping(uint32 => Release)) internal releases;
    mapping(bytes8 => mapping(address => Device)) internal devices;
    mapping(bytes8 => uint32[]) internal revokedCounters;

    constructor(string memory chainId_) {
        // Validates the chain id format by rendering a throwaway statement.
        bytes memory probe = KilnStatements.pause(
            Domain({chain: chainId_, registry: address(this), fleet: bytes8(0), name: "x"}), 1, true, 1
        );
        if (probe.length == 0) revert BadField("chain");
        chainId = chainId_;
    }

    // ================================================================ fleets and sets

    function createFleet(
        bytes8 fleet,
        string calldata name,
        uint8 threshold,
        address[] calldata members,
        bytes32[] calldata keyHashes,
        bytes32 beaconKeyHash,
        bytes[] calldata sigs
    ) external {
        if (fleets[fleet].exists) revert FleetExists();
        _checkSetShape(threshold, members, keyHashes);
        if (sigs.length != members.length) revert BadField("sigs");
        bytes memory data =
            KilnStatements.fleetSet(_dom(fleet, name), 1, threshold, members, keyHashes, beaconKeyHash, bytes32(0));
        bytes memory m = _message(data);
        for (uint256 i = 0; i < members.length; i++) {
            _verify(members[i], keyHashes[i], sigs[i], m);
        }
        fleets[fleet] = Fleet(true, name, 1, 0, false, 0, 1, 0);
        bytes32 dataHash = sha256(data);
        MaintainerSet storage s = sets[fleet][1];
        s.version = 1;
        s.threshold = threshold;
        s.members = members;
        s.keyHashes = keyHashes;
        s.beaconKeyHash = beaconKeyHash;
        s.dataHash = dataHash;
        emit FleetCreated(fleet, name, 1, threshold, members, keyHashes, beaconKeyHash, dataHash);
    }

    function updateSet(
        bytes8 fleet,
        uint8 newThreshold,
        address[] calldata newMembers,
        bytes32[] calldata newKeyHashes,
        bytes32 newBeaconKeyHash,
        uint8[] calldata oldIdx,
        bytes[] calldata oldSigs,
        uint8[] calldata newIdx,
        bytes[] calldata newSigs
    ) external {
        Fleet storage f = _fleet(fleet);
        MaintainerSet storage old = sets[fleet][f.setVersion];
        _checkSetShape(newThreshold, newMembers, newKeyHashes);
        uint32 newVersion = f.setVersion + 1;
        bytes memory data = KilnStatements.fleetSet(
            _dom(fleet, f.name), newVersion, newThreshold, newMembers, newKeyHashes, newBeaconKeyHash, old.dataHash
        );
        bytes memory m = _message(data);
        _quorum(old, oldIdx, oldSigs, m);
        // every member of the new set must hold a registered, possession-proven key matching its pinned hash
        for (uint256 i = 0; i < newMembers.length; i++) {
            _check(newMembers[i], newKeyHashes[i]);
        }
        _quorumNew(newMembers, newKeyHashes, newThreshold, newIdx, newSigs, m);
        f.setVersion = newVersion;
        bytes32 dataHash = sha256(data);
        MaintainerSet storage s = sets[fleet][newVersion];
        s.version = newVersion;
        s.threshold = newThreshold;
        s.members = newMembers;
        s.keyHashes = newKeyHashes;
        s.beaconKeyHash = newBeaconKeyHash;
        s.dataHash = dataHash;
        emit SetUpdated(
            fleet, newVersion, newThreshold, newMembers, newKeyHashes, newBeaconKeyHash, old.dataHash, dataHash
        );
    }

    // ================================================================ releases

    function proposeRelease(bytes8 fleet, ReleaseInput calldata r, uint8 memberIdx, bytes calldata sig) external {
        Fleet storage f = _fleet(fleet);
        if (f.paused) revert FleetPausedErr();
        if (r.setVersion != f.setVersion) revert StaleSetVersion(r.setVersion, f.setVersion);
        if (r.counter <= f.latestReadyCounter) revert CounterNotNewer(r.counter, f.latestReadyCounter);
        Release storage rel = releases[fleet][r.counter];
        // a Proposed release left over from an older set version is stale and may be proposed again
        if (rel.status != Status.None && !(rel.status == Status.Proposed && rel.setVersion != f.setVersion)) {
            revert CounterUsed(r.counter);
        }
        MaintainerSet storage s = sets[fleet][f.setVersion];
        if (memberIdx >= s.members.length) revert BadField("memberIdx");
        bytes memory data = KilnStatements.release(_dom(fleet, f.name), r);
        _verify(s.members[memberIdx], s.keyHashes[memberIdx], sig, _message(data));
        rel.setVersion = r.setVersion;
        rel.project = r.project;
        rel.version = r.version;
        rel.imageSha256 = r.imageSha256;
        rel.imageSize = r.imageSize;
        rel.isSealed = r.isSealed;
        rel.payloadSha256 = r.payloadSha256;
        rel.epoch = r.epoch;
        rel.approvalBitmap = uint8(1) << memberIdx;
        rel.approvals = 1;
        rel.status = Status.Proposed;
        emit ReleaseProposed(
            fleet,
            r.counter,
            r.setVersion,
            r.project,
            r.version,
            r.imageSha256,
            r.imageSize,
            r.isSealed,
            r.payloadSha256,
            r.epoch
        );
        emit ApprovalRecorded(fleet, r.counter, s.members[memberIdx], 1);
    }

    function approveRelease(bytes8 fleet, uint32 counter, uint8 memberIdx, bytes calldata sig) external {
        Fleet storage f = _fleet(fleet);
        Release storage rel = releases[fleet][counter];
        if (rel.status != Status.Proposed) revert ReleaseNotProposed();
        if (f.paused) revert FleetPausedErr();
        if (rel.setVersion != f.setVersion) revert StaleSetVersion(rel.setVersion, f.setVersion);
        if (counter <= f.latestReadyCounter) revert CounterNotNewer(counter, f.latestReadyCounter);
        MaintainerSet storage s = sets[fleet][f.setVersion];
        if (memberIdx >= s.members.length) revert BadField("memberIdx");
        address member = s.members[memberIdx];
        if (rel.approvalBitmap & (uint8(1) << memberIdx) != 0) revert DuplicateSigner(member);
        bytes memory data = KilnStatements.release(_dom(fleet, f.name), _input(rel, counter));
        _verify(member, s.keyHashes[memberIdx], sig, _message(data));
        rel.approvalBitmap |= uint8(1) << memberIdx;
        rel.approvals += 1;
        emit ApprovalRecorded(fleet, counter, member, rel.approvals);
        if (rel.approvals == s.threshold) {
            rel.status = Status.Ready;
            f.latestReadyCounter = counter;
            emit ReleaseReady(fleet, counter);
        }
    }

    function revokeRelease(
        bytes8 fleet,
        uint32 counter,
        string calldata reason,
        uint8[] calldata idx,
        bytes[] calldata sigs
    ) external {
        Fleet storage f = _fleet(fleet);
        Release storage rel = releases[fleet][counter];
        if (rel.status == Status.None) revert ReleaseNotProposed();
        if (rel.status == Status.Revoked) revert ReleaseRevokedAlready();
        bytes memory data = KilnStatements.revoke(_dom(fleet, f.name), f.setVersion, counter, reason);
        _quorum(sets[fleet][f.setVersion], idx, sigs, _message(data));
        rel.status = Status.Revoked;
        revokedCounters[fleet].push(counter);
        emit ReleaseRevoked(fleet, counter, reason);
    }

    // ================================================================ pause / resume

    function pauseFleet(bytes8 fleet, uint32 pauseSeq, uint8 idx, bytes calldata sig) external {
        Fleet storage f = _fleet(fleet);
        if (f.paused) revert FleetPausedErr();
        if (pauseSeq != f.pauseSeq + 1) revert BadPauseSeq(pauseSeq, f.pauseSeq + 1);
        MaintainerSet storage s = sets[fleet][f.setVersion];
        if (idx >= s.members.length) revert BadField("memberIdx");
        bytes memory data = KilnStatements.pause(_dom(fleet, f.name), f.setVersion, true, pauseSeq);
        _verify(s.members[idx], s.keyHashes[idx], sig, _message(data));
        f.paused = true;
        f.pauseSeq = pauseSeq;
        emit FleetPaused(fleet, s.members[idx], pauseSeq);
    }

    function resumeFleet(bytes8 fleet, uint32 pauseSeq, uint8[] calldata idx, bytes[] calldata sigs) external {
        Fleet storage f = _fleet(fleet);
        if (!f.paused) revert FleetNotPaused();
        if (pauseSeq != f.pauseSeq + 1) revert BadPauseSeq(pauseSeq, f.pauseSeq + 1);
        bytes memory data = KilnStatements.pause(_dom(fleet, f.name), f.setVersion, false, pauseSeq);
        _quorum(sets[fleet][f.setVersion], idx, sigs, _message(data));
        f.paused = false;
        f.pauseSeq = pauseSeq;
        emit FleetResumed(fleet, pauseSeq);
    }

    // ================================================================ devices

    function enrollDevice(
        bytes8 fleet,
        address device,
        bytes32 deviceKeyHash,
        bytes32 kemKeyHash,
        uint32 enrollSeq,
        bytes calldata deviceSig,
        uint8 memberIdx,
        bytes calldata memberSig
    ) external {
        Fleet storage f = _fleet(fleet);
        Device storage d = devices[fleet][device];
        if (d.enrolled && !d.removed) revert DeviceAlreadyEnrolled(device);
        if (d.removed && enrollSeq <= d.enrollSeq) revert BadField("enroll-seq");
        MaintainerSet storage s = sets[fleet][f.setVersion];
        if (memberIdx >= s.members.length) revert BadField("memberIdx");
        bytes memory data = KilnStatements.deviceEnroll(
            _dom(fleet, f.name), f.setVersion, device, deviceKeyHash, kemKeyHash, enrollSeq
        );
        bytes memory m = _message(data);
        _verify(device, deviceKeyHash, deviceSig, m);
        _verify(s.members[memberIdx], s.keyHashes[memberIdx], memberSig, m);
        d.enrolled = true;
        d.removed = false;
        d.deviceKeyHash = deviceKeyHash;
        d.kemKeyHash = kemKeyHash;
        d.enrollSeq = enrollSeq;
        f.deviceCount += 1;
        emit DeviceEnrolled(fleet, device, deviceKeyHash, kemKeyHash, enrollSeq);
    }

    function removeDevice(bytes8 fleet, address device, uint32 newEpoch, uint8[] calldata idx, bytes[] calldata sigs)
        external
    {
        Fleet storage f = _fleet(fleet);
        Device storage d = devices[fleet][device];
        if (!d.enrolled) revert DeviceNotEnrolled();
        if (d.removed) revert DeviceRemovedErr();
        if (newEpoch != f.epoch + 1) revert BadEpoch(newEpoch, f.epoch + 1);
        bytes memory data = KilnStatements.deviceRemove(_dom(fleet, f.name), f.setVersion, device, newEpoch);
        _quorum(sets[fleet][f.setVersion], idx, sigs, _message(data));
        d.removed = true;
        f.epoch = newEpoch;
        f.deviceCount -= 1;
        emit DeviceRemoved(fleet, device, newEpoch);
    }

    function recordInstall(bytes8 fleet, InstallInput calldata r, bytes calldata deviceSig) external {
        Fleet storage f = _fleet(fleet);
        Device storage d = devices[fleet][r.device];
        if (!d.enrolled) revert DeviceNotEnrolled();
        if (d.removed) revert DeviceRemovedErr();
        if (r.bootSeq <= d.lastBootSeq) revert BootSeqNotNewer(r.bootSeq, d.lastBootSeq);
        if (r.result == 0) {
            // an "installed" receipt must name a release the fleet approved, with the same image hash
            Release storage rel = releases[fleet][r.counter];
            if ((rel.status != Status.Ready && rel.status != Status.Revoked) || rel.imageSha256 != r.imageSha256) {
                revert BadField("counter");
            }
        }
        bytes memory data = KilnStatements.install(_dom(fleet, f.name), r);
        _verify(r.device, d.deviceKeyHash, deviceSig, _message(data));
        d.lastBootSeq = r.bootSeq;
        d.lastCounter = r.counter;
        d.lastResult = r.result;
        emit InstallRecorded(fleet, r.device, r.counter, r.result, r.code, r.bootSeq);
    }

    // ================================================================ views

    function getFleet(bytes8 fleet) external view returns (Fleet memory) {
        return fleets[fleet];
    }

    function getSet(bytes8 fleet, uint32 version) external view returns (MaintainerSet memory) {
        return sets[fleet][version];
    }

    function getRelease(bytes8 fleet, uint32 counter) external view returns (Release memory) {
        return releases[fleet][counter];
    }

    /// Status of a release as clients should show it: a Proposed release under an old set version is stale.
    function releaseState(bytes8 fleet, uint32 counter) external view returns (Status status, bool stale) {
        Release storage rel = releases[fleet][counter];
        status = rel.status;
        stale = rel.status == Status.Proposed && rel.setVersion != fleets[fleet].setVersion;
    }

    function getDevice(bytes8 fleet, address device) external view returns (Device memory) {
        return devices[fleet][device];
    }

    function getRevoked(bytes8 fleet) external view returns (uint32[] memory) {
        return revokedCounters[fleet];
    }

    /// Exact bytes a maintainer signs, for clients and cross-checks. `name` is a parameter so that
    /// statements can be rendered before the fleet exists.
    function renderFleetSet(
        bytes8 fleet,
        string calldata name,
        uint32 version,
        uint8 threshold,
        address[] calldata members,
        bytes32[] calldata keyHashes,
        bytes32 beaconKeyHash,
        bytes32 previous
    ) external view returns (bytes memory) {
        return KilnStatements.fleetSet(
            _dom(fleet, name), version, threshold, members, keyHashes, beaconKeyHash, previous
        );
    }

    function renderRelease(bytes8 fleet, string calldata name, ReleaseInput calldata r)
        external
        view
        returns (bytes memory)
    {
        return KilnStatements.release(_dom(fleet, name), r);
    }

    function renderRevoke(bytes8 fleet, string calldata name, uint32 setVersion, uint32 counter, string calldata reason)
        external
        view
        returns (bytes memory)
    {
        return KilnStatements.revoke(_dom(fleet, name), setVersion, counter, reason);
    }

    function renderPause(bytes8 fleet, string calldata name, uint32 setVersion, bool paused, uint32 seq)
        external
        view
        returns (bytes memory)
    {
        return KilnStatements.pause(_dom(fleet, name), setVersion, paused, seq);
    }

    function renderEnroll(
        bytes8 fleet,
        string calldata name,
        uint32 setVersion,
        address device,
        bytes32 deviceKey,
        bytes32 kemKey,
        uint32 seq
    ) external view returns (bytes memory) {
        return KilnStatements.deviceEnroll(_dom(fleet, name), setVersion, device, deviceKey, kemKey, seq);
    }

    function renderRemove(bytes8 fleet, string calldata name, uint32 setVersion, address device, uint32 newEpoch)
        external
        view
        returns (bytes memory)
    {
        return KilnStatements.deviceRemove(_dom(fleet, name), setVersion, device, newEpoch);
    }

    function renderInstall(bytes8 fleet, string calldata name, InstallInput calldata r)
        external
        view
        returns (bytes memory)
    {
        return KilnStatements.install(_dom(fleet, name), r);
    }

    // ================================================================ internals

    function _dom(bytes8 fleet, string memory name) internal view returns (Domain memory) {
        return Domain({chain: chainId, registry: address(this), fleet: fleet, name: name});
    }

    function _fleet(bytes8 fleet) internal view returns (Fleet storage f) {
        f = fleets[fleet];
        if (!f.exists) revert FleetNotFound();
    }

    function _input(Release storage rel, uint32 counter) internal view returns (ReleaseInput memory r) {
        r.setVersion = rel.setVersion;
        r.counter = counter;
        r.project = rel.project;
        r.version = rel.version;
        r.imageSha256 = rel.imageSha256;
        r.imageSize = rel.imageSize;
        r.isSealed = rel.isSealed;
        r.payloadSha256 = rel.payloadSha256;
        r.epoch = rel.epoch;
    }

    function _message(bytes memory data) internal view returns (bytes memory) {
        return abi.encodePacked("qorechain-msg-v1|", chainId, "|", data);
    }

    function _checkSetShape(uint8 threshold, address[] calldata members, bytes32[] calldata keyHashes) internal pure {
        uint256 n = members.length;
        if (n < 2 || n > MAX_MEMBERS || keyHashes.length != n) revert BadMemberCount();
        if (threshold < 2 || threshold > n) revert BadThreshold();
        for (uint256 i = 1; i < n; i++) {
            if (uint160(members[i]) <= uint160(members[i - 1])) revert MembersNotSorted();
        }
    }

    /// Key must be registered, ML-DSA-87, possession-proven and equal to the pinned hash.
    function _check(address who, bytes32 pinned) internal view returns (bytes memory pk) {
        (bool registered, uint8 algId, bytes memory k, bool proven) = keyStatus(who);
        if (!registered) revert KeyNotRegistered(who);
        if (algId != ALG_ML_DSA_87) revert WrongAlgorithm(who);
        if (!proven) revert KeyNotProven(who);
        if (k.length != ML_DSA_87_PK_LEN || sha256(k) != pinned) revert KeyDrift(who);
        return k;
    }

    function _verify(address who, bytes32 pinned, bytes memory sig, bytes memory m) internal view {
        bytes memory pk = _check(who, pinned);
        if (sig.length != ML_DSA_87_SIG_LEN || !pqcVerify(pk, sig, m)) revert BadSignature(who);
    }

    /// At least `s.threshold` distinct members of `s` signed `m`.
    function _quorum(MaintainerSet storage s, uint8[] calldata idx, bytes[] calldata sigs, bytes memory m)
        internal
        view
    {
        if (idx.length != sigs.length) revert BadField("sigs");
        uint256 seen = 0;
        uint256 n = s.members.length;
        for (uint256 i = 0; i < idx.length; i++) {
            if (idx[i] >= n) revert BadField("memberIdx");
            address member = s.members[idx[i]];
            if (seen & (1 << idx[i]) != 0) revert DuplicateSigner(member);
            seen |= 1 << idx[i];
            _verify(member, s.keyHashes[idx[i]], sigs[i], m);
        }
        if (idx.length < s.threshold) revert QuorumNotMet(uint8(idx.length), s.threshold);
    }

    function _quorumNew(
        address[] calldata members,
        bytes32[] calldata keyHashes,
        uint8 threshold,
        uint8[] calldata idx,
        bytes[] calldata sigs,
        bytes memory m
    ) internal view {
        if (idx.length != sigs.length) revert BadField("sigs");
        uint256 seen = 0;
        for (uint256 i = 0; i < idx.length; i++) {
            if (idx[i] >= members.length) revert BadField("memberIdx");
            if (seen & (1 << idx[i]) != 0) revert DuplicateSigner(members[idx[i]]);
            seen |= 1 << idx[i];
            _verify(members[idx[i]], keyHashes[idx[i]], sigs[i], m);
        }
        if (idx.length < threshold) revert QuorumNotMet(uint8(idx.length), threshold);
    }
}
