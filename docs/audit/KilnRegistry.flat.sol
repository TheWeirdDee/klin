// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;
// Flattened for the QCAI Contract Auditor from contracts/src at commit dc9497d.
// Order: KilnTypes.sol, PqcPrecompiles.sol, KilnStatements.sol, KilnRegistry.sol.

// ---- KilnTypes.sol ----

/// Shared data types and custom errors (spec section 15.6; additions are marked).
struct Domain {
    string chain;
    address registry;
    bytes8 fleet;
    string name;
}

struct ReleaseInput {
    uint32 setVersion;
    uint32 counter;
    string project;
    string version;
    bytes32 imageSha256;
    uint32 imageSize;
    bool isSealed; // `sealed` is a reserved word in Solidity
    bytes32 payloadSha256;
    uint32 epoch;
}

struct InstallInput {
    address device;
    uint32 setVersion;
    uint32 counter;
    string version;
    bytes32 imageSha256;
    uint8 result; // 0 installed, 1 refused, 2 rolled-back, 3 running-revoked
    uint8 code; // index into the stable refusal-code list (0 = OK)
    uint32 bootSeq;
}

struct BeaconInput {
    uint64 beaconSeq;
    uint32 latestCounter;
    bytes32 revokedSha256;
    bool paused;
    uint32 epoch;
    uint64 registryBlock;
    uint64 issued;
    uint64 expires;
}

error FleetExists();
error FleetNotFound();
error BadMemberCount();
error BadThreshold();
error MembersNotSorted();
error KeyNotRegistered(address account);
error KeyNotProven(address account);
error WrongAlgorithm(address account);
error KeyDrift(address account);
error BadSignature(address account);
error DuplicateSigner(address account);
error QuorumNotMet(uint8 have, uint8 need);
error StaleSetVersion(uint32 have, uint32 current);
error CounterNotNewer(uint32 counter, uint32 latest);
error CounterUsed(uint32 counter);
error ReleaseNotProposed();
error ReleaseRevokedAlready();
error FleetPausedErr();
error FleetNotPaused();
error BadPauseSeq(uint32 given, uint32 expected);
error DeviceNotEnrolled();
error DeviceRemovedErr();
error BootSeqNotNewer(uint32 given, uint32 last);
error BadEpoch(uint32 given, uint32 expected);
error StatementTooLong(uint256 length);
error BadField(string field);
error PrecompileUnavailable(address precompile);
/// Addition to the specified list: enrolling a device that is already enrolled.
error DeviceAlreadyEnrolled(address device);

// ---- PqcPrecompiles.sol ----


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

// ---- KilnStatements.sol ----


/// Canonical statement renderers (spec/STATEMENTS.md). Pure functions: the registry rebuilds every signed
/// statement from its own inputs, so a signature can only ever authorise what the contract itself renders.
/// Deployed once as an external library and linked into KilnRegistry to keep the registry under EIP-170.
library KilnStatements {
    uint256 internal constant MAX_LEN = 4096;
    uint64 internal constant BEACON_TTL = 21600;

    // ---------------------------------------------------------------- statement renderers

    function fleetSet(
        Domain memory d,
        uint32 version,
        uint8 threshold,
        address[] memory members,
        bytes32[] memory keyHashes,
        bytes32 beaconKeyHash,
        bytes32 previous
    ) public pure returns (bytes memory out) {
        if (version == 0) revert BadField("set-version");
        if (members.length != keyHashes.length) revert BadField("members");
        out = abi.encodePacked("kiln/fleet-set/v1", _domain(d), "\nset-version: ", _dec(version));
        out = abi.encodePacked(out, "\nthreshold: ", _dec(threshold));
        for (uint256 i = 0; i < members.length; i++) {
            out = abi.encodePacked(
                out, "\nmember: 0x", _hex(abi.encodePacked(members[i])), " ", _hex(abi.encodePacked(keyHashes[i]))
            );
        }
        out = abi.encodePacked(
            out, "\nbeacon: ", _hex(abi.encodePacked(beaconKeyHash)), "\nprevious: ", _hex(abi.encodePacked(previous))
        );
        _done(out);
    }

    function release(Domain memory d, ReleaseInput memory r) public pure returns (bytes memory out) {
        _checkProject(r.project);
        _checkVersion(r.version);
        if (r.counter == 0) revert BadField("counter");
        if (r.imageSize == 0) revert BadField("image-size");
        if (r.setVersion == 0) revert BadField("set-version");
        if (r.isSealed) {
            if (r.epoch == 0) revert BadField("epoch");
        } else if (r.epoch != 0 || r.payloadSha256 != r.imageSha256) {
            revert BadField("payload");
        }
        out = abi.encodePacked("kiln/release/v1", _domain(d), "\nset-version: ", _dec(r.setVersion));
        out = abi.encodePacked(out, "\nsummary: approve ", r.project, " ", r.version);
        out = abi.encodePacked(out, " (counter ", _dec(r.counter), ") for ", d.name);
        out = abi.encodePacked(out, "\nproject: ", r.project, "\nversion: ", r.version, "\ncounter: ", _dec(r.counter));
        out = abi.encodePacked(out, "\ntarget: esp32c3\nimage-sha256: ", _hex(abi.encodePacked(r.imageSha256)));
        out = abi.encodePacked(out, "\nimage-size: ", _dec(r.imageSize), "\npayload: ", r.isSealed ? "sealed" : "plain");
        out = abi.encodePacked(
            out, "\npayload-sha256: ", _hex(abi.encodePacked(r.payloadSha256)), "\nepoch: ", _dec(r.epoch)
        );
        _done(out);
    }

    function revoke(Domain memory d, uint32 setVersion, uint32 counter, string memory reason)
        public
        pure
        returns (bytes memory out)
    {
        if (counter == 0) revert BadField("counter");
        if (setVersion == 0) revert BadField("set-version");
        _checkReason(reason);
        out = abi.encodePacked("kiln/revoke/v1", _domain(d), "\nset-version: ", _dec(setVersion));
        out = abi.encodePacked(out, "\ncounter: ", _dec(counter), "\nreason: ", reason);
        _done(out);
    }

    function pause(Domain memory d, uint32 setVersion, bool paused, uint32 seq) public pure returns (bytes memory out) {
        if (seq == 0) revert BadField("pause-seq");
        if (setVersion == 0) revert BadField("set-version");
        out = abi.encodePacked("kiln/pause/v1", _domain(d), "\nset-version: ", _dec(setVersion));
        out = abi.encodePacked(out, "\nstate: ", paused ? "paused" : "active", "\npause-seq: ", _dec(seq));
        _done(out);
    }

    function deviceEnroll(
        Domain memory d,
        uint32 setVersion,
        address device,
        bytes32 deviceKey,
        bytes32 kemKey,
        uint32 seq
    ) public pure returns (bytes memory out) {
        if (seq == 0) revert BadField("enroll-seq");
        if (setVersion == 0) revert BadField("set-version");
        out = abi.encodePacked("kiln/device-enroll/v1", _domain(d), "\nset-version: ", _dec(setVersion));
        out = abi.encodePacked(out, "\ndevice: 0x", _hex(abi.encodePacked(device)));
        out = abi.encodePacked(out, "\ndevice-key: ", _hex(abi.encodePacked(deviceKey)));
        out = abi.encodePacked(out, "\nkem-key: ", _hex(abi.encodePacked(kemKey)), "\nenroll-seq: ", _dec(seq));
        _done(out);
    }

    function deviceRemove(Domain memory d, uint32 setVersion, address device, uint32 newEpoch)
        public
        pure
        returns (bytes memory out)
    {
        if (newEpoch < 2) revert BadField("new-epoch");
        if (setVersion == 0) revert BadField("set-version");
        out = abi.encodePacked("kiln/device-remove/v1", _domain(d), "\nset-version: ", _dec(setVersion));
        out = abi.encodePacked(out, "\ndevice: 0x", _hex(abi.encodePacked(device)), "\nnew-epoch: ", _dec(newEpoch));
        _done(out);
    }

    function install(Domain memory d, InstallInput memory r) public pure returns (bytes memory out) {
        _checkVersion(r.version);
        if (r.bootSeq == 0) revert BadField("boot-seq");
        if (r.result > 3 || r.code > 22 || (r.result == 0) != (r.code == 0)) revert BadField("result");
        out = abi.encodePacked("kiln/install/v1", _domain(d), "\ndevice: 0x", _hex(abi.encodePacked(r.device)));
        out = abi.encodePacked(out, "\nset-version: ", _dec(r.setVersion), "\ncounter: ", _dec(r.counter));
        out = abi.encodePacked(out, "\nversion: ", r.version, "\nimage-sha256: ", _hex(abi.encodePacked(r.imageSha256)));
        out = abi.encodePacked(
            out, "\nresult: ", _result(r.result), "\ncode: ", _code(r.code), "\nboot-seq: ", _dec(r.bootSeq)
        );
        _done(out);
    }

    function beacon(Domain memory d, uint32 setVersion, BeaconInput memory b) public pure returns (bytes memory out) {
        if (b.beaconSeq == 0 || setVersion == 0) revert BadField("beacon-seq");
        if (b.expires < b.issued || b.expires - b.issued != BEACON_TTL) revert BadField("expires");
        out = abi.encodePacked("kiln/beacon/v1", _domain(d), "\nset-version: ", _dec(setVersion));
        out = abi.encodePacked(out, "\nbeacon-seq: ", _dec(b.beaconSeq), "\nlatest-counter: ", _dec(b.latestCounter));
        out = abi.encodePacked(out, "\nrevoked-sha256: ", _hex(abi.encodePacked(b.revokedSha256)));
        out = abi.encodePacked(out, "\npaused: ", b.paused ? "yes" : "no", "\nepoch: ", _dec(b.epoch));
        out = abi.encodePacked(out, "\nregistry-block: ", _dec(b.registryBlock), "\nissued: ", _dec(b.issued));
        out = abi.encodePacked(out, "\nexpires: ", _dec(b.expires));
        _done(out);
    }

    // ---------------------------------------------------------------- field validators (exposed for the registry)

    function checkName(string memory s) public pure {
        bytes memory b = bytes(s);
        if (b.length == 0 || b.length > 48 || b[0] == 0x20 || b[b.length - 1] == 0x20) revert BadField("name");
        for (uint256 i = 0; i < b.length; i++) {
            if (!(_alnum(b[i]) || b[i] == 0x20 || b[i] == 0x2e || b[i] == 0x5f || b[i] == 0x2d)) {
                revert BadField("name");
            }
        }
    }

    // ---------------------------------------------------------------- internals

    function _domain(Domain memory d) private pure returns (bytes memory) {
        _checkChain(d.chain);
        checkName(d.name);
        return abi.encodePacked(
            "\nchain: ",
            d.chain,
            "\nregistry: 0x",
            _hex(abi.encodePacked(d.registry)),
            "\nfleet: ",
            _hex(abi.encodePacked(d.fleet)),
            "\nname: ",
            d.name
        );
    }

    function _done(bytes memory out) private pure {
        if (out.length > MAX_LEN) revert StatementTooLong(out.length);
    }

    function _alnum(bytes1 c) private pure returns (bool) {
        return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
    }

    function _checkChain(string memory s) private pure {
        bytes memory b = bytes(s);
        if (b.length < 3 || b.length > 32) revert BadField("chain");
        for (uint256 i = 0; i < b.length; i++) {
            bytes1 c = b[i];
            if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x7a) || c == 0x2d)) revert BadField("chain");
        }
    }

    function _checkProject(string memory s) private pure {
        bytes memory b = bytes(s);
        if (b.length == 0 || b.length > 32) revert BadField("project");
        for (uint256 i = 0; i < b.length; i++) {
            if (!(_alnum(b[i]) || b[i] == 0x2e || b[i] == 0x5f || b[i] == 0x2d)) revert BadField("project");
        }
    }

    function _checkVersion(string memory s) private pure {
        bytes memory b = bytes(s);
        if (b.length == 0 || b.length > 32) revert BadField("version");
        for (uint256 i = 0; i < b.length; i++) {
            if (!(_alnum(b[i]) || b[i] == 0x2e || b[i] == 0x2b || b[i] == 0x2d)) revert BadField("version");
        }
    }

    function _checkReason(string memory s) private pure {
        bytes memory b = bytes(s);
        if (b.length == 0 || b.length > 120 || b[0] == 0x20 || b[b.length - 1] == 0x20) revert BadField("reason");
        for (uint256 i = 0; i < b.length; i++) {
            bytes1 c = b[i];
            bool ok = _alnum(c) || c == 0x20 || c == 0x2e || c == 0x2c || c == 0x3a || c == 0x3b || c == 0x28
                || c == 0x29 || c == 0x5f || c == 0x2d;
            if (!ok) revert BadField("reason");
        }
    }

    function _result(uint8 r) private pure returns (string memory) {
        if (r == 0) return "installed";
        if (r == 1) return "refused";
        if (r == 2) return "rolled-back";
        return "running-revoked";
    }

    function _code(uint8 c) private pure returns (string memory) {
        string[23] memory names = [
            "OK",
            "E_PARSE",
            "E_DOMAIN",
            "E_TARGET",
            "E_SET_VERSION",
            "E_SET_CHAIN",
            "E_GENESIS",
            "E_BEACON_SIG",
            "E_BEACON_REPLAY",
            "E_BEACON_EXPIRED",
            "E_PAUSED",
            "E_ROLLBACK",
            "E_NOT_LATEST",
            "E_REVOKED",
            "E_QUORUM",
            "E_SIGNER",
            "E_SEAL_NO_KEY",
            "E_SIZE",
            "E_HASH",
            "E_NET",
            "E_FLASH",
            "E_SELFTEST",
            "E_RECEIPT_INVALID"
        ];
        return names[c];
    }

    function _dec(uint256 v) private pure returns (bytes memory) {
        if (v == 0) return "0";
        uint256 t = v;
        uint256 digits;
        while (t != 0) {
            digits++;
            t /= 10;
        }
        bytes memory b = new bytes(digits);
        while (v != 0) {
            b[--digits] = bytes1(uint8(48 + (v % 10)));
            v /= 10;
        }
        return b;
    }

    function _hex(bytes memory data) private pure returns (bytes memory) {
        bytes memory out = new bytes(data.length * 2);
        bytes16 alphabet = "0123456789abcdef";
        for (uint256 i = 0; i < data.length; i++) {
            out[2 * i] = alphabet[uint8(data[i]) >> 4];
            out[2 * i + 1] = alphabet[uint8(data[i]) & 0x0f];
        }
        return out;
    }
}

// ---- KilnRegistry.sol ----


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
