// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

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
