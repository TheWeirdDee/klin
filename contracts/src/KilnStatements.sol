// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Domain, ReleaseInput, InstallInput, BeaconInput, BadField, StatementTooLong} from "./KilnTypes.sol";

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
