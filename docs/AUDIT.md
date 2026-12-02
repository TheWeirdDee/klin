# QCAI audit

This is an automated audit from the QoreChain dashboard's Contract Auditor. It is **not** an independent professional
security audit.

| Stage | Report                                                                                       | Setting                 | Result                                                                                 |
| ----- | -------------------------------------------------------------------------------------------- | ----------------------- | -------------------------------------------------------------------------------------- |
| 1     | [`audit/2026-12-02-qcai-stage1.pdf`](audit/2026-12-02-qcai-stage1.pdf), generated 2 Dec 2026 | Ethereum (EVM/Solidity) | Score 75/100, risk MEDIUM, 5 findings, quantum readiness "not scored for this setting" |
| 2     | [`audit/2026-12-02-qcai-stage2.pdf`](audit/2026-12-02-qcai-stage2.pdf), generated 2 Dec 2026 | Ethereum (EVM/Solidity) | Score 72/100, risk MEDIUM, 5 findings, quantum readiness "not scored for this setting" |

**What was audited:** [`audit/KilnRegistry.flat.sol`](audit/KilnRegistry.flat.sol), which joins the four files in
`contracts/src` (`KilnTypes`, `PqcPrecompiles`, `KilnStatements`, `KilnRegistry`) taken at commit `dc9497d`. `contracts/src`
has not changed since then (`git diff dc9497d HEAD -- contracts/src` is empty). That is the source deployed on diana:
`KilnRegistry` at `0x2f7a147e676c0b983e64bcde0a49d69b418eb81e` and `KilnStatements` at
`0xa456778c00416c40471d75e7050fe6091af55546` (`deployments/diana.json`).

**Quantum readiness "not scored":** the QoreChain FAQ says this is expected under an EVM setting and does not count against
a project. The post-quantum design is set out in [Where the PQC checks are](#where-the-pqc-checks-are) below.

## Stage 1 findings and what was done

None of the five findings needed a contract change. Each one is answered by a guard the contract already has, and a
named Foundry test covers each guard (`contracts/test/`). The contract was therefore not changed or redeployed between
the stages.

### 1. Missing access control on critical functions — HIGH — false positive (by design)

**What it says:** the external functions have no `onlyMaintainer`-style modifier.

**Why it doesn't apply:** in Kiln, authority comes from ML-DSA-87 signatures, never from the caller's address.
`msg.sender` is deliberately not an authority. The relayer that submits transactions has no powers of its own, so a
compromised relayer or EVM key can't approve, revoke, pause, resume, rotate, enrol or record anything. Every
state-changing function rebuilds the exact statement from its own inputs (`KilnStatements`). It then calls
[`_verify`](../contracts/src/KilnRegistry.sol#L525), which requires that:

- `pqcKeyStatus` reports the signer's key as registered, ML-DSA-87 and possession-proven;
- the key's SHA-256 equals the hash pinned in the fleet's maintainer set ([`_check`](../contracts/src/KilnRegistry.sol#L516));
- `pqcVerify` accepts the signature over `qorechain-msg-v1|<chain>|<statement>`.

Operations that need a quorum go through [`_quorum`](../contracts/src/KilnRegistry.sol#L531). An `onlyMaintainer`
modifier keyed on `msg.sender` would add a classical EVM key as a second way in, which is the single-key weakness Kiln
exists to remove.

**Tests:** `test_noOwnerAnyCallerWithValidSignatures` (any caller works, but only with valid signatures),
`test_C03_requiresEveryMemberSignatureOverExactStatement`, `test_C21b_outsiderAndWrongSeqCannotPause`,
`test_C22_resumeNeedsQuorumAndFreshSeq`, `test_C32_keyDriftRevertsMemberSignatures`.

### 2. Potential overflow in counter handling — MEDIUM — false positive

The contract is compiled with Solidity 0.8.28. All arithmetic is checked (there are no `unchecked` blocks), so any
overflow reverts instead of wrapping. The counters it touches are also bounded:

- `rel.approvals += 1` ([L258](../contracts/src/KilnRegistry.sol#L258)) runs once per distinct member. A bitmap stops
  duplicates, and a set has at most 7 members ([`MAX_MEMBERS`](../contracts/src/KilnRegistry.sol#L111)).
- `f.setVersion + 1` ([L177](../contracts/src/KilnRegistry.sol#L177)), `pauseSeq` and `epoch` are `uint32` values that
  only grow by one per quorum-signed operation. Reaching 2³² would need about 4.3 billion signed transactions, and even
  then the addition reverts.
- `deviceCount` only goes down for a device that is enrolled and not yet removed.

**Tests:** `test_C11_duplicateApprovalReverts`, `testFuzz_C51_approvalOrders`, `test_C22_resumeNeedsQuorumAndFreshSeq`,
`test_C13_staleSetVersionReverts`.

### 3. Unchecked precompile return values — MEDIUM — false positive

Both precompile wrappers in [`PqcPrecompiles.sol`](../contracts/src/PqcPrecompiles.sol) fail closed.
[`pqcVerify`](../contracts/src/PqcPrecompiles.sol#L15) reverts with `PrecompileUnavailable` unless the call succeeds
and returns exactly 32 bytes holding 0 or 1. An inactive precompile address returns empty data, so it can never be
read as "valid". [`keyStatus`](../contracts/src/PqcPrecompiles.sol#L26) checks the ABI layout before decoding
(boolean ranges, the dynamic offset, a length cap and the total size), then the registry requires a 2592-byte key.
The ABI and return width were also confirmed live on diana (`docs/EVIDENCE.md` row 7).

**Tests:** `test_inactiveVerifyPrecompileReverts`, `test_inactiveKeyStatusPrecompileReverts`,
`test_malformedPrecompileReturnsFailClosed`, `test_verifyReturningFalseIsBadSignatureNotRevertOfPrecompile`.

### 4. Unbounded loop in quorum verification — LOW — false positive

Every loop is bounded by the member count, which is between 2 and 7
([`_checkSetShape`](../contracts/src/KilnRegistry.sol#L506)). In
[`_quorum`](../contracts/src/KilnRegistry.sol#L531) and [`_quorumNew`](../contracts/src/KilnRegistry.sol#L548), an index
of `n` or more reverts, and a repeated index reverts `DuplicateSigner`. A caller who sends a long array therefore gets a
revert within at most `n + 1 ≤ 8` iterations. `createFleet` requires exactly one signature per member.

**Tests:** `test_C01_refusesBadShapes`, `testFuzz_C50_memberSetsAndThresholds`, `test_C11_duplicateApprovalReverts`.

### 5. No MEV protection — INFO — not applicable

The contract holds no funds, prices or ordering-dependent payouts. A front-runner who copies a pending transaction can
only submit the same signed statement, with the same effect, and pays the gas. Replays fail on the existing checks:
approval bitmaps, `pause-seq`, `boot-seq`, `enroll-seq`, `new-epoch` and set-version chaining. Approval order does not
matter (`testFuzz_C51_approvalOrders`).

## Where the PQC checks are

| Call                       | Where                                                                                                               | What it protects                                                                                                                                                                                                                                                    |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pqcKeyStatus` (`0x…0a02`) | [`keyStatus`](../contracts/src/PqcPrecompiles.sol#L26), used by [`_check`](../contracts/src/KilnRegistry.sol#L516)  | Each signer's key must be registered, ML-DSA-87 (`algorithmId = 1`), possession-proven, and equal to the hash pinned in the maintainer set. A key changed on chain (for example by `MsgRotatePQCKey`) is refused as `KeyDrift` until the quorum approves a new set  |
| `pqcVerify` (`0x…0a01`)    | [`pqcVerify`](../contracts/src/PqcPrecompiles.sol#L15), used by [`_verify`](../contracts/src/KilnRegistry.sol#L525) | Every approval, revocation, pause, resume, set update, enrolment, removal and install receipt. The message is the QoreSign v1 form built by [`_message`](../contracts/src/KilnRegistry.sol#L502), which binds the chain ID, registry address, fleet and set version |

Tests: the `test_C0x`–`test_C4x` suites in `contracts/test/Registry.t.sol`, the fuzz tests in `Fuzz.t.sol` and the
invariant tests in `Invariant.t.sol`. They run against precompile test doubles
(`contracts/test/doubles/PqcDoubles.sol`). The real precompiles were exercised on diana by the live loop
(`docs/EVIDENCE.md` rows 7–11).

## Stage 2

Stage 2 ran with the same **Ethereum (EVM/Solidity)** setting, on the same flattened source. That source was unchanged
because no Stage 1 finding needed a contract change. It scored 72/100 (Stage 1: 75) and reported five findings. Four
are the same as in Stage 1, and the answers above still apply:

| Stage 2 finding                              | Severity | Same as Stage 1                    | Status                                                       |
| -------------------------------------------- | -------- | ---------------------------------- | ------------------------------------------------------------ |
| Missing access control on critical functions | HIGH     | #1                                 | False positive by design (signature-based authority, see #1) |
| Potential overflow in counter handling       | MEDIUM   | #2                                 | False positive (checked 0.8 arithmetic, bounded counters)    |
| Unchecked precompile return values           | MEDIUM   | #3                                 | False positive (fail-closed wrappers, four tests)            |
| Potential front-running in release approval  | LOW      | #5 (was INFO, "No MEV protection") | Not applicable; see below                                    |
| Unbounded loop in quorum verification        | LOW      | #4                                 | False positive (at most `n + 1 ≤ 8` iterations)              |

**Front-running in release approval.** An approval transaction carries a maintainer's ML-DSA-87 signature over a public
release statement. There is nothing confidential to learn early, because the statement and its image hash are already
public when the release is proposed. Someone who copies a pending approval can only submit the same approval for the
same member. The registry records it once, since the approval bitmap rejects a second copy (`DuplicateSigner`), and
the outcome is identical. The order of approvals cannot change the result: a release becomes Ready exactly when `k`
distinct members have approved (`test_C14_releaseReadyEmittedExactlyAtThreshold`, `testFuzz_C51_approvalOrders`). A
time lock would only delay legitimate releases and revocations.

The score went from 75 to 72 on identical source. The report text shows the auditor's wording changed between runs, and
the code did not. The QoreChain FAQ notes that jurors score by hand and that a lower Stage 2 score is not bad by itself.
