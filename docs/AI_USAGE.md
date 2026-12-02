# AI usage

Kiln was built AI-natively. Claude Code (Anthropic) wrote most of the code, tests and documents, working from a product
requirements document the repository owner wrote. The owner set the scope and made every decision that involved accounts,
money, publication or security trade-offs. This file says who did what, and how the generated work was checked.

## Workflow

- **Two Claude Code sessions.** A cloud session built most of the system: the statement spec and vectors, the contract,
  the C core and WASM build, the firmware, the service, the console and the CLI. It also ran the live deployment on diana.
  A second, local session reviewed that work against the PRD, fixed what it found, ran the hosting, and handled the audit
  and the documents. The owner relayed requests between the two sessions.
- **Spec first, tests as the constraint.** Statements have one spec (`spec/STATEMENTS.md`) and shared vectors. TypeScript,
  C and Solidity must render them byte for byte. Contract behaviour is pinned by named Foundry tests, the C parsers are
  fuzzed, and the console has a Playwright suite. Generated code counted as done only when those passed, in CI as well as
  locally.
- **Evidence over claims.** Every chain fact in `docs/EVIDENCE.md` was read back from diana (receipts, events, code at the
  registry address), not copied from the tool's own logs.

## What the owner did

- Wrote the PRD and chose the scope (critical path first, honest gaps instead of placeholders).
- Funded the testnet accounts from their own wallet. Their own key was never shared with either session.
- Ran both QCAI audits in the QoreChain dashboard, which needs a human sign-in, and exported the PDFs.
- Approved the rewrite of git history and the force-push that removed AI authorship from commits. Provided hosting by
  freeing a Railway project.
- Brought in an external review of the hosted app and the repository, which drove the last round of copy and doc fixes.

The owner did not review every line of generated code. No human audit of the cryptographic code has happened (see
`docs/AUDIT.md`).

## Mistakes the AI made, and how they were caught

All of these are in the git history.

| Mistake                                                                                                                                                               | Caught by                                               | Fix                                                                                  |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `.gitignore` rules `data/` and `keys/` silently excluded the contract test fixtures and the service's `src/keys/` source, so the repo didn't build from a clean clone | CI failing on `forge test` and on the service typecheck | Rules anchored to the repo root; the missing files committed                         |
| A no-op `try { verifyMessage; } catch {}` in the wallet code looked like a signature check but checked nothing                                                        | Lint (`no-unused-expressions`) plus manual review       | Removed; the comment now says where verification really happens                      |
| The committed gas snapshot came from another Foundry version, and fuzz gas averages were compared across runs                                                         | CI `forge snapshot --check`                             | Forge pinned to 1.10.1, snapshot regenerated, deterministic tests compared only      |
| CRLF line endings on Windows changed fixture bytes (34 contract tests failed locally) and broke the container build                                                   | Local `forge test`, then the Railway build log          | `.gitattributes` enforces LF                                                         |
| A database rebuilt from the chain had no beacon public key, so every device refused the fleet (`E_GENESIS`) on the first hosted deploy                                | Browser test against the live site                      | The indexer re-derives the key and keeps it only if its hash matches the pinned hash |
| A threat-model row first said a compromised beacon signer could only stall until expiry; it can keep hiding a revocation                                              | Self-review while writing it                            | Corrected before publishing                                                          |
| The README claimed 47 Foundry tests (there are 44); an unused `@qorechain/qoreseal` dependency would have shown a kit the code doesn't use                            | Running the suite; grepping imports                     | Count corrected; dependency removed                                                  |

## What is still unverified

See the "Status, stated plainly" table in the README and `docs/JUDGES.md`. In short: there has been no real QoreX wallet
signing end to end, no physical hardware run, and no independent audit.
