# Documents

Start with the [README](../README.md) of the repository. Then, depending on what you want:

| You want to know | Read |
|---|---|
| What an application that uses the engine must do | [packages/engine/README.md](../packages/engine/README.md) |
| What is still open, and what was decided about it | [completion-report.md](completion-report.md) §6, [decisions.md](decisions.md) |
| What an auditor should look at | [audit-scope.md](audit-scope.md) |
| What is proved in Lean, and what is not | [lean/README.md](../lean/README.md), [phase6-report.md](phase6-report.md) |
| Which check of the specification is tested by which test | [check-coverage.md](check-coverage.md) |
| How secrets are handled in memory | [phase5-secret-handling-review.md](phase5-secret-handling-review.md), [wasm-inspection.md](wasm-inspection.md) |
| What the fuzzing covers | [fuzz/README.md](../fuzz/README.md) |
| How the protocols work, byte by byte | [spec/](../spec/README.md) |

## Reports, in the order the work was done

| Report | Phase | In one line |
|---|---|---|
| [phase0-report.md](phase0-report.md) | 0 | The SDK's interface, the choice of base libraries, the first specification |
| [phase1-report.md](phase1-report.md) | 1 | The Rust core for ECDSA: key generation, signing, address derivation, delivery rules, key share format |
| [phase2-report.md](phase2-report.md) | 2 | WebAssembly build and the TypeScript engine; the SDK's own test harness and loops run on it |
| [phase3-report.md](phase3-report.md) | 3 | EdDSA: key generation and signing with FROST |
| [phase4-report.md](phase4-report.md) | 4 | The demo: three SDK processes, a local relay, a 2-of-3 vault, signed ETH, BTC and SOL transactions |
| [phase5-report.md](phase5-report.md) | 5 | Hardening: the SDK's 99 transaction payloads, the review of secret handling, the audit brief |
| [phase5-secret-handling-review.md](phase5-secret-handling-review.md), [phase5-secret-review-findings.md](phase5-secret-review-findings.md) | 5 | The review of how secrets live in memory: summary and every finding |
| [phase6-report.md](phase6-report.md) | 6 | Lean: executable specification, proofs of the protocol math, proofs about the Rust code |
| [assurance-report.md](assurance-report.md) | after | Fuzzing, one cheating-party test per check, a second review with fixes, more Lean |
| [check-coverage.md](check-coverage.md) | after | The list of every check and the test that violates it |
| [completion-report.md](completion-report.md) | after | The last round: licence, the remaining engineering items, the open decisions |
| [decisions.md](decisions.md) | after | The design questions that were left open and what was decided |
| [wasm-inspection.md](wasm-inspection.md) | after | What the compiled WebAssembly does with secrets |
| [upstream-notes.md](upstream-notes.md) | after | Observations for the SDK's maintainers. Not sent |
| [audit-scope.md](audit-scope.md) | – | The brief for an independent audit |

The papers are not in the repository: [papers/README.md](papers/README.md) says where to get them.
