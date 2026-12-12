# open-mpc-engine protocol spec — v0.3 (draft, 2026-12-12)

The written protocol the Rust core implements. Code follows the spec; when they disagree, fix the
spec first.

| File | Content | State |
|---|---|---|
| [00-conventions.md](00-conventions.md) | parties, encodings, hashes, setup + envelope formats, channel layer, randomness, error codes, out-of-order delivery rules | v0.2, implemented |
| [01-ecdsa-keygen.md](01-ecdsa-keygen.md) | secp256k1 DKG + joint chain code + base OT: messages, checks, aborts | v0.2, implemented; compared with the paper's Protocol 7.1 |
| [02-ecdsa-sign.md](02-ecdsa-sign.md) | DKLs23 signing, BIP32 tweak, 65-byte output, OT extension | v0.2, implemented; **checked against ePrint 2023/765 (rev. 2023-12-14)**: Protocol 3.6 + Protocol 5.2; deviations listed in the file |
| [03-keyshare-format.md](03-keyshare-format.md) | `OMEK` keyshare bytes + load checks | v0.3, implemented (both curves) |
| [04-eddsa-frost.md](04-eddsa-frost.md) | Ed25519: keygen (FROST DKG in four rounds) and signing (RFC 9591 in two), running next to the ECDSA keygen | v1, implemented |

Target: the MIT `MpcEngine` interface in `@vultisig/mpc-types` (vultisig-sdk `7387b2a`).
Clean room: see [../SOURCES.md](../SOURCES.md) for every source consulted.
