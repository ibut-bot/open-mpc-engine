# Tools

| File | What it does |
|---|---|
| `aeneas/translate.sh <tools dir> [--check]` | Translates `crates/ome-arith` to Lean (`lean/OmeArith/`) with Charon and Aeneas. With `--check` it only compares the result with what is in the repository. See [lean/README.md](../lean/README.md). |
| `aeneas/build-from-source.sh` | Builds Charon and Aeneas from their sources at the pinned commits. Never run so far: the release programs were used. |
| `verify-signatures.mjs <sdk dir> <vector file>` | Checks ECDSA signatures made by the Rust core with the libraries the SDK itself uses. |
| `gen-bip32-vectors.mjs` | Writes address-derivation test vectors with the SDK's own `derivePublicKey` (`VULTISIG_SDK` names the SDK checkout; default: next to this repository). |
| `wasm-inspect/wdec.py <file.wasm> <file.dis> list\|show\|stats\|callers\|callees <regex>` | Turns the disassembly of the compiled WebAssembly module (made with `llvm-objdump -d`) into readable statements, and counts branches per function. Used to check that no branch depends on a secret. `wasmtool.py` is its helper for names and sizes. See [docs/wasm-inspection.md](../docs/wasm-inspection.md). |
| `lean-certificates/pratt.py`, `factor.py`, `ecm_worker.py` | Find the primality certificate for the two secp256k1 constants: the prime factors of `n − 1` for each prime in the tree, and a witness for each. Output: `lean-certificates/cert.json` (kept in the repository; `known.txt` holds the one factorisation that needed the elliptic curve method). Nothing they output is trusted: Lean checks every number again. |
| `lean-certificates/gen_lean.py <out.lean>` | Writes `lean/OmeSpec/Secp256k1Primes.lean` from `cert.json`. |
| `lean-certificates/gen_order.py <steps.txt> <horner.txt>` | Writes the 16 intermediate points of the computation `q·G = 0` that `lean/OmeSpec/Secp256k1Order.lean` contains (Lean recomputes each step). |
