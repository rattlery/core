# core

Every format and rule that more than one Rattlery program must agree on: one contract per package in `spec/`, golden vectors in `testdata/`, and the Go package that implements it. Public under Apache-2.0 once it holds code, so write every file as public.

## Where things are

| Path | What |
| --- | --- |
| spec/canon.md, canon/ | Canonical JSON: the one byte spelling of each value. Vectors in testdata/canon. |
| spec/hybrid.md, hybrid/ | Composite ML-DSA-65 plus Ed25519 signatures and the signed envelope. Vectors in testdata/hybrid. |
| spec/manifest.md, manifest/ | The package manifest, names, versions and the cache key. Vectors in testdata/manifest. |
| spec/archive.md, archive/ | The archive format and its safe unpacking. Vectors in testdata/archive. |
| spec/accept.md, accept/ | The accept rule: whether a version may be used. Vectors in testdata/accept. |
| spec/log.md, translog/ | The transparency log: entries, statements, tiles, checkpoints, seals, the witness step and the budget. Vectors in testdata/log. |
| spec/ledger.md, ledger/ | The ledger: the reducer of the owner and product chains, the waits, the hub's admission rules and the views. Vectors in testdata/ledger. |
| spec/read.md, verify/ | What a client reads and verifies offline: the read tree, dependency trees, releases and toolchain install evidence. Vectors in testdata/read. |
| spec/inventory.md, pqtls/ | The inventory of every public key, signature and hop, the TLS configs and the hop probe. The file is spec/inventory.json. Vectors in testdata/pqtls. |
| spec/trust.md, trust/ | The chain of trust: root, roles, trust.json, the state file and the update walk. Vectors in testdata/trust. |
| .config/ | Lint configs, copied from the org's shared set. |

A package is built only from its merged contract. The contract wins over the code, and a vector file is never weakened to make code pass. The accept rule comes as its own contract, with a Rattle checker and a Go twin that must both accept.

## Commands

- `make gate` runs every check.
- `make hooks` installs the git hooks.
- `go test -race ./canon` runs one package's tests. `go test ./canon -fuzz FuzzParse` fuzzes it.

## Hard rules

- Imports are the standard library, golang.org/x/mod and this module only. depguard enforces it.
- A change to a contract changes its vectors in the same commit.
- Signatures follow spec/hybrid.md.
- Commit subjects are Conventional Commits. Never skip a hook.
- No local paths and no private repo names in any file.
