# core

Every format and rule that more than one Rattlery program must agree on: one contract per package in `spec/`, golden vectors in `testdata/`, and the Go package that implements it. Public under Apache-2.0 once it holds code, so write every file as public.

## Where things are

| Path | What |
| --- | --- |
| spec/canon.md, canon/ | Canonical JSON: the one byte spelling of each value. Vectors in testdata/canon. |
| spec/hybrid.md, hybrid/ | Composite ML-DSA-65 plus Ed25519 signatures and the signed envelope. Vectors in testdata/hybrid. |
| spec/manifest.md, manifest/ | The package manifest, names, versions and the cache key. Vectors in testdata/manifest. |
| move/ | The log line that renames packages. In spec/manifest.md. |
| spec/archive.md, archive/ | The archive format and its safe unpacking. Vectors in testdata/archive. |
| spec/accept.md, twin/, cmd/twindiff | The Rattle twin of the accept rules, proved, and the test that it agrees with the Go rules. Builds on Linux builders only. |
| spec/recheck.md, recheck/ | The re-check verdict: its wire format, safe unpacking, antt report parsing and the match or differ rule. Vectors in testdata/recheck. |
| spec/v0.md, logcheck/, witness/, rootfile/, release/, tier/ | What runs today: log checkpoints, proofs and entries, the witness policy, the root file, release checksums and the tier rule. |
| spec/release.md, release/ | The bytes a release key signs, which bind the product and version to checksums.txt. Vectors in testdata/release. |
| spec/keyrules.md, keyrules/ | What the log says about an owner's publisher keys, what follows for a version, and the signed key list. Vectors in testdata/keyrules. |
| spec/publish.md, publish/ | The bytes an owner key signs on a publish, in two forms, and the claims hash. Vectors in testdata/publish. |
| spec/inventory.md, pqtls/ | The inventory of every public key, signature and hop, the TLS configs and the hop probe. The file is spec/inventory.json. Vectors in testdata/pqtls. |
| spec/sourcelink.md, sourcelink/ | The address a publisher states for the code of a package, and how one comes from a git remote. Nothing verifies it. |
| defs/ | Reads the definitions in a package's AnTT files, the names in contracts that point to them and what changed between two versions. |
| spec/cargolist.md, cargolist/, cmd/cargolist | The list that cargo rattle reads: its files, names, zips, yank lines and the check before each write. Vectors in testdata/cargolist. |
| spec/cratejobs.md, cratejobs/ | Which Rattle packages do a job that a Rust crate does. |
| .config/ | Lint configs, copied from the org's shared set. |

A package is built only from its merged contract. The contract wins over the code, and a vector file is never weakened to make code pass.

## Commands

- `make gate` runs every check.
- `go test -race ./canon` runs one package's tests. `go test ./canon -fuzz FuzzParse` fuzzes it.

## Hard rules

- Imports are the standard library, golang.org/x/mod and this module only. depguard enforces it.
- A change to a contract changes its vectors in the same commit.
- Signatures follow spec/hybrid.md.
- Commit subjects are Conventional Commits. Never skip a hook.
- No local paths and no private repo names in any file.
