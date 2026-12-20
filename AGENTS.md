# core

Every format and rule that more than one Rattlery program must agree on: one contract per package in `spec/`, golden vectors in `testdata/`, and the Go package that implements it. Public under Apache-2.0 once it holds code, so write every file as public.

## Where things are

| Path | What |
| --- | --- |
| spec/canon.md, canon/ | Canonical JSON: the one byte spelling of each value. Vectors in testdata/canon. |
| spec/hybrid.md, hybrid/ | Composite ML-DSA-65 plus Ed25519 signatures and the signed envelope. Vectors in testdata/hybrid. |
| spec/manifest.md, manifest/ | The package manifest, names, versions and the cache key. Vectors in testdata/manifest. |
| .config/ | Lint configs, copied from the org's shared set. |

A package is built only from its merged contract. The contract wins over the code, and a vector file is never weakened to make code pass. The accept rule comes as its own contract, with a Rattle checker and a Go twin that must both accept.

## Commands

- `make gate` runs every check.
- `make hooks` installs the git hooks.
- `go test -race ./canon` runs one package's tests. `go test ./canon -fuzz FuzzParse` fuzzes it.

## Hard rules

- Imports are the standard library, golang.org/x/mod and this module only. depguard enforces it.
- A change to a contract changes its vectors in the same commit.
- Every signature Rattlery controls is hybrid Ed25519 plus ML-DSA-65.
- Commit subjects are Conventional Commits. Never skip a hook.
- No local paths and no private repo names in any file.
