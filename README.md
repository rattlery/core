# core

The formats and rules that every Rattlery program shares, each with a written contract, golden vectors and a Go package.

- `canon`: canonical JSON, one byte spelling per value.
- `hybrid`: composite ML-DSA-65 plus Ed25519 signatures.
- `manifest`: the package manifest, names, versions and the cache key.
- `archive`: the archive format and its safe unpacking.
- `accept`: whether a version may be used.
- `translog`, `ledger`, `verify`, `trust`, `pqtls`: the transparency log, the ledger, offline verification, the chain of trust and the TLS inventory.

The contracts are in `spec/` and the vectors in `testdata/`. Run the checks with `make gate`. Report security problems as described in `.github/SECURITY.md`.

Licensed under Apache-2.0.
