# core

The formats and rules that every Rattlery program shares, each with a written contract, golden vectors and a Go package.

- `canon`: canonical JSON, one byte spelling per value.
- `hybrid`: composite ML-DSA-65 plus Ed25519 signatures.
- `manifest`: the package manifest, names, versions and the cache key.

The contracts are in `spec/` and the vectors in `testdata/`. Run the checks with `make gate`. Report security problems as described in `.github/SECURITY.md`.

Licensed under Apache-2.0.
