# core

The accept core of Rattlery: manifest in, accept or one stable reject code out. Public under Apache-2.0 once it holds code, so write every file as public.

## Where things are

| Path | What |
| --- | --- |
| spec/accept.md | The spec. Binding for both checkers. |
| testdata/cases | The shared test set, one `.manifest` and one `.want` per case. |
| spec/hybrid.md | The hybrid signature contract. Vectors in testdata/hybrid. |
| accept/ | The Go twin: a pure function, no I/O. |
| .config/ | Lint configs, copied from the org's shared set. |

The Rattle checker waits for the Rattle toolchain on a rented builder. It is not written yet and gets no placeholder code.

## Commands

- `make gate` runs every check.
- `make hooks` installs the git hooks.
- `go test -race ./accept` runs the cases. `go test ./accept -fuzz FuzzAccept` fuzzes the parser.

## Hard rules

- Zero dependencies. A test enforces it.
- A change to the spec changes the test set in the same commit.
- Every signature and key exchange Rattlery controls is hybrid Ed25519 plus ML-DSA-65, or X25519 plus ML-KEM-768. Nothing here names a classical-only path.
- Commit subjects are Conventional Commits. Never skip a hook.
- No local paths and no private repo names in any file.
