# Accept twin

| Item | Value |
| --- | --- |
| Owner | `twin` (Go comparison), `twin/src` (Rattle) |
| Imports | `manifest` |
| Golden files | `testdata/manifest/hash.tsv`, `testdata/manifest/names.tsv` |
| Used by | The hub, later, to require that both implementations agree |

Every accept rule that `core` owns in Go gets a second implementation in Rattle, with its contract proved by the Rattle compiler. The hub will run both and accept only when they agree. Each rule joins once its twin is proved and agrees with the Go rule on the vectors.

## Rules with a twin

| Rule | Go | Rattle |
| --- | --- | --- |
| The hash form of `manifest.md` | `manifest.ParseHash` | `hash_form` in `twin/src/lib.rt` |
| The name part of `manifest.md`, after the last slash | `manifest.ParseName` | `name_form` in `twin/src/lib.rt` |

`hash_form` is `total` and proved against `specs.hash_form` in `twin/specs/Lib.antt`: 71 bytes, `sha256:`, then 64 digits of `0-9a-f`.

`name_form` is `total` with the contract `specs.name_form`: at most 64 bytes, no device name, and a walk over the bytes that ends in state 2. The walk starts in state 0. A pair without a row goes to state 3, which is never left.

| Byte | From | To |
| --- | --- | --- |
| `a-z` | 0, 1, 2 | 2 |
| `0-9` | 1, 2 | 2 |
| `-` | 2 | 1 |

So a name starts with a letter, ends with a letter or digit and never has two hyphens in a row. The owner part has no twin yet.

## Differential test

`cmd/twindiff` writes one line for each input to the twin: the rule, `hash` or `name`, a space and the text in hex. The twin answers `ok` or `refuse` for each line.

The hash inputs are every parse row of `hash.tsv` and the one-byte changes, cuts and extensions of the first valid hash. The name inputs are every part between slashes in `names.tsv` and the same variants of each part.

`twindiff` fails when any answer differs from the Go rule or the reply is not one answer for each input. A name is judged by `manifest.ParseName` behind the owner `a`. The reader of the lines in `twin/cmd` is outside the proof.

## Building

Rattle runs on x86-64 Linux only, so the twin builds on a builder with Rattle's source in `rattle-src/rattle` and `rattle-src/x86-model` two folders above `twin`.

```sh
go run ./cmd/twindiff
```

Run from the root of this repository, it builds `//:accept` and `//cmd:twin` with Bazel and then compares. The build fails unless every proof checks. `go run ./cmd/twindiff TWIN-BINARY` compares a twin that is already built. A change to a rule changes its Rattle contract and the vectors in the same commit.
