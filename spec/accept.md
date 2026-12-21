# Accept twin

| Item | Value |
| --- | --- |
| Owner | `twin` (Go comparison), `twin/src` (Rattle) |
| Imports | `manifest` |
| Golden files | `testdata/manifest/hash.tsv` |
| Used by | The hub, later, to require that both implementations agree |

Every accept rule that `core` owns in Go gets a second implementation in Rattle, with its contract proved by the Rattle compiler. The hub will run both and accept only when they agree. Each rule joins once its twin is proved and agrees with the Go rule on the vectors.

## Rules with a twin

| Rule | Go | Rattle |
| --- | --- | --- |
| The hash form of `manifest.md` | `manifest.ParseHash` | `hash_form` in `twin/src/lib.rt` |

`hash_form` is `total` and proved against `specs.hash_form` in `twin/specs/Lib.antt`: 71 bytes, `sha256:`, then 64 digits of `0-9a-f`.

## Differential test

`cmd/twindiff` writes every parse row of `testdata/manifest/hash.tsv` and the one-byte changes, cuts and extensions of the first valid hash to the twin, one hex line each. The twin answers `ok` or `refuse` for each line. `twindiff` fails when any answer differs from `manifest.ParseHash`, and when the reply is not one answer for each input. The reader of the lines in `twin/cmd` is outside the proof.

## Building

Rattle runs on x86-64 Linux only, so the twin builds on a builder with Rattle's source in `rattle-src/rattle` and `rattle-src/x86-model` two folders above `twin`.

```sh
cd twin && bazel build //cmd:twin
twindiff bazel-bin/cmd/twin
```

`bazel build //:accept` fails unless every proof checks. A change to a rule changes its Rattle contract and the vectors in the same commit.
