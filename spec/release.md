# release

| Item | Value |
| --- | --- |
| Owner | `core/release` |
| Imports | the standard library, `hybrid`, `manifest` |
| Golden files | `core/testdata/release/message.json` |
| Used by | The client, the release signing command and the hub |

A release key signs one short statement for each rtly release, under `rattlery.dev/release/v1` from [hybrid.md](hybrid.md). This file is the one place that says which bytes are signed.

## Statement

Four lines, each ended by a new line:

1. the text `rattlery release`
2. the product, `rtly`
3. the version, `vMAJOR.MINOR.PATCH`
4. the sha256 of the exact bytes of `checksums.txt`, as 64 lower-case hex digits

The version is one that `ValidEntry` accepts for `rtly`. Anything else gives `ErrInvalid` and no bytes.

## Signature

The signature is the hybrid envelope over the statement, published beside the checksums as `checksums.txt.sig`. `checksums.txt` itself is plain `sha256sum` output and does not change.

A verifier is told which version it expects, builds the statement from that version and the `checksums.txt` it has, and opens the envelope over it. So a signature of one version never verifies as another, and an old release cannot be served as a new one. The verifier takes the version from what it is about to install or log, never from a file served beside the signature.

## Vectors

`testdata/release/message.json` holds the inputs with the expected statement as text and as hex, the versions that must be refused, and one full chain: a fixed seed, its public key and an envelope that must verify for its version and fail for any other.
