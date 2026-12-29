# release

| Item | Value |
| --- | --- |
| Owner | `core/release` |
| Imports | the standard library, `hybrid`, `manifest` |
| Golden files | `core/testdata/release/message.json` |
| Used by | The client, the release signing command, the hub and the release of the editor packages |

A release key signs one short statement for each release of a product, under `rattlery.dev/release/v1` from [hybrid.md](hybrid.md). This file is the one place that says which bytes are signed.

## Products

| Product | Repository | Files `checksums.txt` must list |
| --- | --- | --- |
| `rtly` | `rattlery/rtly` | The four archives |
| `editors` | `rattlery/editors` | The five VSIX files and `editors.spdx.json` |

There is no other product. `Product.Files` names every file of a release before it is signed. A hub log entry is only ever `rtly`, as `ValidEntry` says.

## Statement

Four lines, each ended by a new line:

1. the text `rattlery release`
2. the product, `rtly` or `editors`
3. the version, `vMAJOR.MINOR.PATCH`
4. the sha256 of the exact bytes of `checksums.txt`, as 64 lower-case hex digits

The version is a plain `vMAJOR.MINOR.PATCH` with no pre-release or build part. Anything else gives `ErrInvalid` and no bytes.

## Signature

The signature is the hybrid envelope over the statement, published beside the checksums as `checksums.txt.sig`. `checksums.txt` itself is plain `sha256sum` output and does not change.

A verifier is told which product and version it expects, builds the statement from them and the `checksums.txt` it has, and opens the envelope over it. So a signature of one product or version never verifies as another, and an old release cannot be served as a new one. The verifier takes the version from what it is about to install or log, never from a file served beside the signature.

## Vectors

`testdata/release/message.json` holds the inputs with the expected statement as text and as hex, the versions that must be refused, and one full chain: a fixed seed, its public key and an envelope that must verify for its version and fail for any other.
