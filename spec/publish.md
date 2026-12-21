# publish

| Item | Value |
| --- | --- |
| Owner | `core/publish` |
| Imports | the standard library, `manifest` |
| Golden files | `core/testdata/publish/message.json` |
| Used by | The client and the hub |

An owner key signs a publish message with `ContextStatement` from [hybrid.md](hybrid.md). This file is the one place that says which bytes are signed. The client and the hub both build the message with this package and never by hand.

## API

```go
package publish

var ErrInvalid error

func LegacyMessage(name, version, archiveSHA256 string) ([]byte, error)
func ClaimsMessage(name, version, archiveSHA256, claimsSHA256 string) ([]byte, error)
func ClaimsHash(claims []byte) string
```

## Forms

Form 1, `LegacyMessage`: the text `rattlery publish`, a new line, the package name, a new line, the version, a new line, the archive hash and a new line. It does not cover the claims. The hub keeps accepting it so signatures made before form 2 still verify. New signatures are never made in form 1.

Form 2, `ClaimsMessage`: the text `rattlery publish 2`, a new line, the package name, a new line, the version, a new line, the archive hash, a new line, the claims hash and a new line. It covers the claims, so whoever runs CI cannot swap them under a signature.

The claims hash is the sha256 of the exact claims bytes uploaded beside the archive, with no parsing or re-encoding first. `ClaimsHash` gives it.

## Fields

- The name passes `manifest.ParseName` and the version passes `manifest.ValidVersion`. That refuses an empty field, a new line, a carriage return, a NUL, a tab, bytes that are not UTF-8, `A/B` and `not-a-version`.
- The archive hash is the sha256 of the uncompressed tar, the hash that `Validate` in [archive.md](archive.md) returns, never of the gzip bytes sent over the wire. It is written as bare lower-case hex: 64 digits, no `sha256:` prefix. The claims hash is the same form.
- Anything else gives `ErrInvalid` and no bytes.
- The messages are UTF-8 bytes with no other framing.

## Telling the forms apart

The heads differ, but the real separation is the line count. Form 1 has exactly 4 lines and form 2 exactly 5, and no field can hold a new line, so no message of one form is a message of the other.

`ContextStatement` is shared with the JSON log statements. A message here starts with the text `rattlery publish`, never with JSON, so no statement can be read as a publish message or the other way round.

## Vectors

`testdata/publish/message.json` holds, for each case, the inputs and the expected bytes of both forms as text and as hex. It also holds the inputs that must be refused (a case with `forms` lists the forms it applies to, and a bad claims hash applies to form 2 only, since form 1 takes none), claims hashes with exact bytes as hex (a `\r\n` spelling and a leading BOM each hash differently from the plain claims), and one full-chain vector. The ML-DSA half of a signature may be hedged, so signature bytes cannot be reproduced. The chain vector is a fixed seed, its public key and one signature that must verify with `ContextStatement` over the form 2 message, and must fail over the form 1 message and over a changed claims hash. A second implementation must produce the same bytes.
