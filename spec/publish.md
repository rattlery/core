# publish

| Item | Value |
| --- | --- |
| Owner | `core/publish` |
| Imports | the standard library only |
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

- The name and the version are not empty and hold no new line or carriage return.
- A hash is 64 lower-case hex digits, with no `sha256:` prefix. It is the same form for the archive and the claims.
- Anything else gives `ErrInvalid` and no bytes.
- The messages are UTF-8 bytes with no other framing, and the heads differ so a signature in one form never verifies in the other.

## Vectors

`testdata/publish/message.json` holds, for each case, the inputs and the expected bytes of both forms as text and as hex, the inputs that must be refused, and claims hashes. A second implementation must produce the same bytes.
