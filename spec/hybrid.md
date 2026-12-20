# Hybrid signature, format 1

The contract for `core/hybrid`. A builder reads this file and the vectors in `testdata/hybrid/` and nothing else. Where the Go signatures here differ by a word from the architecture, this file wins. The behaviour is fixed.

## Source

The algorithm is the composite ML-DSA of RFC 10073, "Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure", Standards Track, November 2026. The number in the architecture is right. Read it at <https://www.rfc-editor.org/rfc/rfc10073.txt>, sections 2.2, 3.2, 3.3, 4 and 6, and Appendix E.

| Item | Value |
| --- | --- |
| Algorithm | id-MLDSA65-Ed25519-SHA512 |
| OID | 1.3.6.1.5.5.7.6.48 |
| Our name | `mldsa65-ed25519` |
| Prefix | The 32 ASCII bytes `CompositeAlgorithmSignatures2025` |
| Label | The 30 ASCII bytes `COMPSIG-MLDSA65-Ed25519-SHA512` |
| Pre-hash PH | SHA-512 |
| Components | ML-DSA-65 of FIPS 204, and Ed25519 of RFC 8032 |

We use the RFC's key, signature and message encodings. We use none of its X.509 wrapping. The OID is never written into any byte we produce. The name `mldsa65-ed25519` is the only identifier on the wire.

## Sizes

| Item | Bytes | Layout |
| --- | --- | --- |
| Seed (private key) | 64 | ML-DSA seed (32), then Ed25519 seed (32) |
| Public key | 1984 | ML-DSA-65 public key (1952), then Ed25519 public key (32) |
| Signature | 3373 | ML-DSA signature (3309), then Ed25519 signature (64) |
| Digest | 64 | SHA-512 of the message |

FromSeed makes the ML-DSA key by FIPS 204 ML-DSA.KeyGen_internal from the first 32 bytes, and the Ed25519 key by RFC 8032 section 5.1.5 from the last 32. A seed is never used for anything else.

## Signing

The signed bytes are the message representative M'. The context is a byte string of at most 255 bytes.

```text
M' = Prefix || Label || len(ctx) || ctx || SHA-512(message)
```

- len(ctx) is one unsigned byte.
- M' is 127 plus len(ctx) bytes long.
- The ML-DSA half is ML-DSA.Sign of FIPS 204 Algorithm 2, parameter set ML-DSA-65, over M', with its own context set to the Label. It is the pure mode, never HashML-DSA.
- The Ed25519 half is pure Ed25519 of RFC 8032 over M', with no context.
- The signature is the ML-DSA half followed by the Ed25519 half.
- The ML-DSA half may be hedged or deterministic. Both verify. Production signers use the hedged form. The Ed25519 half is always deterministic.

A Signer signs a digest. SignDigest(context, digest) builds M' from the 64-byte digest and signs it, so the key process never sees a message.

```go
type Signer interface {
    Public() PublicKey
    SignDigest(context string, digest [64]byte) ([]byte, error)
}

func FromSeed(seed []byte) (Signer, error)
func Sign(s Signer, context string, message []byte) ([]byte, error)
func Verify(key PublicKey, context string, message, signature []byte) error
func Seal(s Signer, context string, message []byte) ([]byte, error)
func Open(keys func(id string) (PublicKey, bool), context string, message, envelope []byte) (PublicKey, error)
func ParsePublicKey(b []byte) (PublicKey, error)
func (k PublicKey) Bytes() []byte
func (k PublicKey) ID() string
func (k PublicKey) MarshalText() ([]byte, error)
func (k *PublicKey) UnmarshalText(text []byte) error
```

Sign is SignDigest of the SHA-512 of the message. Seal is Sign, then the envelope below, made with the signer's own key id.

## Verifying

Verify returns nil only when both halves verify over the same M'. There is no setting, option or code path that accepts one half alone.

- The ML-DSA half is checked by FIPS 204 ML-DSA.Verify with the Label as its context.
- The Ed25519 half is checked by RFC 8032 section 5.1.7, and S must be below the group order L. A signature whose S is S + L is refused. Go's crypto/ed25519.Verify behaves so.
- Nothing the sender writes selects the algorithm. A key has one algorithm, fixed by its key id.

## Contexts

Sign, Verify, Seal and Open take any context of 0 to 255 bytes, so the RFC's own vectors run through them. Rattlery uses only these six, each as an exported constant. A signature made under one fails under any other.

| Context | Used by | Over |
| --- | --- | --- |
| `rattlery.dev/statement/v1` | Publisher, account, operator, release and job keys | A statement |
| `rattlery.dev/checkpoint/v1` | Hub key | A log checkpoint |
| `rattlery.dev/index/v1` | Hub key | An index note |
| `rattlery.dev/cosign/v1` | The witness key | A cosignature |
| `rattlery.dev/tuf/v1` | Root keys, hub key | TUF metadata |
| `rattlery.dev/queue/v1` | Transport key, hub key | A message in the queue bucket |

The constants are the contexts' only definition. A test in core fails if a context string outside this table is passed to a signing function anywhere in the repo.

## Key id

The key id is 64 lowercase hex digits: the SHA-256 of the bytes `mldsa65-ed25519`, a newline (0x0a) and the 1984 bytes of the public key. It has no prefix. ID() returns it.

## Envelope

An envelope is a signature beside the key that made it. It is exactly these bytes, with nothing before, between or after:

```text
{"format":1,"key":"<id>","sig":"<signature>"}
```

- `<id>` is the key id, 64 characters of 0-9 and a-f.
- `<signature>` is the 3373 signature bytes in standard base64 (RFC 4648 section 4) with padding. That is 4500 characters, ending in `==`. The unused bits of the last data character must be zero. No other alphabet, no line breaks, no spaces.
- The whole envelope is 4594 bytes. It is also canonical JSON, so a reader needs no JSON parser and refuses anything that is not these bytes.
- A format number other than 1 is not an envelope of this contract. It gets its own contract, and Open refuses it.

The same two field grammars (the key id and the signature text) apply wherever another format carries `key` and `sig` beside its own fields, such as the statement wrapper. That format's contract names its extra fields. To check one, rebuild the bare envelope from its `key` and `sig` and call Open.

Open checks in this order and stops at the first failure:

1. The context is at most 255 bytes.
2. The envelope is exactly the form above.
3. The lookup finds the key id. The lookup is called once, and only now.
4. The key found has that id. Open makes this hash check itself and does not leave it to the lookup.
5. Verify passes over the message.

Open returns the key it verified with.

## Where the public key travels

A key id is not a key. The public key always travels as its 1984 bytes, in one of these ways:

- In JSON, as the string field `pub` (or `key` inside a trust file): standard base64 with padding, 2648 characters, unused bits zero. MarshalText and UnmarshalText are this form, and UnmarshalText refuses any other with `bad_public_key`.
- At `key/<key id>` on the hub, as the 1984 raw bytes. A reader checks it by computing the id from the body and comparing.
- In the trust files, for the hub, witness, operator, release and root keys.

A statement carries `pub` exactly when it brings a key into the log that the signer has not met:

| Statement | The key in `pub` |
| --- | --- |
| A claim of an owner | The first account key |
| A key added | The new key |
| A recovery | The new account key |
| A publisher bound by key | The publisher key |
| A job key (the re-check claim and result) | The job key |

The statement contract (log.md) names each kind and field. Two rules are fixed here. The key id of `pub` must equal the id of the key the statement is about, and a reader refuses a statement where it does not. A statement about a key that is already in the log carries no `pub`, and a reader looks the key up by its id.

## Errors

The error list is closed. Each error is a value whose message is exactly its code, so callers match with errors.Is and tests match the text.

| Code | Raised by |
| --- | --- |
| `bad_context` | A context over 255 bytes: Sign, Seal, Verify, Open and SignDigest |
| `bad_seed` | FromSeed with a seed that is not 64 bytes |
| `bad_public_key` | ParsePublicKey and UnmarshalText with a key that is not exactly 1984 bytes or not canonical base64 |
| `bad_signature` | Verify with a signature that is not 3373 bytes |
| `bad_envelope` | Open, for any envelope that is not exactly the form above, a format other than 1 included |
| `unknown_key` | Open, when the lookup has no key for the id |
| `key_mismatch` | Open, when the key found does not have that id |
| `invalid_signature` | Verify and Open, when either half fails. The error does not say which |

Verify checks, in order: the context, the signature length, then both halves. The public key is checked when it is made, so Verify has no key error. Nothing else is refused. A seed of any 64 bytes is a key, and a key whose Ed25519 half is not a point simply never verifies.

Every other failure (a failing random source, a failing key process) is returned as it is, and never as one of these codes.

## Vectors

The files are in `testdata/hybrid/`. Each names its source in its `source` field. All binary values are standard base64 unless a field says hex.

| File | Holds |
| --- | --- |
| `rfc10073.json` | The RFC's own test case for this algorithm, copied from Appendix E: the message, the context, the key, the seed and two signatures. A verifier must accept `s` with the empty context and `sWithContext` with the given context, and refuse each under the other. A signer made from `sk` must give `pk` and a signature that verifies. The RFC's ML-DSA signatures are hedged, so only the last 64 bytes (Ed25519) are reproducible |
| `envelope.json` | Two test keys with their ids, and cases for every context, a second key, an empty message, all 256 byte values, an empty context and a 255-byte context. Each case has the digest, M' as hex, the signature and the envelope. Every case must verify and open. A signer made from the seed must give the same Ed25519 half, the same public key and the same id |
| `refuse.json` | Inputs that must fail, each with its operation and code |

The cases in `envelope.json` come from a reference run that is not part of this repo. It used the Go standard library only: crypto/mldsa (present since Go 1.26, so no other library was needed) and crypto/ed25519, composed as above, with ML-DSA signed deterministically so the files are stable. The same run verified both signatures of the RFC case and reproduced their Ed25519 halves. A builder that gets the same M' and the same Ed25519 half, and verifies every signature, has the same construction.

Operations in `refuse.json`:

| Op | Calls | Fields |
| --- | --- | --- |
| `from_seed` | FromSeed | `seed` (hex) |
| `parse_public_key` | ParsePublicKey | `public_key` |
| `sign` | Sign with FromSeed(seed) | `seed` (hex), `context`, `message` |
| `verify` | Verify | `public_key`, `context`, `message`, `signature` |
| `open` | Open with a lookup from `keys` (id to public key) | `keys`, `context`, `message`, `envelope` (text, not base64) |

The refused inputs include the wrong context, the wrong key, a changed message, either half zeroed, bit flips in each half, the halves swapped, an Ed25519 S plus L, an ML-DSA half made without the Label, an Ed25519 half made over the digest or over the message instead of M', halves taken from another key, the RFC's signature under our key, signature lengths around 3373, seed and public key lengths, and a 256-byte context. About forty more are envelopes that break the form in one place: whitespace, order, an extra or missing field, format 0, 01, 2, "1" and 1.0, an upper-case, short, long, escaped or prefixed key id, base64 without padding, with the wrong padding, with non-zero trailing bits, with the URL alphabet or with a line break. The rest are an unknown key, a lookup that returns another key, and a signature by a key other than the one named.

## Fuzzing

Open and UnmarshalText each have a fuzz target. Its seeds are the cases of `refuse.json` and `envelope.json`. The properties: it never panics, and whatever Open accepts is byte for byte what Seal makes.

## Decided here

The architecture left these open. Each is pinned above.

- The key id has no `sha256:` prefix, since it is not a hash of a file.
- The envelope is a fixed byte form and not parsed JSON, so there is one reading of it.
- The private key is the 64-byte seed pair, as the RFC's own vector shows (`sk`).
- The API takes any context up to 255 bytes. The six are constants and a test keeps code to them.
- The ML-DSA half is hedged in production and deterministic only in the vectors.
- There are eight error codes, and `invalid_signature` does not say which half failed.
