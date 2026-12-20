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

We use the RFC's key, signature and message encodings. We use none of its X.509 wrapping. The OID is never written into any byte we produce. The name `mldsa65-ed25519` is our one name for the algorithm. It appears in exactly these places: the key id input below, the TUF key object (`keytype` is the name, `scheme` is `mldsa65-ed25519-sha512` and the key is in `keyval.public`), and the two signed-note type names `rattlery.dev/mldsa65-ed25519/v1` and `rattlery.dev/cosignature-mldsa65-ed25519/v1`. The envelope carries no algorithm name. In each of those places the key is the 1984 bytes in the base64 form below, and the formats that carry them name them in their own contracts.

## Sizes

| Item | Bytes | Layout |
| --- | --- | --- |
| Seed (private key) | 64 | ML-DSA seed (32), then Ed25519 seed (32) |
| Public key | 1984 | ML-DSA-65 public key (1952), then Ed25519 public key (32) |
| Signature | 3373 | ML-DSA signature (3309), then Ed25519 signature (64) |
| Digest | 64 | SHA-512 of the message |

FromSeed makes the ML-DSA key by FIPS 204 ML-DSA.KeyGen_internal from the first 32 bytes, and the Ed25519 key by RFC 8032 section 5.1.5 from the last 32. A seed is never used for anything else. FromSeed takes any 64 bytes, all zeros and equal halves included, since the vectors hold both. A seed gives a key that ParsePublicKey accepts, except with a chance of about 2^-250, which is ignored.

Generate makes a key. It reads 32 bytes for each half, 64 in all, from the operating system's secure random source (`crypto/rand.Reader`), the ML-DSA half first, and returns the seed and the Signer. A failing source is returned as it is. The key file of `rtly key new` stores this seed, and nothing else.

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

func Generate() (seed []byte, s Signer, err error)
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
- The Ed25519 half is checked by RFC 8032 section 5.1.7 with the strict rules below, and the same rules in every implementation. Plain RFC 8032 lets verifiers differ, so they are pinned here.
- Nothing the sender writes selects the algorithm. A key has one algorithm, fixed by its key id.

### The strict Ed25519 check

A signature is 32 bytes R, then 32 bytes S, little-endian. The half verifies only when all of these hold:

1. S is below the group order L. S + L is refused.
2. The public key A and R are canonical encodings: the y value is below p = 2^255 - 19, and an encoding with y of 1 or p - 1 has its sign bit clear (a sign bit on x = 0 is refused).
3. A and R are not of small order. The eight small-order points are exactly these 32-byte encodings, in hex:

    ```text
    0100000000000000000000000000000000000000000000000000000000000000
    ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000080
    26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
    26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85
    c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
    c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa
    ```

4. A is a point of the curve. R that is not a point fails the equation below.
5. The equation is cofactorless: [S]B = R + [k]A with k = SHA-512(R || A || M') mod L, and the point [S]B - [k]A, encoded, equals the 32 bytes of R. There is no multiplication by 8.

A cofactored verifier accepts signatures that this check refuses. A check that skips rules 2 and 3 accepts a key that anyone can forge for.

ParsePublicKey applies rules 2, 3 and 4 to the Ed25519 half of a key, so a key that fails them is never made. It also refuses a key whose ML-DSA half has `t1` all zero (bytes 32 to 1951), since such a key accepts a forgery from anyone. The zero value of PublicKey is not a key: Verify on it returns `invalid_signature`, Bytes returns nothing and ID returns the empty string. So one key has one encoding and one key id.

Implementer note for Go. `crypto/ed25519.Verify` already applies rules 1 and 5 and refuses a non-canonical R. It accepts a non-canonical A, a small-order A and a small-order R. So the code checks rules 2 and 3 itself before it calls Verify, and rule 4 for A when the key is parsed (`math/big` is enough: x squared is (y squared - 1) over (d y squared + 1), and it must be a square mod p). Another language's code is checked the same way against the vectors.

## Contexts

Sign, Verify, Seal and Open take any context of 0 to 255 bytes, so the RFC's own vectors run through them. A context is bytes. The vectors are JSON text, so they hold only contexts that are valid UTF-8, and a Go test of the code covers the rest. Rattlery uses only these six, each as an exported constant. A signature made under one fails under any other. This table is the one home of the strings. The architecture and every other contract point here and do not list them again.

| Context | Used by | Over |
| --- | --- | --- |
| `rattlery.dev/statement/v1` | Publisher, account, operator, release and job keys | A statement |
| `rattlery.dev/checkpoint/v1` | Hub key | A log checkpoint |
| `rattlery.dev/index/v1` | Hub key | An index note |
| `rattlery.dev/cosign/v1` | The witness key | A cosignature |
| `rattlery.dev/tuf/v1` | Root keys, hub key | TUF metadata |
| `rattlery.dev/queue/v1` | Transport key, hub key | A message in the queue bucket |

The constants are the contexts' only definition in code. A test in core fails if a context string outside this table is passed to a signing function anywhere in the repo.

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

The same two field grammars (the key id and the signature text) apply wherever another format carries `key` and `sig` beside its own fields, such as the statement wrapper. That format's contract names its extra fields. To check one, rebuild the bare envelope from its `key` and `sig` and call Open. The wrapper's own `format` number belongs to that format. The rebuilt envelope always has the literal `"format":1` of this contract, so the two numbers do not depend on each other.

The base64 rule is this file's and covers every base64 field of every format: standard alphabet, padding, unused bits zero, nothing else. `canon.md` defines JSON text and has no base64 rule of its own.

Open checks in this order and stops at the first failure:

1. The context is at most 255 bytes.
2. The envelope is exactly the form above.
3. The lookup finds the key id. The lookup is called once, and only now.
4. The key found has that id. Open makes this hash check itself and does not leave it to the lookup.
5. Verify passes over the message.

Open returns the key it verified with.

## Where the public key travels

A key id is not a key. The public key always travels as its 1984 bytes, in one of these ways:

- In JSON, as the string field `pub` (or `key` inside a trust file, or `keyval.public` in a TUF key object): standard base64 with padding, 2648 characters, unused bits zero. MarshalText and UnmarshalText are this form, and UnmarshalText refuses any other, and any key ParsePublicKey refuses, with `bad_public_key`.
- At `key/<key id>` on the hub, as the 1984 raw bytes. A reader checks it by computing the id from the body and comparing.
- In the trust files, for the hub, witness, operator, release and root keys.

A statement carries `pub` exactly when its entry makes a key known to the log for the first time. The key id of `pub` is then compared with this field, and a reader refuses the statement when they differ:

| Statement | The key in `pub` | Compared with |
| --- | --- | --- |
| `owner` (a claim) | The first account key | The `key` field of the entry |
| `key` with `add` or `recover` | The new key | The `key` field of the entry |
| `bind` with `add`, publisher `key:<key id>` | The publisher key | The key id inside `publisher` |
| `recheck` (the job key's own claim and result) | The job key | The wrapper's `key`, since the job key signs it |

A statement about a key that is already in the log carries no `pub`, and a reader looks the key up by its id. The log contract (log.md) lists the kinds and fields. The comparison only ties the bytes to the id. It says nothing about who holds the key.

## Errors

The error list is closed. Each error is a value whose message is exactly its code, so callers match with errors.Is and tests match the text.

| Code | Raised by |
| --- | --- |
| `bad_context` | A context over 255 bytes: Sign, Seal, Verify, Open and SignDigest |
| `bad_seed` | FromSeed and sign with a seed that is not 64 bytes |
| `bad_public_key` | ParsePublicKey and UnmarshalText with a key that is not exactly 1984 bytes, not canonical base64 (UnmarshalText), or refused by the rules under the strict Ed25519 check |
| `bad_signature` | Verify with a signature that is not 3373 bytes |
| `bad_envelope` | Open, for any envelope that is not exactly the form above, a format other than 1 included |
| `unknown_key` | Open, when the lookup has no key for the id |
| `key_mismatch` | Open, when the key found does not have that id |
| `invalid_signature` | Verify and Open, when either half fails. The error does not say which |

Verify checks, in order: the context, the signature length, then both halves. The public key is checked when it is made, so Verify has no key error. Nothing else is refused. A seed of any 64 bytes is a key.

Every other failure (a failing random source, a failing key process) is returned as it is, and never as one of these codes.

## Vectors

The files are in `testdata/hybrid/`. Each names its source in its `source` field. All binary values are standard base64 unless a field says hex.

| File | Holds |
| --- | --- |
| `rfc10073.json` | The RFC's own test case for this algorithm, copied from Appendix E: the message, the context, the key, the seed and two signatures. A verifier must accept `s` with the empty context and `sWithContext` with the given context, and refuse each under the other. A signer made from `sk` must give `pk` and a signature that verifies. The RFC's ML-DSA signatures are hedged, so only the last 64 bytes (Ed25519) are reproducible |
| `envelope.json` | Four test keys with their ids, and cases for every context, a second key, a key from an all-zero seed, a key from a seed with equal halves, an empty message, all 256 byte values, an empty context and a 255-byte context. Each case has the digest, M' as hex, the signature and the envelope. Every case must verify and open. A signer made from the seed must give the same Ed25519 half, the same public key and the same id |
| `ed25519.json` | Crafted Ed25519 cases for the strict check: honest, S + L, small-order and non-canonical A and R, an R with a torsion part, and a key with a torsion part under every value of k mod 8. Each has hex `key`, `message`, `signature` and the answer `valid`. They were also checked by a second, independent implementation |
| `refuse.json` | Inputs that must fail, each with its operation and code |

The cases in `envelope.json` come from a reference run that is not part of this repo. It used the Go standard library only: crypto/mldsa (new in Go 1.27, so the module needs go 1.27 and no other library) and crypto/ed25519, composed as above, with ML-DSA signed deterministically so the files are stable. The same run verified both signatures of the RFC case and reproduced their Ed25519 halves. A builder that gets the same M' and the same Ed25519 half, and verifies every signature, has the same construction.

Operations in `refuse.json`:

| Op | Calls | Fields |
| --- | --- | --- |
| `from_seed` | FromSeed | `seed` (hex) |
| `parse_public_key` | ParsePublicKey | `public_key` (base64 of the bytes) |
| `sign` | Sign with FromSeed(seed) | `seed` (hex), `context`, `message` |
| `verify` | Verify | `public_key`, `context`, `message`, `signature` |
| `open` | Open with a lookup from `keys` (id to public key) | `keys`, `context`, `message`, `envelope` (text, not base64) |
| `unmarshal_text` | UnmarshalText | `text` (the text as given, not base64 of it) |

The refused inputs include the wrong context, the wrong key, a changed message, either half zeroed, bit flips in each half, the halves swapped, an Ed25519 S plus L, an ML-DSA half made without the Label, an Ed25519 half made over the digest or over the message instead of M', halves taken from another key, the RFC's signature under our key, signature lengths around 3373, seed and public key lengths, and a 256-byte context. Then these groups:

- An Ed25519 half whose R is the identity, a non-canonical identity or an order-8 point, with a valid ML-DSA half.
- ML-DSA hint encodings made malleable one way at a time: two hint indices swapped, an index repeated, a non-zero byte in an unused slot, and a last count above 55.
- Public keys with each of the eight small-order Ed25519 halves, with non-canonical aliases of the identity and of minus one, with y equal to p, with all bits set, with a half that is not a point, and with `t1` all zero.
- Key text for UnmarshalText that breaks the form in one place: empty, no padding, one or three padding characters, non-zero trailing bits, a line break, a leading space, a trailing newline, quotes, the URL alphabet, hex, one byte short or long, and a small-order Ed25519 half.
- Envelopes that break the form in one place each: whitespace, order, an extra or missing field, format 0, 01, 2, "1" and 1.0, an upper-case, short, long, escaped or prefixed key id, base64 without padding, with the wrong padding, with non-zero trailing bits, with the URL alphabet or with a line break.
- Order of checks: a 256-byte context beside a bad signature length or a bad envelope gives `bad_context`, a bad envelope beside an unknown key gives `bad_envelope`, a wrong signature length beside a wrong key gives `bad_signature`, and a lookup that returns another key's bytes gives `key_mismatch` and not `invalid_signature`.
- An unknown key, and a signature by a key other than the one named.

## Tests that vectors cannot hold

Open and UnmarshalText each have a fuzz target. Its seeds are the cases of `refuse.json` and `envelope.json`. The properties hold under hedged signing, where two Seals of one message differ:

- It never panics.
- Open accepts every envelope that Seal makes.
- Open refuses every envelope that differs from a Seal output in one byte, and refuses the same message with one byte changed.

Three more tests are plain Go tests, since a vector cannot say them. The lookup given to Open is called once, and only after the envelope form is accepted. The zero PublicKey never verifies. A context that is not valid UTF-8 signs and verifies like any other bytes.

## Decided here

The architecture left these open. Each is pinned above.

- The key id has no `sha256:` prefix, since it is not a hash of a file.
- The envelope is a fixed byte form and not parsed JSON, so there is one reading of it.
- The private key is the 64-byte seed pair, as the RFC's own vector shows (`sk`).
- The API takes any context up to 255 bytes. The six are constants and a test keeps code to them.
- The ML-DSA half is hedged in production and deterministic only in the vectors.
- There are eight error codes, and `invalid_signature` does not say which half failed.
- The Ed25519 half is checked strictly and in one way, and a key that fails the checks is never made, so one key has one id.
- Generate and the key file's content are pinned: 64 bytes from the operating system's random source, the seed.
- The base64 rule here covers every base64 field of every format.
