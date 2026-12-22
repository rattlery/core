# Hybrid signature, format 1

The contract for `core/hybrid`. A builder reads this file, the vectors in `testdata/hybrid/` and the Base64 section of `canon.md`, and nothing else. Where the Go signatures here differ by a word from any other document, this file wins. The behaviour is fixed.

## Source

The algorithm is the composite ML-DSA of RFC 10073, "Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure", Standards Track, November 2026. Read it at <https://www.rfc-editor.org/rfc/rfc10073.txt>, sections 2.2, 3.2, 3.3, 4 and 6, and Appendix E.

| Item | Value |
| --- | --- |
| Algorithm | id-MLDSA65-Ed25519-SHA512 |
| OID | 1.3.6.1.5.5.7.6.48 |
| Our name | `mldsa65-ed25519` |
| Prefix | The 32 ASCII bytes `CompositeAlgorithmSignatures2025` |
| Label | The 30 ASCII bytes `COMPSIG-MLDSA65-Ed25519-SHA512` |
| Pre-hash PH | SHA-512 |
| Components | ML-DSA-65 of FIPS 204, and Ed25519 of RFC 8032 |

We use the RFC's key, signature and message encodings. We use none of its X.509 wrapping. The OID is never written into any byte we produce. The name `mldsa65-ed25519` is our one name for the algorithm. It appears in exactly these places: the key id input below, the key file line, the TUF key object (`keytype` is the name, `scheme` is `mldsa65-ed25519-sha512` and the key is in `keyval.public`), the `algorithm` field of `inventory.json`, and the two signed-note type names `rattlery.dev/mldsa65-ed25519/v1` and `rattlery.dev/cosignature-mldsa65-ed25519/v1`. The envelope carries no algorithm name. The public key is the 1984 bytes. It is base64 in JSON (`pub`, `key`, `keyval.public`), and raw in the key id input and in the note's 4-byte key hash. The text form of a key inside a signed note is named by log.md.

## Sizes

| Item | Bytes | Layout |
| --- | --- | --- |
| Seed (private key) | 64 | ML-DSA seed (32), then Ed25519 seed (32) |
| Public key | 1984 | ML-DSA-65 public key (1952), then Ed25519 public key (32) |
| Signature | 3373 | ML-DSA signature (3309), then Ed25519 signature (64) |
| Digest | 64 | SHA-512 of the message |

FromSeed makes the ML-DSA key by FIPS 204 ML-DSA.KeyGen_internal from the first 32 bytes, and the Ed25519 key by RFC 8032 section 5.1.5 from the last 32. A seed is never used for anything else. FromSeed takes any 64 bytes, all zeros and equal halves included, since the vectors hold both. A seed gives a key that ParsePublicKey accepts, except with a chance of about 2^-250, which is ignored.

FromSeed returns its Signer even when ParsePublicKey would refuse the key it makes (the chance is the 2^-250 above).

Generate makes one `io.ReadFull` of exactly 64 bytes from `crypto/rand.Reader`, the first 32 for the ML-DSA half, then calls FromSeed on them, and returns the seed and the Signer. A short or failing read is returned as it is, with no seed and no Signer. The code has an internal `generate(r io.Reader)` that Generate calls with `crypto/rand.Reader`, and a test drives it with a fixed reader.

### Key file

The key file of `rtly key new` holds the seed as an age file, and the age plaintext is exactly one line:

```text
rattlery-key 1 mldsa65-ed25519 <seed>
```

The words are separated by one space each. `1` is the format number of the key file. `<seed>` is the 64 seed bytes as base64 (the Base64 section of `canon.md`, 88 characters ending in `==`). The line ends with one line feed (0x0a) and nothing follows it. `FormatKeyFile(seed []byte) ([]byte, error)` writes it, and `ParseKeyFile(text []byte) (Signer, error)` reads it through FromSeed. Any other text is `bad_key_file`, a wrong seed length inside valid base64 included. A new algorithm gets a new name and a new number. The passphrase encryption belongs to the keyfile contract and is not specified here. `keyfile.json` holds the plaintext of the four test keys.

## Signing

The signed bytes are the message representative M'. The context is a byte string of at most 255 bytes, the label bytes. The Go API takes a Context, which is one of the eight contexts below and maps to its label bytes.

```text
M' = Prefix || Label || len(ctx) || ctx || SHA-512(message)
```

- len(ctx) is one unsigned byte.
- M' is 127 plus len(ctx) bytes long.
- The ML-DSA half is ML-DSA.Sign of FIPS 204 Algorithm 2, parameter set ML-DSA-65, over M', with its own context set to the Label. It is the pure mode, never HashML-DSA.
- The Ed25519 half is pure Ed25519 of RFC 8032 over M', with no context.
- The signature is the ML-DSA half followed by the Ed25519 half.
- The ML-DSA half may be hedged or deterministic. Both verify. Production signers use the hedged form. The Ed25519 half is always deterministic.

A Signer signs a digest. SignDigest(context, digest) builds M' from the label bytes of the Context and the 64-byte digest and signs it, so a signing service behind a Signer never sees a message. A Signer implemented outside this package must itself refuse a Context other than the eight with `bad_context`, since Sign cannot check that for it after the call. Sign checks the Context before it calls the Signer, so a Signer called by Sign never sees a value outside the eight.

```go
type Signer interface {
    Public() PublicKey
    SignDigest(context Context, digest [64]byte) ([]byte, error)
}

func Generate() (seed []byte, s Signer, err error)
func FromSeed(seed []byte) (Signer, error)
func FormatKeyFile(seed []byte) ([]byte, error)
func ParseKeyFile(text []byte) (Signer, error)
func Sign(s Signer, context Context, message []byte) ([]byte, error)
func Verify(key PublicKey, context Context, message, signature []byte) error
func Seal(s Signer, context Context, message []byte) ([]byte, error)
func Open(keys func(id string) (PublicKey, bool), context Context, message, envelope []byte) (PublicKey, error)
func ParsePublicKey(b []byte) (PublicKey, error)
func (k PublicKey) Bytes() []byte
func (k PublicKey) ID() string
func (k PublicKey) MarshalText() ([]byte, error)
func (k *PublicKey) UnmarshalText(text []byte) error
```

Sign is SignDigest of the SHA-512 of the message. Sign first checks the context, so a value other than the eight is `bad_context` and the Signer is never called. Then it checks that the Signer's output is 3373 bytes and that Verify accepts it under Public() with the same context and message. A Signer that fails either check gives `bad_signer`, and the output is never returned. Both checks happen before Sign returns. Seal is Sign, then the envelope below, made with the signer's own key id.

## Verifying

Verify returns nil only when both halves verify over the same M'. There is no setting, option or code path that accepts one half alone.

- The ML-DSA half is checked by FIPS 204 ML-DSA.Verify with the Label as its context.
- The Ed25519 half is checked by RFC 8032 section 5.1.7 with the strict rules below, and the same rules in every implementation. Plain RFC 8032 lets verifiers differ, so they are pinned here.
- Nothing the sender writes selects the algorithm. A key has one algorithm, fixed by its key id.

### The strict Ed25519 check

A signature is 32 bytes R, then 32 bytes S, little-endian. The function `verifyEd25519(key, message, signature)` takes 32 bytes, any message and 64 bytes and returns a bool. It owns rules 1 to 6, and `ed25519.json` drives it. Verify checks the Ed25519 half with the same code minus rules 2, 3, 4 and 6 for A, since a PublicKey exists only after ParsePublicKey applied them. The half verifies only when all of these hold:

1. S is below the group order L. S + L is refused.
2. The public key A and R are canonical encodings (the code reads the 32 bytes as a little-endian number with the top bit as the sign of x): the y value is below p = 2^255 - 19, and an encoding with y of 1 or p - 1 has its sign bit clear (a sign bit on x = 0 is refused).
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
6. A has no torsion component: [L]A is the identity.

Rules 2 and 3 apply to R as well as to A. A cofactored verifier accepts signatures that this check refuses. A check that skips rules 2 and 3 accepts a key that anyone can forge for. A key that is its own point plus a torsion point passes rule 3 and is refused only by rule 6.

`ed25519.json` has at least one vector that only one rule refuses, so that turning off any one rule changes an answer: S plus L (rule 1), an alias of the identity as A, written with y = p + 1 and with the sign bit set (rule 2 for A), the identity as A with an honest R (rule 3 for A), the identity as R with an honest key (rule 3 for R), A with a torsion part where k is a multiple of 8 (rule 6), and an R with a torsion part, which a cofactored check accepts (rule 5). Two rules have no such vector, and the reason is the contract's own. Rule 2 for R is implied by rule 5, since the encoded point is compared with the bytes of R, so a non-canonical R can never pass. Rule 4 for A cannot be built, since a signature under a point that is not on the curve cannot be made, and rule 4 for R fails the equation. The torsion vectors that rule 3 and rule 6 both refuse are in the file as well.

ParsePublicKey applies rules 2, 3, 4 and 6 to the Ed25519 half of a key (rule 6 needs one scalar multiplication by L), so a key that fails them is never made. It also refuses a key whose ML-DSA half has `t1` all zero (bytes 32 to 1951), since such a key accepts a forgery from anyone. The zero value of PublicKey is not a key: Verify on it returns `invalid_signature`, Bytes returns nothing, ID returns the empty string and MarshalText returns `bad_public_key` and no text. So one key has one encoding and one key id. No honest key is refused: a key made from a seed is in the prime-order subgroup, and an ML-DSA key has `t1` all zero with a chance of 2^-15360.

Implementer note for Go. `crypto/ed25519.Verify` already applies rules 1 and 5 and refuses a non-canonical R. It accepts a non-canonical A, a small-order A and a small-order R. So the code checks rules 2 and 3 itself before it calls Verify: for R on every call, and for A, with rules 4 and 6, when the key is parsed. Verify repeats none of the rules for A. `verifyEd25519` checks them itself too, so that `ed25519.json` drives it whole, and it shares every other step with Verify (`math/big` is enough: x squared is (y squared - 1) over (d y squared + 1), and it must be a square mod p). Another language's code is checked the same way against the vectors.

## Contexts

Rattlery uses only these eight contexts. A signature made under one fails under any other. This table is the one home of the strings. Every other contract points here and do not list them again.

| Context | Used by | Over |
| --- | --- | --- |
| `rattlery.dev/statement/v1` | Publisher, account, operator, release and job keys | A statement |
| `rattlery.dev/checkpoint/v1` | Server key | A log checkpoint |
| `rattlery.dev/cosignature/v1` | The witness key | A cosignature |
| `rattlery.dev/tuf/v1` | Root keys, server key | TUF metadata. For the server key, a role file that the signing service builds itself from fixed fields, never a digest handed to it |
| `rattlery.dev/queue-request/v1` | The transport key | A request in the queue |
| `rattlery.dev/queue-answer/v1` | The server key | An answer in the queue |
| `rattlery.dev/root/v1` | Root keys | The root file |
| `rattlery.dev/release/v1` | Root keys | The statement of a release, in [release.md](release.md) |

In Go the constants are `ContextStatement`, `ContextCheckpoint`, `ContextCosignature`, `ContextTUF`, `ContextQueueRequest`, `ContextQueueAnswer`, `ContextRoot` and `ContextRelease`, in the order of the table. They are the contexts' only definition in code.

```go
type Context uint8

const (
    ContextStatement Context = iota + 1
    ContextCheckpoint
    ContextCosignature
    ContextTUF
    ContextQueueRequest
    ContextQueueAnswer
    ContextRoot
    ContextRelease
)

func (c Context) String() string
```

The zero value is no context. String gives the string of the table for the eight, and the empty string for any other value. The numbers are not stable and never reach a wire or a file, and the eight only ever grow by appending to the table. Only the string does.

Sign, Seal, Verify, Open and SignDigest take a Context. Each public function checks it first, and a value other than the eight gives `bad_context`. The type keeps every caller to the eight, or to `bad_context` at run time, in every package and every repo, so no scan of the repo is needed.

The label twins are unexported, take the label bytes, and are the one home of the check order. A twin refuses a label over 255 bytes with `bad_context`, and accepts any label of 255 bytes or fewer, the empty one included.

```go
func (k *seedKey) signLabel(label, message []byte) ([]byte, error)
func verifyLabel(key PublicKey, label, message, signature []byte) error
func openLabel(keys func(string) (PublicKey, bool), label, message, envelope []byte) (PublicKey, error)
```

`*seedKey` is the unexported type that FromSeed returns. Each public function checks the Context, then makes exactly one call of its twin with the bytes of `c.String()`. Sign, Seal and SignDigest of a `*seedKey` use signLabel. Sign and Seal on any other Signer call its SignDigest, then check the output with verifyLabel.

A context that a wire or a file carries is the string of the table. Reading it back is a lookup in the table that refuses anything else. This contract names no such place, so it defines no function for it. The contract that needs one adds it.

## Key id

The key id is 64 lowercase hex digits: the SHA-256 of the bytes `mldsa65-ed25519`, a newline (0x0a) and the 1984 bytes of the public key. It has no prefix. ID() returns it.

## Envelope

An envelope is a signature beside the key that made it. It is exactly these bytes, with nothing before, between or after:

```text
{"format":1,"key":"<id>","sig":"<signature>"}
```

- `<id>` is the key id, 64 characters of 0-9 and a-f.
- `<signature>` is the 3373 signature bytes as base64 of `canon.md`. That is 4500 characters, ending in `==`.
- The whole envelope is 4594 bytes. It is also canonical JSON, so a reader needs no JSON parser and refuses anything that is not these bytes.
- A format number other than 1 is not an envelope of this contract. It gets its own contract, and Open refuses it.

The same two field grammars (the key id and the signature text) apply wherever another format carries `key` and `sig` beside its own fields, such as the statement wrapper. That format's contract names its extra fields. To check one, rebuild the bare envelope from its `key` and `sig` and call Open. A statement may also carry `also`, an array of one or two objects, each with `key` and `sig` in the two field grammars above, the key in the key id grammar. Each is checked by rebuilding a bare envelope over the same bytes. No byte of the envelope changes. Each `also` signature is over the same bytes and under the same context as the wrapper's own signature. The order, distinctness and maximum count of the entries, the rule that no `also` key equals the wrapper's key, and which statement kinds may carry `also` belong to the format's contract (log.md). The wrapper's own `format` number belongs to that format. The rebuilt envelope always has the literal `"format":1` of this contract, so the two numbers do not depend on each other.

Every base64 field follows the Base64 section of `canon.md`, which leaves the length to the caller. So the length is checked first (4500 characters for a signature, 2648 for a key, 88 for a seed), and then the text is decoded and must give exactly 3373, 1984 or 64 bytes. A text of the right length with one `=` is canonical base64 of one byte more, and is refused the same way. The code `BASE64`, or a wrong length, is `bad_envelope` in an envelope, `bad_public_key` in key text and `bad_key_file` in a key file.

Open checks in this order and stops at the first failure:

1. The context is one of the eight.
2. The envelope is exactly the form above.
3. The lookup finds the key id. The lookup is called once, and only now.
4. The key found has that id. Open makes this hash check itself and does not leave it to the lookup.
5. Verify passes over the message.

Open returns the key it verified with.

## Where the public key travels

A key id is not a key. The public key always travels as its 1984 bytes, in one of these ways:

- In JSON, as the string field `pub` (or `key` inside a trust file, or `keyval.public` in a TUF key object): base64 of `canon.md`, 2648 characters. MarshalText and UnmarshalText are this form, and UnmarshalText refuses any other, and any key ParsePublicKey refuses, with `bad_public_key`.
- At `key/<key id>` on the server, as the 1984 raw bytes. A reader checks it by computing the id from the body and comparing.
- In the trust files, for the server, witness, operator, release and root keys.

A key that is carried with `pub` is compared with a key id, and a reader refuses the statement when they differ. The format that carries `pub` says when. This file fixes only what `pub` is compared with:

| Where | The key in `pub` | Compared with |
| --- | --- | --- |
| `owner` (a claim) | The first account key | The `key` field of the entry |
| `key` with `add` or `recover` | The new key | The `key` field of the entry |
| `bind` with `add`, publisher `key:<key id>` | The publisher key | The key id inside `publisher` |
| `recheck` (the job key's own claim and result) | The job key | The wrapper's `key`, since the job key signs it |
| The job claim call, `POST /v1/jobs/claim` | The job key | The key id the service records for the job |

The reader runs ParsePublicKey on every `pub`, and on the body it reads from `key/<key id>` as well as comparing the id by hashing, so a weak key with a matching id is refused. The comparison only ties the bytes to the id. It says nothing about who holds the key.

## Errors

The error list is closed. Each error is a value whose message is exactly its code, so callers match with errors.Is and tests match the text.

| Code | Raised by |
| --- | --- |
| `bad_context` | Sign, Seal, Verify, Open and SignDigest: a Context other than the eight. The label twins: a label over 255 bytes. Never both in one call |
| `bad_seed` | FromSeed, FormatKeyFile and the vector op `sign`, with a seed that is not 64 bytes |
| `bad_public_key` | ParsePublicKey and UnmarshalText with a key that is not exactly 1984 bytes, not canonical base64 (UnmarshalText), or refused by the rules under the strict Ed25519 check. MarshalText on the zero key |
| `bad_signature` | Verify with a signature that is not 3373 bytes |
| `bad_envelope` | Open, for any envelope that is not exactly the form above, a format other than 1 included |
| `unknown_key` | Open, when the lookup has no key for the id |
| `key_mismatch` | Open, when the key found does not have that id |
| `invalid_signature` | Verify and Open, when either half fails. The error does not say which |
| `bad_signer` | Sign and Seal, when the Signer's output is not 3373 bytes or does not verify under its own Public(). No vector holds it, and a Go test does |
| `bad_key_file` | ParseKeyFile, for any text that is not the one line above |

In Go each code is an exported error value, `Err` and the code in Go case: `ErrBadContext`, `ErrBadSeed`, `ErrBadPublicKey`, `ErrBadSignature`, `ErrBadEnvelope`, `ErrUnknownKey`, `ErrKeyMismatch`, `ErrInvalidSignature`, `ErrBadSigner` and `ErrBadKeyFile`. A caller tests them with `errors.Is`.

Verify checks, in order: the context, the signature length, then both halves. The twin owns this order. The public key is checked when it is made, so Verify has no key error. Nothing else is refused. A seed of any 64 bytes is a key.

Every other failure (a failing random source, a failing signing service) is returned as it is, and never as one of these codes.

## Vectors

The files are in `testdata/hybrid/`. Each names its source in its `source` field. All binary values are standard base64 unless a field says hex.

| File | Drives | Holds |
| --- | --- | --- |
| `rfc10073.json` | `verifyLabel`, `signLabel`, FromSeed | The RFC's own test case for this algorithm, copied from Appendix E: the message, the context, the key, the seed and two signatures. A verifier must accept `s` with the empty context and `sWithContext` with the given context, and refuse each under the other. A signer made from `sk` must give `pk` and a signature that verifies. The RFC's ML-DSA signatures are hedged, so only the last 64 bytes (Ed25519) are reproducible |
| `envelope.json` | FromSeed, Verify, Open, and for the two rows with a context outside the eight, `signLabel`, `verifyLabel` and `openLabel` | Four test keys with their ids, and cases for every context, a second key, a key from an all-zero seed, a key from a seed with equal halves, an empty message, all 256 byte values, an empty context and a 255-byte context. Each case has the digest, M' as hex, the signature and the envelope. Every case must verify and open. A signer made from the seed must give the same Ed25519 half, the same public key and the same id |
| `ed25519.json` | `verifyEd25519` | Crafted Ed25519 cases for the strict check: honest, S + L, small-order and non-canonical A and R, an R with a torsion part, and a key with a torsion part under every value of k mod 8. Each has hex `key`, `message`, `signature` and the answer `valid`. They were also checked by a second, independent implementation |
| `keyfile.json` | FormatKeyFile, ParseKeyFile | The plaintext line of each of the four test keys, with its seed in hex. FormatKeyFile must give the text exactly, and ParseKeyFile must give a Signer with that seed |
| `refuse.json` | The call of each case's `op` | Inputs that must fail, each with its operation and code |

The cases in `envelope.json` come from a reference run that is not part of this repo. It used the Go standard library only: crypto/mldsa (new in Go 1.27, so the module needs go 1.27 and no other library) and crypto/ed25519, composed as above, with ML-DSA signed deterministically so the files are stable. The same run verified both signatures of the RFC case and reproduced their Ed25519 halves. A builder that gets the same M' and the same Ed25519 half, and verifies every signature, has the same construction.

One rule holds for every file and every op: a row whose context is one of the eight strings goes through the public function, and any other row goes through its label twin. The tests of the twins are in `hybrid/label_internal_test.go`, package `hybrid`. These rows go through the twins:

- `rfc10073.json`: both signatures, under the empty context and under the RFC's context.
- `envelope.json`: the cases `context-empty` and `context-255-bytes`.
- `refuse.json`: every row whose context is not one of the eight, which are `verify/context-empty`, `verify/rfc-signature`, `verify/context-256-bytes`, `sign/context-256-bytes`, `open/context-256-bytes`, `verify/context-256-bytes-and-bad-signature-length` and `open/context-256-bytes-and-bad-envelope`. The 256-byte context is `bad_context` in them, and the label functions check the length first.

Every other row has one of the eight as its context, or none, and goes through the public API: its context string is looked up in the table to get the Context. In `rfc10073.json` the signer made from `sk` is driven through `signLabel` as well. No vector file changes.

Operations in `refuse.json`:

| Op | Calls | Fields |
| --- | --- | --- |
| `from_seed` | FromSeed | `seed` (hex) |
| `parse_public_key` | ParsePublicKey | `public_key` (base64 of the bytes) |
| `sign` | Sign with FromSeed(seed), or `signLabel` of its key | `seed` (hex), `context`, `message` |
| `verify` | Verify, or `verifyLabel` | `public_key`, `context`, `message`, `signature` |
| `open` | Open, or `openLabel`, with a lookup from `keys` (id to public key) | `keys`, `context`, `message`, `envelope` (text, not base64) |
| `unmarshal_text` | UnmarshalText | `text` (the text as given, not base64 of it) |
| `parse_key_file` | ParseKeyFile | `text` (the text as given) |

The refused inputs include the wrong context, the wrong key, a changed message, either half zeroed, bit flips in each half, the halves swapped, an Ed25519 S plus L, an ML-DSA half made without the Label, an Ed25519 half made over the digest or over the message instead of M', halves taken from another key, the RFC's signature under our key, signature lengths around 3373, seed and public key lengths, and a 256-byte context. Then these groups:

- An Ed25519 half whose R is the identity, a non-canonical identity or an order-8 point, with a valid ML-DSA half.
- ML-DSA hint encodings made malleable one way at a time: two hint indices swapped, an index repeated, a non-zero byte in an unused slot, and a last count above 55.
- An Ed25519 half with a torsion part: the key's own point plus a point of order 2, 4 and 8, and two keys made so that a small-order R cancels the torsion.
- Public keys with each of the eight small-order Ed25519 halves, with non-canonical aliases of the identity and of minus one, with y equal to p, with all bits set, with a half that is not a point, and with `t1` all zero.
- Key text for UnmarshalText that breaks the form in one place: empty, no padding, one or three padding characters, non-zero trailing bits, a line break, a leading space, a trailing newline, quotes, the URL alphabet, hex, one byte short or long, and a small-order Ed25519 half.
- Envelopes that break the form in one place each: whitespace, order, an extra or missing field, format 0, 01, 2, "1" and 1.0, an upper-case, short, long, escaped or prefixed key id, base64 without padding, with the wrong padding, with non-zero trailing bits, with the URL alphabet or with a line break.
- Order of checks: a 256-byte context beside a bad signature length or a bad envelope gives `bad_context`, a bad envelope beside an unknown key gives `bad_envelope`, a wrong signature length beside a wrong key gives `bad_signature`, and a lookup that returns another key's bytes gives `key_mismatch` and not `invalid_signature`.
- Key file text that breaks the line in one place: empty, no line feed, CRLF, a second line, a leading or doubled space, format 2 and 01 or none, another magic word or algorithm name, base64 without padding, the URL alphabet, hex, 63 and 65 seed bytes, and non-zero trailing bits.
- An unknown key, and a signature by a key other than the one named.

## Tests that vectors cannot hold

Open and UnmarshalText each have a fuzz target. Its seeds are the cases of `refuse.json` and `envelope.json`. The Open target maps one input byte to a Context, and the seeds with a context outside the eight go to a second target on `openLabel` in the internal test. The properties hold under hedged signing, where two Seals of one message differ:

- It never panics.
- Open accepts every envelope that Seal makes.
- Open refuses every envelope that differs from a Seal output in one byte, and refuses the same message with one byte changed.

More tests are plain Go tests, since a vector cannot say them. The lookup given to Open is called once, and only after the envelope form is accepted. The zero PublicKey never verifies and does not marshal, and a lookup that returns the zero key gives `key_mismatch` from Open. A label that is not valid UTF-8 signs and verifies like any other bytes, through the label functions. A Context value of 0, 7 or 255 gives `bad_context` from Sign, Seal, Verify, Open and SignDigest, before any other check, and String gives the empty string for them. A Signer that returns a short output, a flipped bit or a signature of another key gives `bad_signer` from Sign and Seal. `generate` reads 64 bytes once from the reader it is given, the ML-DSA half first.

## Decided here

The earlier design left these open. Each is pinned above.

- The key id has no `sha256:` prefix, since it is not a hash of a file.
- The envelope is a fixed byte form and not parsed JSON, so there is one reading of it.
- The private key is the 64-byte seed pair, as the RFC's own vector shows (`sk`).
- A signing context is the Go type `Context`, which admits only the eight.
- The ML-DSA half is hedged in production and deterministic only in the vectors.
- There are ten error codes, and `invalid_signature` does not say which half failed.
- The Ed25519 half is checked strictly and in one way, and a key that fails the checks is never made, so one key has one id.
- Generate and the key file's plaintext are pinned: one read of 64 bytes, and one line with the magic word, a format number, the algorithm name and the seed.
- A key with a torsion component is refused when it is made, so no key is valid for some signatures only.
- Sign and Seal verify the Signer's output before they return it.
- Base64 has one home, `canon.md`, and this contract only maps its refusal to our codes.
