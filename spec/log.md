# Transparency log

| Item | Value |
| --- | --- |
| Package | translog, with sub-packages translog/note and translog/clock |
| Imports | canon, hybrid, manifest (names, versions, the hash form), golang.org/x/mod/sumdb for notes and tiles. note and clock import the standard library and hybrid only |
| Vectors | testdata/log: derive.py computes every file with its own code. sigs.tsv keeps the signatures it made, since ML-DSA signing is hedged |
| Why | The log is the source of truth. What is in it, who asked and what a second building has checked must be bytes that anyone can replay |

Every example here is canonical JSON with its hashes and base64 cut short. The vectors hold whole ones.

## API

```go
package translog

type Entry struct{ /* the fields below */ }
type Statement struct{ /* the statement value and its signatures */ }
type Role string
type Code string
type StatusRole struct {
    Size     int64
    Root     [32]byte
    Cosigned int64
    Heads    string
    Prev     string
}
type StatusParser func(raw []byte) (StatusRole, error)
type Class string
type PathKind string
type Parts struct {
    Issuer       string
    OwnerID      uint64
    RepositoryID uint64
    Workflow     string
    Ref          string
    Trigger      string
    SignedAt     int64
}
type KeyRange struct {
    Key      hybrid.PublicKey
    From, To int64
    Start    *Start
}
type Start struct {
    Note    string
    Version int64
    Until   int64
}
type Witnesses struct {
    Keys     map[string][]KeyRange
    Required int
}
type Checkpoint struct {
    Size   int64
    Root   [32]byte
    Cosign map[string]int64
}
type Head struct {
    Length int64
    Hash   string
}
type Tombstone struct {
    Entry  string
    Reason string
    Index  int64
}
type WitnessState struct {
    Last     Checkpoint
    Newest   int64
    Time     int64
    Times    []int64
    Seal     int64
    SealSize int64
    SealAt   int64
    Advance  int64
    Heads    map[string]Head
    Status   string
    Openings []int64
    Open     bool
    Floor    int64
}
type TileReader interface {
    Tile(level, index int64, width int) ([]byte, error)
    Entries(index int64, width int) ([]byte, error)
}
type Fetcher interface {
    TileReader
    File(path string) ([]byte, error)
}

func ParseEntry(data []byte) (Entry, error)
func (e Entry) Encode() []byte
func (e Entry) Hash() string
func (e Entry) Chain() string
func (e Entry) Class() Class
func (e Entry) Carryable() bool
func ParseStatement(wrapper []byte) (Statement, error)
func (s *Statement) Verify(keys func(id string) (hybrid.PublicKey, Role, bool)) error
func (s Statement) Evidence() string
func (s Statement) Entry(tag string, now int64) (Entry, error)
func CIPublisher(p Parts) string
func ParsePublisher(text string) (Publisher, error)
func VerifyHub(note []byte, hub []KeyRange) (Checkpoint, error)
func VerifyCheckpoint(note []byte, hub []KeyRange, w Witnesses, now int64) (Checkpoint, error)
func Extends(saved, next Checkpoint, tiles TileReader) error
func Prove(index int64, entry []byte, c Checkpoint, tiles TileReader) error
func VerifyReceipt(receipt []byte, hub []KeyRange, w Witnesses, now int64) (Entry, int64, Checkpoint, error)
func VerifyChain(chain string, c Checkpoint, f Fetcher) ([]Entry, error)
func HeadsRoot(heads iter.Seq2[string, Head]) string
func ParseTombstone(data []byte) (Tombstone, error)
func Path(kind PathKind, parts ...string) string

type Witness struct {
    State     WitnessState
    Files     Fetcher
    Hub       []KeyRange
    Witnesses Witnesses
    Now       int64
    Parse     StatusParser
}
func (w Witness) Step(next Checkpoint, status [][]byte) (WitnessState, error)
func (w Witness) Resume(note []byte, status []byte, start string) (WitnessState, error)

package note

func Checkpoint(size int64, root [32]byte) []byte
func Cosignature(s hybrid.Signer, name string, checkpoint []byte, at int64) ([]byte, error)
func Assemble(signed []byte, cosignatures ...[]byte) []byte
func Consistent(oldSize int64, oldRoot [32]byte, size int64, root [32]byte, proof [][32]byte) error
func ParseKey(text string) (name string, key hybrid.PublicKey, err error)

package clock

type Reading struct {
    Seconds int64
    Bound   time.Duration
    Synced  bool
    Newest  int64
}
func Kernel() (Reading, error)
func Host(seconds, newest int64) Reading
func Now(r Reading, floor int64) (int64, error)
```

- A hub or witness range is over tree sizes: the key signs a checkpoint of size n when From is at most n and n is below To. An operator, release or account key's range is over entry indexes in the same way. To is 0 while a range is open. Start is set only on a hub range that replaced another (A new hub key). Until is -1 when the root gives none (a trust root with no until field reads as -1), and otherwise a log index at or above the size of the Start note.
- Class is stop or other. PathKind has one value for each row of the path table.
- Index, size, count and time are int64 in every API, and only the two GitHub numbers of a publisher are uint64. Role is the role of a key in the trust bundle: account, operator, release or job, and the Roles of the trust bundle holds job next to operator and release. Verify records the role of the wrapper's key in a field that only the package sets, and Entry refuses a statement that Verify has not accepted. Code is the closed string of an error, with a constant for each row of Errors, so a caller switches on it. Parse reads the bytes of a status role into StatusRole until trust/role exists, and a Witness with no Parse refuses every status role. Resume takes the bytes of the cosigned note and of the status role of its size, since nothing else tells it where those files are.
- Statement.Entry is the one place that turns a statement into an entry. It gives every field but prev, with by from the signature that verified, or from tag when a login asked. The tag derives from the immutable GitHub account number of the login and never from the login name, which can change hands.
- Parts is declared here and nowhere else. CIPublisher is the one builder of the publisher string.
- Path is the one place that builds a path of the read API. Class is the one list of which entries stop something.
- note builds and checks the bytes of signed notes from fixed-size fields. clock is the one reader of time. The hub links these two and no other part of translog.

## Hashing

- The leaf hash of an entry is SHA-256 of the byte 0x00 and the entry's bytes. The node hash is SHA-256 of the byte 0x01, the left hash and the right hash. The hash of an empty tree is SHA-256 of zero bytes.
- The root of n leaves is the Merkle tree hash of RFC 9162 section 2.1.1: one leaf is its own root, and n above one splits at k, the largest power of two below n, into the left k and the right n minus k.
- The Hash of an entry is the hash form of the manifest contract over its bytes: sha256: and 64 lowercase hex digits of SHA-256, with no 0x00 byte in front. A leaf hash and a Hash of one entry therefore differ.
- hash.tsv holds the empty root, a leaf and a node. entryhash.tsv holds a Hash.

## Tiles and proofs

The tiles are the C2SP tlog-tiles with height 8, so a full tile holds 256 hashes of 32 bytes, with these Rattlery choices.

- The paths sit under log/. A hash tile of level L and index N is log/tile/L/N, with N in plain decimal. An entry bundle is log/tile/entries/N. A partial tile with W entries, W from 1 to 255, adds .p/W after N. A full tile has no suffix.
- N is plain decimal with no zero padding and no leading zero, so 0 is 0 and 1234067 is 1234067. A level has no leading zero either. This differs from the C2SP grouping, which the hub does not use.
- A tile of level L holds hashes of subtrees of height 8L. For tree size s, level L has s shifted right by 8L hashes, in tiles of 256, and the last tile holds the rest as a partial one. A level with no hash has no tile.
- An entry bundle holds up to 256 entries, each as a big-endian uint16 length and the entry's bytes. A partial bundle holds the rest.
- A tile is never rewritten after it is full. A reader asks for a partial tile only at the size of its checkpoint.

Inclusion and consistency proofs are the ones of RFC 9162 sections 2.1.3 and 2.1.4, checked by the algorithms of its sections 2.1.3.2 and 2.1.4.2, with a proof as a list of 32-byte hashes.

- Prove checks that the entry at index is in the tree of the checkpoint, by hashes read from the tiles. An index at or above the size, a proof of the wrong length and a root that differs all give bad_proof.
- Consistent has these edge cases. Equal sizes need an empty proof and equal roots. An old size of 0 needs an empty proof and the old root must be the empty root. An old size above the new one is bad_proof. Otherwise the proof is consumed exactly: a proof with a hash left over or one too few gives bad_proof.
- In proofs.tsv a proof is the hashes in hex, joined by commas. A consistency row holds the old size, the old root, the size and the root.

## Entry, format 1

Canonical JSON (canon) of at most MAX_ENTRY bytes. Every string is ASCII from 0x20 to 0x7E without the double quote and the backslash, so no string holds an escape. A number is a whole number from 0 to 2^53 - 1. ParseEntry refuses an unknown kind and an unknown field in a known kind, and bytes that are not canonical. It holds hashes and names only, never a signature or a file.

```json
{"by":"ci:github:4401122/812345678:.github/workflows/release.yml@refs/tags/v*","evidence":"sha256:9c1f...","format":1,"kind":"publish","manifest":"sha256:a8e3...","name":"acme/geometry","prev":"sha256:5d20...","time":1797811200,"version":"1.4.0"}
```

| Field | Set by | Meaning |
| --- | --- | --- |
| format, kind | The asker | 1, and one of the fourteen kinds |
| carried | The hub | Only on a carryable entry that is logged again after the hub key was replaced, and on nothing else: the time of the entry it stands for |
| time | The hub | Seconds. Never lower than the entry before |
| evidence | The hub | The hash of the canonical bytes of the statement value that asked for it. For a seal, the hash of the cosigned note it cites. For any other hub entry, the hash of the entry's own canonical bytes without evidence, prev and time |
| by | The hub, from the evidence it verified | Who asked |
| prev | The hub | The Hash of the previous entry of the same chain. Absent on the first of a chain, and on order and seal |

There is no effect field. When a delayed entry counts is computed from a seal.

by is exactly one of seven forms, and by.tsv holds one of each.

```text
key:<key id>
ci:github:<owner id>/<repository id>:<workflow path>@refs/tags/v*
operator:<key id>
release:<key id>
job:<key id>
login:<tag>
hub
```

- A key id is 64 lowercase hex digits. A tag is a hash in the hash form. Ids are decimal without a leading zero. The workflow path is `.github/workflows/`, then 1 or more letters, digits, dots, underscores and hyphens, then `.yml` or `.yaml`, in 1 to MAX_TEXT bytes in all.
- A publisher is the first or the second form, whole, so the by of a publish and the publisher string compare as bytes.
- The tag of an owner is the tag in the by of its owner entry. An owner that the operator reserved has none, and no login can act on it.
- ParseEntry checks the grammar of by and nothing about which kind may carry which form. That table belongs to the ledger contract.

| Kind | Fields besides the common ones |
| --- | --- |
| owner | owner, key. The operator's reservation has no key |
| key | owner, op (add, revoke, recover), key. Optional from for revoke |
| bind | name, op (add, remove), publisher |
| cancel | owner, target, of |
| policy | owner or name, op (hold, unhold, release, recover). version for release, value (login, key) for recover |
| publish | name, version, manifest |
| recheck | name, or product for a product chain, version, manifest, result (match, differ, error), job, builder |
| label | name or owner, optional version, label (yanked, disputed, impersonation), op (set, clear), reason, ref |
| withdraw | name, version, roles |
| quarantine | name and version, or owner alone. reason, ref, blocks |
| advisory | name, with versions, or product, with versions, hashes or both. ref |
| release | product, version, commit, checksums |
| order | op (freeze, thaw, clear), reason, ref. since for freeze, from and to for clear |
| seal | size, at, heads. Optional before |

Closed values and units:

- owner is valid when manifest.ParseName accepts owner and "/x" joined. name and version are the manifest forms. product is rtly, toolchain or checker.
- reason of a quarantine is exactly one of secret, privacy, legal, malware, illegal or not-a-package. Any other reason is bad_entry.
- ref is an https:// address of at most MAX_TEXT bytes from `a-z A-Z 0-9 . _ ~ / : - % # ? = &`.
- manifest, checksums, heads and target are hashes. blocks is at most MAX_BLOCKS file hashes, ascending, and is empty unless the reason is privacy, legal, malware or illegal. A quarantine always has blocks, an empty list when it blocks nothing. A quarantine of a whole owner has none.
- There are no cosigners and no cites fields, and no also list in a wrapper. Nothing reads them, and a field that is not in the table is bad_entry. A recheck names a name or a product and never both.
- of is add, recover, unhold, rule, revoke, withdraw or quarantine. from, since, and from and to of a clear are log indexes. A range holds from and not to. size of a seal is a tree size, and before is the log index of the seal before it, absent on the first seal. time, at and carried are seconds.
- roles is an array of output and proof, ascending, with one or two items: ["output"], ["proof"] or ["output","proof"], and never a string. job is 32 lowercase hex digits. builder is 1 to 64 bytes of a-z 0-9 and the hyphen. commit is 40 or 64 lowercase hex digits. versions, when present, is 1 to MAX_LISTED manifest versions, and hashes, when present, is 1 to MAX_LISTED checksums hashes, ascending and distinct. A list with no item is never written: it is left out. Only an advisory of a product may have hashes. An advisory of a product has versions, hashes or both, at least one, and an advisory of a name has versions.
- label is yanked, disputed or impersonation. reason and ref are required on a label.

The largest entry of each kind is `entry/<kind>.largest.json`, built with every field at its longest. The largest of all is a product advisory with MAX_LISTED hashes, `entry/advisory-product.largest.json`, and MAX_ENTRY is above it.

## Classes

Class reads the entry's bytes and nothing else. class.tsv holds one entry for each row, with its class.

| Class | Entries |
| --- | --- |
| stop | key revoke. bind remove. A cancel whose of is add, recover, unhold or rule. policy hold. policy recover with the value key. A label with set. quarantine. advisory. order freeze |
| other | Every other entry |

A stop ends a right, a wait or a file. A reader may act on one before the witness has seen it. Nothing else is ever treated so.

Carryable is true for every stop and for every cancel, whatever its of (a cancel of add, recover, unhold or rule is a stop already, and one of revoke, withdraw or quarantine is not), and false for every other entry. carry.tsv holds the cases. A hub key change carries exactly these (A new hub key). A cancel of a quarantine is not a stop, since acting on one early would lift a block, so a reader waits for the witness. It is carried so that a lift that the old hub logged is not lost.

## Chains

Every entry but order and seal belongs to one chain: `owner/<owner>` for an entry with owner or with name (its owner part), and `product/<product>` for one with product. Chain gives that name, or the empty string. An entry whose prev is not the head of its chain at that point is not part of the chain and has no effect for a reader. The witness refuses such an entry, as the witness step says, so the hub cannot log one and stay cosigned.

## Statement, format 1

The wrapper is canonical JSON of at most MAX_STATEMENT bytes without a bundle. The cap for a wrapper with a bundle belongs to the keyless contract.

```json
{"format":1,"key":"3f9a...","sig":"MEUC...","statement":{"expires":1797814800,"format":1,"kind":"bind","name":"acme/geometry","op":"add","pub":"q83v...","publisher":"key:77b2..."}}
```

| Wrapper | Fields besides format and statement |
| --- | --- |
| Signed by a key | key, sig |
| Signed in CI | bundle, the Sigstore bundle in base64 |
| Not signed | None. Only for what a login may ask: key add and revoke, policy recover with the value key or login, and cancel |

- key is a key id. sig is the base64 of a hybrid signature of 3373 bytes. ParseStatement refuses a key without a sig, a sig without a key, an also field, and an unsigned statement of any other kind.
- Every signature is over the canonical bytes of the statement value, under the statement context of hybrid. A bundle binds the SHA-256 of the same bytes.
- The value holds expires, format, kind, the fields of that kind which the asker decides, and pub. pub is the base64 of a public key and is present for exactly: owner with a key, key add and recover, bind add whose publisher is a key form, and recheck. For a recheck of a product chain, manifest is the checksums hash of the release named by product and version. For any recheck, pub is the job key and is compared with the wrapper's key. A recheck also carries toolchain, a hash, and files, an object from role name to hash. Neither is in the entry.
- Verify checks every signature with the key table of the caller and records the role of the wrapper's key. A signature that does not verify, or a key the table does not know, is bad_statement. An owner with a key and a key recover prove that the asker holds the key: the wrapper is signed, its key is the statement's key, the statement's key is the key id of the statement's pub as hybrid defines it, and the signature verifies under that pub. The role of that key is account, and the table is not asked. A wrapper signed by another key, or by none, and a statement whose key is not the id of its pub, is bad_statement.
- Entry gives by as follows. A wrapper with a bundle gives the publisher string of the CI identity. An unsigned wrapper gives login: and tag. An owner statement with a key gives login: and tag, and so does a key recover. A login registers at once, with no wait. A recovery waits DELAY_ADD, as ledger.md says, so that a key holder can cancel it. A registration and a recovery both need a signature by the new key. Anything else gives the prefix of the key's role (key for an account key, operator, release, job) and the wrapper's key id.
- evidence is the Hash of the canonical statement value inside the wrapper.
- Entry takes the tag of a wrapper with a bundle as a CI publisher: a tag that ParsePublisher refuses (hub, operator:, a key form, an id of 0, the empty tag) is bad_statement. Entry needs now at most expires, and expires at most now plus STATEMENT_LIFE, or PUBLISH_LIFE for a publish. A carried stop is judged at its carried in place of now. Anything else is bad_statement.
- statement.tsv holds a wrapper of each kind, the role of its key, the tag and now given to Entry, and the entry file it must give.

## Checkpoint and cosignature

The C2SP checkpoint, with origin rattlery.dev/log and three body lines, in the signed-note format.

```text
rattlery.dev/log
<size in decimal, no leading zero>
<root in base64>

— <key name> <base64 of key hash, then signature>
```

Every rule below is strict, and a note that breaks one is bad_note.

- The note is at most MAX_NOTE bytes. It holds no carriage return and ends in a line feed.
- The body is exactly three lines: the origin, the size and the root. There is no extension line. A blank line follows, then 1 to MAX_SIG_LINES signature lines, and nothing after the last one, not even a blank line.
- The size is decimal, with no sign and no leading zero, at most 2^53 - 1. The root is the base64 of exactly 32 bytes in the canonical form: padded, and a re-encoding gives the same text.
- A signature line is U+2014, a space, a key name, a space, the base64 of the line's bytes in the canonical form, then a line feed. The bytes are at least 4. A cosignature time is at most 2^53 - 1, and a larger one is bad_note. A key name is 1 to MAX_KEY_NAME bytes from 0x21 to 0x7E, without +. A line of another shape, or with a third field, is refused. This holds for the lines of keys nobody knows too.
- The hub's line is the first line and the only one with the origin as its key name. It holds the 4-byte key hash and the 3373-byte signature over the body, under the checkpoint context of hybrid.
- A cosignature line holds the 4-byte key hash, an 8-byte big-endian time in seconds, and the 3373-byte signature. The signature is over the line `cosignature/v1`, a line feed, the line `time <decimal>`, a line feed, and then the body, under the cosignature context of hybrid.
- The cosignature lines follow in strictly ascending order of key name by bytes, so no name stands twice. Assemble builds a note that way.
- The text form of a key is the key name, +, the key hash as 8 hex digits, +, and the base64 of the byte 0xff, the type name and the public key bytes. The key hash is the first 4 bytes of SHA-256 of the key name, a line feed, the byte 0xff, the type name and the public key. The type names are rattlery.dev/mldsa65-ed25519/v1 for the hub and rattlery.dev/cosignature-mldsa65-ed25519/v1 for a witness. ParseKey refuses any other type name. keys.tsv holds the test keys.

Witnesses has Required, which must be at least 1 and at most the number of witness key names. Any other Required gives bad_note for every note, so a bad setting never lets a note pass. Witnesses are distinct by key: one key under two names counts once, and a witness key that equals any key of the hub ranges counts for nothing.

Verify order for VerifyCheckpoint, each step before the next:

1. Required is valid.
2. The note parses by the rules above.
3. The hub's line verifies under a hub key whose range holds the size.
4. Each cosignature line whose key name and key hash match a known witness key whose range holds the size is verified. A known key with a signature that does not verify is bad_note. A line of a key nobody knows is ignored, and so is a line of a known name whose key range does not hold the size.
5. A verified cosignature with a time above now plus WITNESS_SKEW is time_ahead for the whole note, even when the other witnesses already meet Required.
6. Fewer than Required distinct witnesses is bad_note. More than Required pass.

VerifyHub does steps 2 and 3 only, and a witness runs it on a note before Step takes the checkpoint. note.tsv holds each note with the function, the witnesses, Required and now.

When a hub key is replaced at the cosigned size S, the old range ends at S + 1 and the new one starts there. So the checkpoint of size S stays valid under the old key.

Where Rattlery differs from C2SP: the signature algorithm is the hybrid one and not Ed25519 or ML-DSA alone, the type bytes and names are Rattlery's own, the cosignature message is the C2SP text form signed under the hybrid contexts, the origin is the hub's key name, a note has no extension line and no blank line but the one, a receipt must hold its entry in the extra line, a tile has levels 0 to 6 only, and the C2SP forms for a cosigned subtree and for ML-DSA-44 are not used.

## Seal and the map of heads

A seal tells a reader the head of a chain from the witnessed log, and carries the witness's time into the log.

- heads is the root of a map from chain name to the chain's length and the Hash of its head, over every entry before the seal itself. The length of a chain is its number of entries.
- The map is a radix tree on the SHA-256 of the chain name. A node file has 256 lines, each ending in a line feed and holding the hash of one child in the hash form, in the order of the next byte of that SHA-256. The root node reads byte 0 and a child of it reads byte 1, so the first two levels are always node files.
- The child for a prefix of two bytes or more is a bucket file when at most MAX_BUCKET chains share that prefix. When more share it, it is a node file that reads the next byte, and so on. Two names cannot share the whole hash, so the tree ends. Grinding names into one prefix therefore never makes a file larger than MAX_BUCKET lines or a node of 256 lines.
- A bucket file has one line for each chain: the chain, a space, the length, a space, the Hash, a line feed, in bytewise order of the chain name. A file below the second level is a node file when its first line starts with sha256: and a bucket file otherwise.
- A bucket with no chain has no file, and its hash is the hash of zero bytes. A one-byte child with no chain has no file, and its hash is the hash of the file of 256 such empty hashes. Each file is named by the hash of its own bytes. heads is the hash of the root node's file, and with no chain at all it is the hash of a root file whose 256 lines are all the hash of the empty one-byte child.
- size and at are the tree size and the time of one cosigned note, and evidence is the hash of that note's bytes. The note holds the hub's line and at least Required witnesses, and at is the Required-th lowest of their verified times. The lowest of several is wrong when Required is above 1.
- The first entry of every log is the first seal. It has size 0, at 0, no evidence and no before, and its heads is the root of the empty map.
- A later seal has evidence and a before, the log index of the seal before it. Its size and at are never below those of the seal before. Its size is at most its own index and at least its own index minus MAX_SCAN. Its at is at least the time of the entry at index size - 1, when size is above 0, and its own time is at least at minus WITNESS_SKEW, so a seal cannot start a wait earlier than a clock that is allowed to be ahead. The hub seals a size whose last entry is below the time of the note. A seal right after a seal has a higher size. Two seals may name one note.
- A seal covers the entries below its size. A wait counts from the lower of at and the seal's own time. The first seal covering an entry is the one whose size is above the entry's index while the size of the seal its before names is not.
- For every entry after the first, its index minus the index of the newest advancing seal before it is at most MAX_SCAN, so no tree holds more than MAX_SCAN entries after its newest advancing seal. A seal advances when it is the first, or when its size is above the size of the seal before it, so a seal that names an old note again never resets the count. A seal comes after an entry that is not a seal, or has a higher size than the seal before.
- The log has no cap by day. After a hub key is taken, what bounds junk entries and false stops is this cap: at most MAX_SCAN entries stand above the newest seal that the witnesses cosigned, so a thief gets at most that many before the witnesses stop cosigning, and each entry must still pass the format and order rules. A stop that nobody asked has no effect beyond what a reader does for a stop, and a carried stop is judged by the ledger.
- A reader proves a chain against a checkpoint of size N with VerifyChain: take the newest seal below N and prove it, walk the map to the chain's line, read the chain's pages and check each prev link from the head back to the first entry and the length, then read the entries from the seal's index to N from the bundles (heads holds every entry before the seal's index, whatever the seal's size), proved against the checkpoint, and append those that extend the chain. A source with no seal within MAX_SCAN entries of N is index_stale. A page that does not link, does not give the length or has a checked sealed that is not the log index of the first covering seal is bad_chain. A reader checks one sealed only: that of the newest entry on the newest page of the chain that has one. It checks it by two proofs and never walks the seals: the seal at sealed, whose size is above the index, and the seal that its before names, whose size is at most the index. It reads no other seal and proves each seal once. The sealed of every other entry is a hint that is not checked, so a fetch reads two seals however long the chain is.
- The chain vectors are in chain/: the log, a note, the heads files, the pages, and chain.tsv for the cases. The seal there stands at index 8 and covers a size of 6, so a page that gives the size as sealed is refused. grind/ holds a log of 33 chains: 17 whose hashes share their first two bytes, which split the bucket, and 16 that share theirs and fill one bucket. It has the heads files, the root and chains.tsv.

## Receipt, chain page and tombstone

- A receipt is the C2SP tlog-proof: the line c2sp.org/tlog-proof@v1, the line extra and the base64 of the entry, the line index and the index, the proof hashes in base64 one to a line, a blank line, and then the cosigned note. The index has no leading zero. The proof has at most MAX_PROOF lines, the cap of C2SP. A receipt that does not parse, has more lines, or is longer than MAX_RECEIPT bytes is bad_proof. A proof line decodes to exactly 32 bytes. An extra that decodes to more than MAX_ENTRY bytes is bad_entry. The note is checked as VerifyCheckpoint does. receipt.tsv holds the cases.
- A chain page is canonical JSON: chain, entries (each with entry as base64, index, and sealed when a seal covers it), format 1 and page. A page holds PAGE_SIZE entries, and its name is Path with the chain and the page number. index and sealed are hints that a reader proves. sealed is the log index of the first seal that covers the entry, not that seal's size.
- A tombstone is canonical JSON with entry, format, reason and, for blocked only, index. reason is withdrawn, quarantined or blocked. ParseTombstone refuses anything else.

## Paths

Path builds the path of a read file, with parts as decimal or text arguments, and gives the empty string for a part that does not fit. A hash part is 64 lowercase hex digits, and so is the part of key, which is a key id. A number is decimal without a leading zero and below 2^53.

| Kind | Parts | Path |
| --- | --- | --- |
| root | none, or the version | trust/root.json, `trust/<n>.root.json` |
| targets, snapshot, timestamp | none | `trust/<kind>.json` |
| status | none, or the version | trust/status.json, `trust/status/<n>.json` |
| trust | none | trust.json |
| sigstore | none | sigstore-root.json |
| notices | none | notices.json |
| checkpoint, seal | none | log/checkpoint, log/seal |
| tile | level, index, width | the tile path, the width from 1 to 256 and 256 is a full tile |
| entries | index, width | the bundle path |
| heads, evidence, receipt, blob | hash | `<kind>/sha256/<hex>` |
| cache | owner, hash | `cache/<owner>/sha256/<hex>` |
| key | hash | `key/<hex>` |
| tombstone | hash | `blob/tombstone/sha256/<hex>` |
| chain | chain, page | `chain/<chain>/<page>`, with a chain of `owner/<owner>` or `product/<product>` |
| package | owner, name | `package/<owner>/<name>.json` |
| owner | owner | `owner/<owner>.json` |
| search | prefix | `search/<prefix>.json` |

- owner and name follow the manifest forms. The prefix is 1 to 104 bytes of a-z 0-9 and the hyphen with at most one slash.
- A tile has a level from 0 to 6. Its index is at most (2^53 - 1) shifted right by 8L + 8 for level L, so 2^45 - 1 on level 0, 31 on level 5 and 0 on level 6. An entry bundle index is at most 2^45 - 1, and so is a chain page number. A part outside its bound gives the empty string.
- path.tsv holds each kind, the refusals and the edge of each bound.

## The clock

- Kernel reads the kernel's clock with its own state: whether it holds the clock synchronised, and its bound on the error.
- Host wraps a time that the host supplies, such as the clock of a runtime with no kernel clock, as a reading that is synced with a bound of 0. The host gives whole seconds, so a script runtime floors its millisecond clock. newest is the Newest of the witness state. Kernel gives 0, and a witness sets Newest from its state on any reading before it calls Now, so the rule below holds for every witness and not for a host clock only. A checkpoint, an entry or a seal that stands more than WITNESS_SKEW ahead of the reading is time_ahead, as for any clock.
- Now gives the time only when the kernel holds it synchronised, the bound is at most CLOCK_BOUND, and the time is not below the floor. Otherwise it gives clock_unsynced for the first two and clock_behind for the third, checked in that order. Now also gives clock_behind when the reading is more than WITNESS_SKEW below Newest, since the clock then went back. This holds for every witness, whatever clock it reads, since Witness has no flag for a host.
- The floor is the newest time the caller itself produced: for a witness its last cosignature time, for the hub the time of the last entry it appended. An entry time or a seal's at that the caller only read never counts, since a hostile hub could set it ahead and freeze the witness. Newest is the one read time that counts, and only with the slack of WITNESS_SKEW: it comes from a cosignature that passed the time_ahead check, so it is never more than WITNESS_SKEW above a reading that was right then.

WitnessState holds these fields, all zero or empty at the start. Last is the checkpoint the witness cosigned last, with its own cosignature time. Newest is the newest cosignature time in the note of the checkpoint it accepted last (Last.Cosign), and never lower than before. Time is the time of the last entry it checked, and Times holds the times of the last MAX_SCAN + 1 entries it checked, oldest first, or all of them when there are fewer, with Time the last. Check 4.5 takes the time of the entry at index size - 1 of a seal from Times or from the new entries, since a seal's size is at least its index minus MAX_SCAN. Seal is the log index of the newest seal among the entries it checked, and SealSize and SealAt are that seal's size and at. Heads is the map of heads at Last.Size, from chain to length and Hash. Advance is the log index of the newest advancing seal. Heads is also the saved chain heads that the next step compares prev against. Status is the Hash of the last status role it accepted, which the first role of the next step must name as prev. Openings holds the sizes S of every opening that the witness verified, and Open and Floor say that an opening is still running at Last.Size, with Floor the time of the entry at index S - 1. The step keeps all it needs here and re-reads no entry below the saved size.

## The witness step

Step decides whether a witness may cosign. A witness runs it before it cosigns, and an audit runs it over the log. It is a function of the log, of files named by their hash and of the trust bundle.

The checks run in this order, and the first to fail gives the code.

1. The new tree is smaller than the saved one: rollback. The reader keeps its saved checkpoint.
2. When the hub range has a Start of size S: an Until that is set and below S is bad_start. A saved size below S, with a new size above S, is bad_start, since the checker never held the size the range starts at. A saved size equal to S, with a new size above it, makes the entry at S new, and it must be the opening seal (A new hub key). The witness then adds S to Openings. A saved size above S needs S in Openings, for the latest Start below the saved size only, and the entry is not read again. Otherwise bad_start. A state from Resume holds only the opening of its own Start.
3. The saved tree is a prefix of the new one: the root at the saved size equals the saved root. Otherwise fork. A new tree of the saved size with another root is fork too, and the same root is ok.
4. For each new entry in index order:
   1. It parses, and carried stands only on a carryable entry. Otherwise bad_entry.
   2. If it has a chain, its prev is the Hash of the head of that chain, and absent when it is the first entry of the chain. Otherwise bad_chain. The head comes from Heads of the state for the entries before it.
   3. Its time is not below the entry before (Time of the state for the first new entry): time_fell. Its time is at most Now plus WITNESS_SKEW: time_ahead.
   4. A seal's at is at most Now plus WITNESS_SKEW: time_ahead.
   5. A seal's note is read by the hash in evidence and checked as VerifyCheckpoint does, with Required witnesses. Its size is the seal's size, its root the tree's root at that size, and its time at. The seal's size and at are not below the seal before, its before is the index of that seal, its size is at most its own index and at least its own index minus MAX_SCAN, its at is at least the time of the entry at index size - 1, its time is at least at minus WITNESS_SKEW, and its heads is the root the checker computed over the entries before it. A seal right after a seal needs a higher size. The first seal has size 0, at 0, no evidence and no before. Any failure is bad_seal.
   6. The first entry of a log with no saved tree is that first seal, and the entry at S of a range with a Start is the seal of its Start: evidence the Start note and size S. Otherwise bad_start.
   7. carried is valid only while an opening runs (Open), at least Floor, the time of the entry at index S - 1 and at most the entry's own time. Otherwise bad_start.
   8. The index of the entry minus the index of the newest advancing seal before it is at most MAX_SCAN, for every entry after the first. Otherwise seal_far.
5. At most MAX_STATUS status roles, otherwise bad_status. They form one chain with no gap. The first names the Status of the saved state as prev, or nothing when there is none, and each next one names the Hash of the role before it. The sizes are strictly ascending, each at least the saved size and at most the new size, and the newest has the new size. Each one's root is the tree's root at its size and its heads is the map the checker computed itself at that size. Its cosigned is the largest size of a seal among the entries below the role's size, or 0 when there is none, which is the size of the newest such seal since sizes never fall. A gap, a missing role of the new size, a size out of order or out of range, a wrong root, a wrong map or a wrong cosigned is bad_status. A role that contradicts the tree proves the hub hid an entry.

A role's bytes are the business of trust/role. The vectors hold the fields only: size, root, cosigned, heads and prev. prev is link when the role names the Hash of the role before it (for the first role, the saved status), none when it names nothing and wrong when it names another. The harness builds the bytes with role.Build.

A witness that is more than MAX_STATUS roles behind cannot take the chain in one step, so it steps in hops. Each hop is a Step to the checkpoint of a role that is at most MAX_STATUS roles after its saved status, with the roles up to that one. The hub keeps the bytes of every status role it has published and the cosigned note of every role's size, and serves them by their hash, so each hop finds the note it steps to and the roles it needs.

Every witness case is a directory of `witness/<name>`: case.tsv with now, want, saved, size, root, saved root, required, start, until, saved status and opened (start is the hash of the Start note, or a hyphen, until is -1 when unset, saved status is the Status of the state or a hyphen, and opened says whether the state holds the verified opening of the Start). A harness builds the state by replaying the log below saved with the Start: Open and Floor are what that replay holds at saved, and Openings holds the size of the Start when opened is yes and saved is above it, and nothing otherwise, log with one entry on each line up to size, `notes/<hex>` for each cosigned note by the hash of its bytes, and status.tsv. scan/log is the log of the scan cases, a seal and then only filler entries, and scan.tsv names the sizes.

Resume gives the state of a replay to the same point, with two differences: Newest, which a replay takes from the newest cosignature time it saw and Resume from the note, and Openings, which Resume holds for its own Start only. A replay starts at the first entry with an empty state. Resume checks the note with VerifyCheckpoint under the witnesses of w and refuses it with that function's error. It reads the window, the last MAX_SCAN + 1 entries below the size (all of them when the tree is shorter), and proves each by inclusion against the note. Times and Time come from the window, Seal, SealSize and SealAt from its newest seal, and Advance is the index of the first seal in the window whose size is SealSize. A window with no seal is seal_far. It takes up the status chain at the role it is given, which must name the note's size, root and heads, and loads Heads from that map and Status from that role. start is the hash of the start note of the hub range that the note falls in. The log alone cannot tell the opening seal of a range from an ordinary one, so Resume takes it from the caller and checks the entry at the size S of that note against it. Then Openings holds S, Floor is the time of the entry at index S - 1 (0 when S is 0), and Open is true when every entry from S to the size - 1 is a seal or carries carried, which Resume reads from S + 1 on until the first entry that is neither. With no start, Openings is empty, Open is false and Floor is 0. A note that does not extend what the witness saved is not Resume's business: a witness with no state has none to compare, and one with state calls Step.

## A new hub key

A root that replaces the hub key closes the old range at S + 1 and gives the new range a Start. S is the size the required witnesses last cosigned, and Start names a note of that size. Whatever the old key signed above S is no part of the log. Under the new key:

- The entry at index S is a seal, the opening seal. Its evidence is the Start note and its size is S.
- Right after it come the carried stops: every carryable entry (a stop, or a cancel of a revoke, a withdraw or a quarantine) that a key, a publisher or a login asked and that stood above S in the old tree, in their old order (the witness checks neither the order nor the evidence, so a new key can carry a stop nobody asked, bounded by MAX_SCAN), each built again from its evidence with a new time and prev, and with carried set to its old time. Seals may stand among them. The opening ends at the first entry that is neither a seal nor carried. carried is valid nowhere else.
- carried is at least the time of the entry at index S - 1 and at most the entry's own time.
- A stop that the ledger refuses on the chain as it stands at S is not carried. A stop at or above Until in the old tree, when Until is set, is not carried.
- A checker accepts the opening only at the size it holds itself. A range that starts at another size is bad_start.

The chain cases of the witness vectors hold a prev that links, a stale one, a missing one and one on the first entry. The status cases hold two linked roles, a first role that names no saved status or a wrong one, a second that names a wrong one, and exactly MAX_STATUS roles and one more. They also hold roles that descend, repeat, stand below the saved size or above the new size, a wrong cosigned, and a cosigned of 0 that passes.

The opening cases of the witness vectors use S = 6 over an old tree of six entries. They hold the opening seal alone, a valid carried stop, a seal among carried stops, an Until of -1 and of S, and the refusals for an Until below S or 0, a first entry that is not the seal, a seal of another note, a saved size below S, an old tree held above S that is not recorded as opened, a state inside the opening that goes on, a state past the opening that still gets a carried entry, a carried below, above or after the opening and a carried on an entry that is not carryable. A cancel of a quarantine passes as a carried entry.

## Errors

Closed, with one meaning each. errors.tsv holds a refusal for each, with the function that gives it.

| Code | Meaning |
| --- | --- |
| bad_entry | Not an entry of format 1: size, canon, a field, a value or a by |
| bad_statement | Not a statement of format 1, a signature that does not verify, or a life that does not hold |
| bad_note | A note, a key or a signature line that does not parse or verify, too few witnesses, or a Required that does not hold |
| bad_proof | An inclusion or consistency proof that does not hold, or a receipt that does not parse |
| fork | A tree that does not extend the saved one, or the saved size with another root |
| rollback | A tree smaller than the saved one |
| time_fell | An entry time below the entry before |
| time_ahead | An entry time, a seal's at or a cosignature time more than WITNESS_SKEW ahead of the checker's clock |
| bad_seal | A seal whose note does not verify, or whose size, at, before, heads or own time is not what the note and the tree give |
| bad_start | A first entry that is not the seal it must be, a range that starts at another size than the checker's own, an Until below the size, or a carried outside an opening or out of its bounds |
| seal_far | More than MAX_SCAN entries after the newest seal |
| bad_status | A status chain with a gap, no role of the checkpoint's size, or a role the tree contradicts |
| bad_chain | A chain page, a prev link, a sealed or a length that does not fit the map |
| index_stale | No seal within MAX_SCAN entries of the checkpoint |
| clock_unsynced | The kernel does not hold the clock synchronised, or its bound is above CLOCK_BOUND |
| clock_behind | The time is below the floor |

## Vectors

| Path | Holds |
| --- | --- |
| constants.tsv, sizes.tsv | The constants this contract owns, and the largest entry and wrapper of the vectors |
| keys.tsv, sigs.tsv | The test keys' verifier texts, and the stored signatures |
| `entry/<kind>.json`, `entry/<kind>.largest.json`, entry/refuse.tsv | An entry of each kind, the largest of each, a product advisory with versions and hashes, and bytes ParseEntry refuses |
| by.tsv, class.tsv, carry.tsv | One by of each form, one entry for each row of the class table, and which entries may carry carried |
| statement/ | A wrapper of each kind with its entry, statement.tsv, and refuse.tsv |
| hash.tsv, entryhash.tsv | Leaf, node, empty root and Hash |
| tree/ | The entries of a tree of 300, its tiles under tree/log, root.txt and proofs.tsv |
| note/, note.tsv | Notes and the result of verifying each |
| receipt/, receipt.tsv | A receipt of two entries of the tree with its note, and the refused receipts |
| chain/, chain.tsv | A small log with its map files and pages, and the cases |
| grind/ | A log of 33 chains that fill and split the buckets of the map |
| tombstone/, tombstone.tsv | A tombstone of each reason, and bytes that are refused |
| witness/, scan/, scan.tsv | The witness cases |
| clock.tsv, path.tsv, errors.tsv | One table each |

Every .tsv starts with a source line and a columns line. A refusal row names the code it gives.

## Constants

The rows this contract owns. constants.tsv holds the same rows, with durations in seconds. These are format bounds that every program must agree on. Rate limits are the hub's own settings and are not here.

| Name | Value | Meaning |
| --- | --- | --- |
| MAX_ENTRY | 2048 | Bytes of an entry |
| MAX_STATEMENT | 24576 | Bytes of a wrapper without a bundle |
| MAX_TEXT | 200 | Bytes of a reference and a workflow path |
| MAX_LISTED | 16 | Versions or hashes in an advisory |
| MAX_BLOCKS | 3 | File hashes in a quarantine |
| WITNESS_SKEW | 600 s | How far ahead of the checker's clock a time may stand |
| CLOCK_BOUND | 5 s | The largest error of a clock the kernel may report |
| SEAL_GAP | 600 s | Time between two seals for a delayed entry |
| SEAL_BOUND | 2048 | Entries after the newest seal before the hub logs another |
| MAX_SCAN | 4096 | Entries between an entry and the newest advancing seal before it that no tree may exceed, and the most a seal's index may stand above its size |
| PAGE_SIZE | 256 | Entries in a chain page |
| STATEMENT_LIFE | 3600 s | Life of a statement |
| PUBLISH_LIFE | 86400 s | Life of a publish statement |
| MAX_NOTE | 73728 | Bytes of a signed note |
| MAX_SIG_LINES | 16 | Signature lines of a note, the hub's and the cosignatures |
| MAX_KEY_NAME | 64 | Bytes of a key name |
| MAX_PROOF | 63 | Hash lines of a receipt's proof |
| MAX_RECEIPT | 77824 | Bytes of a receipt |
| MAX_BUCKET | 16 | Chains in a bucket file of the map of heads |
| MAX_STATUS | 64 | Status roles in one step |

It uses ROLE_EVERY and ROLE_LIFE of trust, and MAX_OWNER, MAX_NAME and MAX_VERSION of manifest. The largest entry of the vectors is 1727 bytes and the largest wrapper without a bundle 7782, as sizes.tsv says, and both are below their caps.

## Must be refused and must pass

| Rule | Vector |
| --- | --- |
| A seal with an at below the seal before, below the covered entry, or that is not the Required-th time | witness/seal-at-below-before, seal-at-below-covered, seal-at-lowest-of-two |
| A seal whose time is below at minus WITNESS_SKEW, and one at exactly that edge | witness/seal-time-below-at, pass-seal-time-at-skew |
| A cosignature time above 2^53 - 1, and one at that bound | note.tsv: refuse-cosig-time-over-53-bits, cosig-time-53-bits |
| A receipt over MAX_RECEIPT | receipt.tsv: refuse-over-cap |
| A host reading below Newest by more than WITNESS_SKEW, by exactly it, and below the floor | clock.tsv: the host rows |
| A seal right after a seal with the same size, or whose before is wrong | witness/seal-after-seal-same-size, seal-before-wrong |
| A first seal with evidence or a before | witness/seal-first-with-evidence, seal-before-on-first |
| carried outside an opening, out of its bounds, or on no stop | witness/carried-outside-opening, opening-carried-below-before, opening-carried-above-time, opening-carried-after-end, opening-carried-non-stop |
| A range whose first entry is not the Start seal, or that starts below the held size | witness/opening-first-not-seal, opening-other-note, opening-held-below, opening-not-recorded, opening-carried-after-end-saved |
| An Until below S, and an Until of -1 and of S | witness/opening-until-below, opening-until-zero, pass-opening-until-size, pass-opening-carried-stop, pass-opening-carried-cancel |
| A chain entry whose prev is stale, missing, or set on the first entry | witness/chain-prev-stale, chain-prev-missing, chain-prev-on-first, pass-chain-links |
| A first status role that names no saved status or a wrong one, a wrong second, and MAX_STATUS roles and one more | witness/status-first-no-prev, status-first-wrong, status-second-wrong, pass-two-status-roles, pass-status-at-cap, status-over-cap |
| A key recover with no signature, an owner signed by another key, a recover signed by the old key, and an entry from an unverified statement | statement/refuse.tsv: recover-unsigned, owner-signed-by-other-key, recover-signed-by-old-key, entry-unverified |
| A bundle tag that is hub, an operator, a key form, empty or has an id of 0 | statement/refuse.tsv: bundle-tag-* |
| A statement whose key is not the id of its pub | statement/refuse.tsv: owner-key-not-id-of-pub, recover-key-not-id-of-pub |
| Status roles that descend, repeat, stand below the saved size or above the new size, and a wrong cosigned | witness/status-descending, status-repeated, status-below-saved, status-above-size, status-cosigned-wrong, pass-status-cosigned-zero |
| A wrong sealed on the newest entry of the newest page, and on an older entry | chain.tsv: newest-sealed-wrong, older-sealed-wrong |
| A withdraw whose roles is a string, descends, repeats or is empty, and a product advisory with an empty list or with neither | entry/refuse.tsv: withdraw-roles-string, withdraw-roles-descending, withdraw-roles-repeated, withdraw-roles-empty, product-versions-empty, hashes-empty, product-neither |
| A quarantine with a free-text reason or blocks that are not ascending | entry/refuse.tsv: quarantine-free-reason, quarantine-blocks-descending |
| A tree smaller than the saved one, and one of the same size with another root | witness/rollback, fork-same-size |
| Required of 0, below 0 or above the witnesses, and too few witnesses | note.tsv: required-0, required-negative, required-over-witnesses, cosigned-1-need-2 |
| A note over MAX_NOTE or MAX_SIG_LINES, a duplicate hub or cosigner line, non-canonical base64, a bad key name, an extra body line, a bad size or root, CRLF | note.tsv refuse rows |
| One key under two names, and the hub key as a witness | note.tsv: same-key-two-names-need-2, hub-key-as-witness |
| A proof over MAX_PROOF lines, a leading zero in the index, an extra over MAX_ENTRY | receipt.tsv |
| A bucket of more than MAX_BUCKET chains, and one of exactly that many | grind/ |
| A tile level above 6, and an index past its bound | path.tsv |
| A sealed that is the seal's size | chain.tsv: sealed-is-size |
| A workflow path outside the directory, with another extension, a sub-directory or a space | entry/refuse.tsv |
| A heartbeat log, many stops with no cosignature, more than MAX_SCAN reservations, two seals naming one note | witness/pass-heartbeat, pass-two-seals-one-note. The large cases are in the tests below |

## Tests that vectors cannot hold

- A seal that names an old note again does not reset the count of MAX_SCAN: a tree of MAX_SCAN entries and more after the newest advancing seal is seal_far, however many seals that reuse a note stand among them.
- VerifyChain on a chain of more than PAGE_SIZE entries reads the two seals of the newest page only, and the count of requests does not grow with the number of seals.
- A tree of more than 2 times SEAL_BOUND stops with no cosignature, and more than MAX_SCAN reservations before the first cosignature, pass the step. The files are too large for vectors.
- A chain set that splits the map of heads twice, so a node file stands at the third level.
- A witness whose clock floor holds a read entry time of now plus WITNESS_SKEW: Now still gives the time, since only its own cosignatures count.
- A proof of exactly MAX_PROOF lines, since no vector tree is deep enough.
- The state of Resume equals the state of a replay, except Newest and the older Openings, on a log built by the test.
- A Step from a saved state gives the result of a replay from 0, over every split of a log built by the test, which holds Times, Open and Floor to the rules.
- A seal whose index minus size is MAX_SCAN passes and one at MAX_SCAN + 1 is bad_seal, over a log of that length.
- derive.py checks the largest entry and statement against the constants, and holds a model of the witness step and of note parsing that agrees with every case.

## Decided here

- A tile has width 256 and an entry bundle holds 256 entries. A proof has no length cap of its own beyond MAX_PROOF: it must be consumed exactly.
- The entry kinds are frozen once public, so nothing is reserved: cosigners, cites and the also list are gone, since nothing reads them. A key recover has no cosigners field, and an entry that has one is bad_entry, never later (entry/refuse.tsv: cosigners-field).
- An entry that does not link never stands in a cosigned log, since the hub and the witness refuse it. bad_link is only what the ledger gives a fact list that the hub did not build: the fold still judges every fact it is given, and a bad_link fact is not part of the chain.
- A cancel of a revoke, a withdraw or a quarantine is carried like a stop. This amends the keep class of decision 173, which has no class here.
- A key recover and an owner with a key are signed by the new key, since a login alone cannot show that the asker holds it, and its key is the id of the pub in the statement.
- A key recover waits DELAY_ADD and an own key cancels it, as ledger.md says, so the rule of the log and of the ledger are one.
- A seal's size is at least its index minus MAX_SCAN, so a witness keeps the times of MAX_SCAN + 1 entries and never reads below its saved size.
- The witness refuses a chain entry that does not link, so an entry that readers ignore never stands in a cosigned log.
- Status roles link by hash, and the witness keeps its openings and chain heads in its state, so a step reads only its new entries.
- Resume takes the status role bytes and reads them through Parse until trust/role exists.
- A note is at most MAX_NOTE bytes, and every line and name has its own cap.
- The first seal has size 0, at 0 and no evidence.
- There are no day budgets in the log. The log checks format and order. The hub's rate limits are its own settings.
- A tree smaller than the saved one is rollback, and the same size with another root is fork.
- The map of heads splits a bucket of more than MAX_BUCKET chains by the next byte, so grinding names costs the attacker and nobody else.
