# Transparency log

| Item | Value |
| --- | --- |
| Package | translog, with sub-packages translog/note and translog/clock |
| Imports | canon, hybrid, manifest (names, versions, the hash form), trust/role (the bytes of a status role), golang.org/x/mod/sumdb for notes and tiles. note and clock import the standard library and hybrid only |
| Vectors | testdata/log: derive.py computes every file with its own code. sigs.tsv keeps the signatures it made, since ML-DSA signing is hedged |
| Why | The log is the source of truth. What is in it, who asked and what a second building has checked must be bytes that anyone can replay |

Every example here is canonical JSON with its hashes and base64 cut short. The vectors hold whole ones.

## API

```go
package translog

type Entry struct{ /* the fields below */ }
type Statement struct{ /* the statement value and its signatures */ }
type Role string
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
    Room   int64
    Hash   string
}
type Counts struct {
    Day      int64
    Counted  int
    Own      int
    Plain    int
    Disputed int
}
type Tombstone struct {
    Entry  string
    Reason string
    Index  int64
}
type WitnessState struct {
    Last     Checkpoint
    Epoch    int64
    Newest   int64
    Seal     int64
    SealSize int64
    SealAt   int64
    Heads    map[string]Head
    Day      Counts
    Status   string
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
func Budget(day Counts, room int64, e Entry) (Counts, int64, error)

type Witness struct {
    State     WitnessState
    Files     Fetcher
    Hub       []KeyRange
    Witnesses Witnesses
    Now       int64
}
func (w Witness) Step(next Checkpoint, status [][]byte) (WitnessState, error)
func Resume(seal int64, c Checkpoint, f Fetcher, status []byte) (WitnessState, error)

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
}
func Kernel() (Reading, error)
func Now(r Reading, floor int64) (int64, error)
```

- A hub or witness range is over tree sizes: the key signs a checkpoint of size n when From is at most n and n is below To. An operator, release or account key's range is over entry indexes in the same way. To is 0 while a range is open. Start is set only on a hub range that replaced another (A new hub key). Until is 0 when the root gives none.
- Class is stop, own or counted. Counts.Day is the UTC day as whole days since 1970-01-01. PathKind has one value for each row of the path table.
- Role is the role of a key in the trust bundle: account, operator, release or job. Verify records the role of the wrapper's key, and Entry refuses a statement that Verify has not accepted. Resume takes the bytes of the status role of the checkpoint's size, since nothing else tells it where that file is.
- Statement.Entry is the one place that turns a statement into an entry. It gives every field but prev, with by from the signature that verified, or from tag when a login asked.
- Parts is declared here and nowhere else. CIPublisher is the one builder of the publisher string.
- Path is the one place that builds a path of the read API. Budget is the one rule for the counts of the log. Class is the one list of which entries stop something.
- note builds and checks the bytes of signed notes from fixed-size fields. clock is the one reader of time. The key process links these two and no other part of translog.

## Hashing

- The leaf hash of an entry is SHA-256 of the byte 0x00 and the entry's bytes. The node hash is SHA-256 of the byte 0x01, the left hash and the right hash. The hash of an empty tree is SHA-256 of zero bytes.
- The root of n leaves is the Merkle tree hash of RFC 9162 section 2.1.1: one leaf is its own root, and n above one splits at k, the largest power of two below n, into the left k and the right n minus k.
- The Hash of an entry is the hash form of the manifest contract over its bytes: sha256: and 64 lowercase hex digits of SHA-256, with no 0x00 byte in front. A leaf hash and a Hash of one entry therefore differ.
- hash.tsv holds the empty root, a leaf and a node. entryhash.tsv holds a Hash.

## Tiles and proofs

The tiles are the C2SP tlog-tiles with height 8, so a full tile holds 256 hashes of 32 bytes, with these Rattlery choices.

- The paths sit under log/. A hash tile of level L and index N is log/tile/L/N. An entry bundle is log/tile/entries/N. A partial tile with W entries, W from 1 to 255, adds .p/W after N. A full tile has no suffix.
- N is written in groups of three digits, each group but the last with an x in front: 0 is 000, 1234067 is x001/x234/067. There is no other zero padding, and a level has no leading zero.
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
| carried | The signer | Only on a stop that is logged again after the hub key was replaced: the time of the entry it stands for |
| time | The signer | Seconds. Never lower than the entry before |
| evidence | The signer | The hash of the canonical bytes of the statement value that asked for it. For a seal, the hash of the cosigned note it cites. For any other hub entry, the hash of the entry's own canonical bytes without evidence, prev and time |
| by | The signer, from the evidence it verified | Who asked |
| prev | The signer | The Hash of the previous entry of the same chain. Absent on the first of a chain, and on order and seal |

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

- A key id is 64 lowercase hex digits. A tag is a hash in the hash form. Ids are decimal without a leading zero. The workflow path is 1 to MAX_TEXT bytes of the characters a workflow path may hold.
- A publisher is the first or the second form, whole, so the by of a publish and the publisher string compare as bytes.
- The tag of an owner is the tag in the by of its owner entry. An owner that the operator reserved has none, and no login can act on it.
- ParseEntry checks the grammar of by and nothing about which kind may carry which form. That table belongs to the ledger contract.

| Kind | Fields besides the common ones |
| --- | --- |
| owner | owner, key. The operator's reservation has no key |
| key | owner, op (add, revoke, recover), key. Optional from for revoke, optional cosigners for recover |
| bind | name, op (add, remove), publisher |
| cancel | owner, target, of. Optional cites, optional cosigners |
| policy | owner or name, op (hold, unhold, release, recover). version for release, value (login, key) for recover. Optional cosigners for recover with the value key |
| publish | name, version, manifest |
| recheck | name or product, version, manifest, result (match, differ, error), job, builder |
| label | name or owner, optional version, label (yanked, disputed, impersonation), op (set, clear), reason, ref. Optional cites |
| withdraw | name, version, roles |
| quarantine | name and version, or owner alone. reason, ref, blocks |
| advisory | name or product, versions, ref |
| release | product, version, commit, checksums |
| order | op (freeze, thaw, clear), reason, ref. since for freeze, from and to for clear |
| seal | size, at, heads. Optional before |

Closed values and units:

- owner is valid when manifest.ParseName accepts owner and "/x" joined. name and version are the manifest forms. product is rtly, toolchain, checker or rattleryd.
- reason of a quarantine is secret, privacy, legal, malware, illegal or not-a-package. Any other reason is 1 to MAX_TEXT bytes.
- ref is an https:// address of at most MAX_TEXT bytes from `a-z A-Z 0-9 . _ ~ / : - % # ? = &`.
- manifest, checksums, heads and target are hashes. cites is 1 to 2 entry hashes. blocks is at most MAX_BLOCKS file hashes, ascending, and is empty unless the reason is privacy, legal, malware or illegal. A quarantine always has blocks, an empty list when it blocks nothing. A quarantine of a whole owner has none.
- cosigners is 1 to 2 key ids on a recovery and exactly one on a cancel or a policy, ascending and distinct.
- of is add, recover, unhold, rule, revoke or withdraw. from, since, and from and to of a clear are log indexes. A range holds from and not to. size of a seal is a tree size, and before is the log index of the seal before it, absent on the first seal. time, at and carried are seconds.
- roles is output, proof or both, ascending. job is 32 lowercase hex digits. builder is 1 to 64 bytes of a-z 0-9 and the hyphen. commit is 40 or 64 lowercase hex digits. versions is 1 to MAX_LISTED manifest versions.
- label is yanked, disputed or impersonation. reason and ref are required on a label.

The largest entry of each kind is `entry/<kind>.largest.json`, built with every field at its longest. The largest of all is an advisory with MAX_LISTED versions of MAX_VERSION bytes, and MAX_ENTRY is above it.

## Classes

Class reads the entry's bytes and nothing else. class.tsv holds one entry for each row, with its class.

| Class | Entries |
| --- | --- |
| stop | key revoke. bind remove. A cancel whose of is add, recover, unhold or rule. policy hold. policy recover with the value key. A label with set. quarantine. advisory. order freeze |
| own | Any other entry whose by is hub, a job key, the operator key or the release key |
| counted | Every other entry |

A stop ends a right, a wait or a file. A reader may act on one before the witness has seen it. Nothing else is ever treated so.

## Chains

Every entry but order and seal belongs to one chain: `owner/<owner>` for an entry with owner or with name (its owner part), and `product/<product>` for one with product. Chain gives that name, or the empty string. An entry whose prev is not the head of its chain at that point is not part of the chain and has no effect.

## Statement, format 1

The wrapper is canonical JSON of at most MAX_STATEMENT bytes without a bundle. The cap for a wrapper with a bundle belongs to the keyless contract.

```json
{"format":1,"key":"3f9a...","sig":"MEUC...","statement":{"expires":1797814800,"format":1,"kind":"bind","name":"acme/geometry","op":"add","pub":"q83v...","publisher":"key:77b2..."}}
```

| Wrapper | Fields besides format and statement |
| --- | --- |
| Signed by a key | key, sig |
| Signed by several keys | key, sig, and also: 1 to 2 objects with key and sig, ascending by key |
| Signed in CI | bundle, the Sigstore bundle in base64 |
| Not signed | None. A cancel by login only |

- key is a key id. sig is the base64 of a hybrid signature of 3373 bytes. The keys in also are exactly the keys in the statement's cosigners, and none of them is key. ParseStatement refuses anything else, so one key never counts as two.
- Every signature is over the canonical bytes of the statement value, under the statement context of hybrid. A bundle binds the SHA-256 of the same bytes.
- The value holds expires, format, kind, the fields of that kind which the asker decides, and pub. pub is the base64 of a public key and is present for exactly: owner with a key, key add and recover, bind add whose publisher is a key form, and recheck. For a recheck, pub is the job key and is compared with the wrapper's key. A recheck also carries toolchain, a hash, and files, an object from role name to hash. Neither is in the entry.
- Verify checks every signature with the key table of the caller and records the role of the wrapper's key. A signature that does not verify, or a key the table does not know, is bad_statement.
- Entry gives by as follows. A wrapper with a bundle gives the publisher string of the CI identity. An unsigned wrapper gives login: and tag. An owner statement with a key, and a recovery with fewer than 2 cosigners, give login: and tag. Anything else gives the prefix of the key's role (key for an account key, operator, release, job) and the wrapper's key id.
- evidence is the Hash of the canonical statement value inside the wrapper.
- Entry needs now at most expires, and expires at most now plus STATEMENT_LIFE, or PUBLISH_LIFE for a publish. A carried stop is judged at its carried in place of now. Anything else is bad_statement.
- statement.tsv holds a wrapper of each kind, the role of its key, the tag and now given to Entry, and the entry file it must give.

## Checkpoint and cosignature

The C2SP checkpoint, with origin rattlery.dev/log/v1 and three body lines, in the signed-note format.

```text
rattlery.dev/log/v1
<size in decimal, no leading zero>
<root in base64>

— <key name> <base64 of key hash, then signature>
```

- The body is the three lines, each ending in a line feed. A note is the body, a blank line, and one or more signature lines. A signature line is U+2014, a space, the key name, a space, and the base64 of the line's bytes, then a line feed. No extension line exists.
- The hub's key name is the origin. Its line holds the 4-byte key hash and the 3373-byte signature over the body, under the checkpoint context of hybrid.
- A cosignature line holds the 4-byte key hash, an 8-byte big-endian time in seconds, and the 3373-byte signature. It is made over the bytes of the line cosignature/v1, a line feed, the line time and the decimal time, a line feed, and then the body, under the cosignature context of hybrid.
- A cosigned note is the hub's line first and then the cosignature lines in ascending order of key name by bytes. Assemble builds it.
- The text form of a key is the key name, +, the key hash as 8 hex digits, +, and the base64 of the byte 0xff, the type name and the public key bytes. The key hash is the first 4 bytes of SHA-256 of the key name, a line feed, the byte 0xff, the type name and the public key. The type names are rattlery.dev/mldsa65-ed25519/v1 for the hub and rattlery.dev/cosignature-mldsa65-ed25519/v1 for a witness. ParseKey refuses any other type name. keys.tsv holds the test keys.
- Where Rattlery differs from C2SP: the signature algorithm is the hybrid one and not Ed25519 or ML-DSA alone, the type bytes and names are Rattlery's own, and the cosignature message is the text form of C2SP signed under the hybrid contexts.

Verify order for VerifyCheckpoint, each step before the next:

1. The note parses: the body, the blank line, at least one line, no extra bytes and a size with no leading zero. Failure is bad_note.
2. The hub's line is present and verifies under a hub key whose range holds the size. Failure is bad_note.
3. Each cosignature line whose key hash and name match a known witness key whose range holds the size is verified. A known key with a signature that does not verify is bad_note. A line of a key nobody knows is ignored.
4. A verified cosignature with a time above now plus WITNESS_SKEW is time_ahead.
5. Fewer than Required distinct witnesses is bad_note.

VerifyHub does steps 1 and 2 only. note.tsv holds each note with the number of witnesses it needs and now.

When a hub key is replaced at the cosigned size S, the old range ends at S + 1 and the new one starts there. So the checkpoint of size S stays valid under the old key.

## Seal and the map of heads

A seal tells a reader the head of a chain from the witnessed log, and carries the witness's time into the log.

- heads is the root of a map from chain name to the chain's length, its room for stops and the Hash of its head, over every entry before the seal itself.
- The map has two fixed levels of 256. A chain's bucket is the first two bytes of the SHA-256 of its name, the first byte for the root node and the second for the child. A bucket file has one line for each chain: the chain, a space, the length, a space, the room, a space, the Hash, a line feed. Lines are in bytewise order of the chain name. A node file has 256 lines, each the hash of one child in the hash form, in order of the byte. A bucket with no chain has no file, and its hash is the hash of zero bytes. A child node whose 256 hashes are all that one has no file, and its hash is the hash of the file of 256 such lines. Each file is named by the hash of its own bytes. heads is the hash of the root node's file, and with no chain at all it is the hash of a root node file whose 256 lines are all the hash of the empty child node.
- The length of a chain is its number of entries, and its room is STOP_ROOM plus its counted entries less the stops of keys, publishers and logins taken from it (The budget).
- size and at are the tree size and the time of one cosigned note, and evidence is the hash of that note's bytes. The note holds the hub's line and the cosignature lines of exactly Required witnesses, and at is the lowest of their times.
- Before the first cosignature a seal has size 0, at 0, and no evidence. Its heads is the root of the empty map.
- size and at are never below those of the seal before, and size is at most the seal's own index. Two seals may name one note.
- A seal covers the entries below its size. A wait counts from the lower of at and the seal's own time. The first seal covering an entry is the one whose size is above the entry's index while the size of the seal its before names is not.
- No tree holds more than MAX_SCAN entries after its newest seal. A seal comes after an entry that is not a seal, or has a higher size than the seal before.
- A reader proves a chain against a checkpoint of size N with VerifyChain: take the newest seal below N and prove it, walk the map to the chain's line, read the chain's pages and check each prev link from the head back to the first entry and the length, then read the entries from the seal to N from the bundles, proved against the checkpoint, and append those that extend the chain. A source with no seal within MAX_SCAN entries of N is index_stale. A page that does not link or does not give the length is bad_chain.
- The chain vectors are in chain/: the log, a note, the heads files, the pages, and chain.tsv for the cases.

## Receipt, chain page and tombstone

- A receipt is the C2SP tlog-proof: the line c2sp.org/tlog-proof@v1, the line extra and the base64 of the entry, the line index and the index, the proof hashes in base64 one to a line, a blank line, and then the cosigned note.
- A chain page is canonical JSON: chain, entries (each with entry as base64, index, and sealed when a seal covers it), format 1 and page. A page holds PAGE_SIZE entries, and its name is Path with the chain and the page number. index and sealed are hints that a reader proves.
- A tombstone is canonical JSON with entry, format, reason, tombstone (the text rattlery.dev/tombstone/v1) and, for blocked only, index. reason is withdrawn, quarantined or blocked. ParseTombstone refuses anything else.

## Paths

Path builds the path of a read file, with parts as decimal or text arguments, and gives the empty string for a part that does not fit. A hash part is 64 lowercase hex digits. A number is decimal without a leading zero.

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
| heads, evidence, receipt, cache, blob | hash | `<kind>/sha256/<hex>` |
| chain | chain, page | `chain/<chain>/<page>`, with a chain of `owner/<owner>` or `product/<product>` |
| package | owner, name | `package/<owner>/<name>.json` |
| owner | owner | `owner/<owner>.json` |
| search | prefix | `search/<prefix>.json` |

- owner and name follow the manifest forms. The prefix is 1 to 104 bytes of a-z 0-9 and the hyphen with at most one slash.
- path.tsv holds each kind and the refusals.

## The clock

- Kernel reads the kernel's clock with its own state: whether it holds the clock synchronised, and its bound on the error.
- Now gives the time only when the kernel holds it synchronised, the bound is at most CLOCK_BOUND, and the time is not below the floor. Otherwise it gives clock_unsynced for the first two and clock_behind for the third, checked in that order.
- The floor is the newest entry time the caller has cosigned or appended.

## The budget

Budget takes the day's counts, the room of the entry's chain and the entry. It gives the new counts and the new room, or over_budget. The day is the UTC day of the entry's time. An entry of a later day starts the counts from zero, and an entry of an earlier day is time_fell.

- At most MAX_ENTRIES_DAY counted entries in a day. At most MAX_ENTRIES_DAY other entries in a day whose by is hub, a job key, the operator key or the release key, seals aside. A stop of hub or the operator key is in that count.
- At most MAX_LOGIN_RECOVERIES_DAY recoveries with no cosigner, which count as counted ones as well, and at most MAX_DISPUTED_DAY disputed labels set by hub.
- A stop that a key, a CI identity or a login asks meets no count of a day. It needs a room of at least 1 and takes one. A counted entry adds one to the room. Every other entry leaves it. order and seal have no chain, so no room.
- A count of N accepts up to N entries, and the next is over_budget. No count is ever given back.
- budget.tsv holds each rule. A row has the counts as day, counted, own, plain and disputed.

## The witness step

Step decides whether a witness may cosign. The hub runs it before it copies anything to a public store, and the audit runs it over the log. It is a function of the log, of files named by their hash and of the trust bundle.

The checks run in this order, and the first to fail gives the code.

1. The saved tree is a prefix of the new one: the root at the saved size equals the saved root. Otherwise fork.
2. For each new entry in index order:
   1. It parses. Otherwise bad_entry.
   2. Its time is not below the entry before: time_fell. Its time is at most Now plus WITNESS_SKEW: time_ahead.
   3. A seal's at is at most Now plus WITNESS_SKEW: time_ahead.
   4. A seal's note is read by the hash in evidence and checked as VerifyCheckpoint does, with Required witnesses. Its size is the seal's size, its root the tree's root at that size, and its time at. The seal's size and at are not below the seal before, its before is the index of that seal, its size is at most its own index, and its heads is the root the checker computed over the entries before it. A seal right after a seal needs a higher size. Any failure is bad_seal.
   5. carried is valid only in an opening. Otherwise bad_start. The first entry of a log with no saved tree is the seal with size 0, at 0 and no evidence, and of a range with a Start the seal of its Start. Otherwise bad_start.
   6. Budget holds, and the chain's room is not spent: over_budget.
   7. The entries after the newest seal are at most MAX_SCAN. Otherwise seal_far.
3. The status roles since the saved tree form one chain with no gap. The newest has the new size. Each one's root is the tree's root at its size and its heads is the map the checker computed itself at that size. A gap, a missing role of the new size, a wrong root or a wrong map is bad_status. A role that contradicts the tree proves the signer hid an entry.

A role's bytes are the business of trust/role. The vectors hold the fields only: size, root, cosigned, heads and prev. prev is chain when the role names the hash of the role before, none when it names nothing and wrong when it names another. The harness builds the bytes with role.Build.

Every witness case is a directory of `witness/<name>:` case.tsv with now, want, saved, size, root and saved root, log with one entry on each line up to size, `notes/<hex>` for each cosigned note by the hash of its bytes, and status.tsv. scan/log is the log of the scan cases, a seal and then only filler entries, and scan.tsv names the sizes.

The state of Resume equals the state of a replay to the same point. A replay starts at the first entry with an empty state. Resume starts at a seal, proves it, loads every chain's head from its map, counts the day from the entries of the seal's UTC day and takes up the status chain at the role it is given.

## A new hub key

A root that replaces the hub key closes the old range at S + 1 and gives the new range a Start. S is the size the required witnesses last cosigned, and Start names a note of that size. Whatever the old key signed above S is no part of the log. Under the new key:

- The entry at index S is a seal, the opening seal. Its evidence is the Start note and its size is S.
- Right after it come the carried stops: every stop that a key, a publisher or a login asked and that stood above S in the old tree, in their old order, each built again from its evidence with a new time and prev, and with carried set to its old time. Seals may stand among them. The opening ends at the first entry that is neither a seal nor carried. carried is valid nowhere else.
- carried is at least the time of the entry at index S - 1 and at most the entry's own time.
- A stop that the ledger refuses on the chain as it stands at S is not carried. A stop at or above Until in the old tree, when Until is set, is not carried.
- A carried stop meets no count and takes room as any stop does.
- A checker accepts the opening only at the size it holds itself. A range that starts at another size is bad_start.

## Errors

Closed, with one meaning each. errors.tsv holds a refusal for each.

| Code | Meaning |
| --- | --- |
| bad_entry | Not an entry of format 1: size, canon, a field, a value or a by |
| bad_statement | Not a statement of format 1, a signature that does not verify, or a life that does not hold |
| bad_note | A note, a key or a signature line that does not parse or verify, or too few witnesses |
| bad_proof | An inclusion or consistency proof that does not hold |
| fork | A tree that does not extend the saved one |
| time_fell | An entry time below the entry before, or a day below the day of the counts |
| time_ahead | An entry time, a seal's at or a cosignature time more than WITNESS_SKEW ahead of the checker's clock |
| bad_seal | A seal whose note does not verify, or whose size, at, before or heads is not what the note and the tree give |
| bad_start | A first entry that is not the seal it must be, a range that starts at another size than the checker's own, or a carried outside an opening |
| seal_far | More than MAX_SCAN entries after the newest seal |
| over_budget | A count of the day or a chain's room is spent |
| bad_status | A status chain with a gap, no role of the checkpoint's size, or a role the tree contradicts |
| bad_chain | A chain page, a prev link or a length that does not fit the map |
| index_stale | No seal within MAX_SCAN entries of the checkpoint |
| clock_unsynced | The kernel does not hold the clock synchronised, or its bound is above CLOCK_BOUND |
| clock_behind | The time is below the floor |

## Vectors

| Path | Holds |
| --- | --- |
| constants.tsv | The constants this contract owns |
| keys.tsv, sigs.tsv | The test keys' verifier texts, and the stored signatures |
| `entry/<kind>.json`, `entry/<kind>.largest.json`, entry/refuse.tsv | An entry of each kind, the largest of each, and bytes ParseEntry refuses |
| by.tsv, class.tsv | One by of each form, and one entry for each row of the class table |
| statement/ | A wrapper of each kind with its entry, statement.tsv, and refuse.tsv |
| hash.tsv, entryhash.tsv | Leaf, node, empty root and Hash |
| tree/ | The entries of a tree of 300, its tiles under tree/log, root.txt and proofs.tsv |
| note/, note.tsv | Notes and the result of verifying each |
| receipt/ | A receipt of two entries of the tree, with its note |
| chain/, chain.tsv | A small log with its map files and pages, and the cases |
| tombstone/, tombstone.tsv | A tombstone of each reason, and bytes that are refused |
| witness/, scan/, scan.tsv | The witness cases |
| budget.tsv, clock.tsv, path.tsv, errors.tsv | One table each |

Every .tsv starts with a source line and a columns line. A refusal row names the code it gives.

## Constants

The rows this contract owns. constants.tsv holds the same rows, with durations in seconds.

| Name | Value | Meaning |
| --- | --- | --- |
| MAX_ENTRY | 2048 | Bytes of an entry |
| MAX_STATEMENT | 24576 | Bytes of a wrapper without a bundle |
| MAX_TEXT | 200 | Bytes of a reason, a reference and a workflow path |
| MAX_LISTED | 16 | Versions in an advisory |
| MAX_BLOCKS | 3 | File hashes in a quarantine |
| WITNESS_SKEW | 600 s | How far ahead of the checker's clock a time may stand |
| CLOCK_BOUND | 5 s | The largest error of a clock the kernel may report |
| SEAL_GAP | 600 s | Time between two seals for a delayed entry |
| SEAL_BOUND | 2048 | Entries after the newest seal before the signer logs another |
| MAX_SCAN | 4096 | Entries after the newest seal that no tree may exceed |
| MAX_ENTRIES_DAY | 50000 | Entries of a class in one UTC day |
| PAGE_SIZE | 256 | Entries in a chain page |
| STOP_ROOM | 3 | Room for stops a chain starts with |
| STATEMENT_LIFE | 3600 s | Life of a statement |
| PUBLISH_LIFE | 86400 s | Life of a publish statement |
| MAX_LOGIN_RECOVERIES_DAY | 20 | Recoveries with no cosigner in a day |
| MAX_DISPUTED_DAY | 10 | Disputed labels in a day |

It uses ROLE_EVERY and ROLE_LIFE of trust, and MAX_OWNER, MAX_NAME and MAX_VERSION of manifest.

## Tests that vectors cannot hold

- A tree of more than 2 times SEAL_BOUND stops with no cosignature, and more than MAX_SCAN reservations before the first cosignature, pass the step. The files are too large for vectors.
- A day over each budget at its real size, and a chain with one stop more than its room.
- The state of Resume equals the state of a replay, on a log built by the test.
- A hub key range with a Start and its carried stops, a seal whose at is below the seal before, and a seal right after a seal with the same size.
- derive.py checks the largest entry and statement against the constants.

## Decided here

- A tile has width 256 and an entry bundle holds 256 entries. A proof has no length cap of its own: it must be consumed exactly.
- A recovery needs the Role of a key from a table, so Statement has Verify and Role, and Resume takes the status role bytes.
- A note has no cap of its own beyond the hub's line and the witnesses' lines it holds.
- The first seal has size 0, at 0 and no evidence.
