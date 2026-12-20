# Trust

| Item | Value |
| --- | --- |
| Package | trust, with the sub-package trust/role |
| Imports | canon, hybrid, translog. trust/role imports the standard library only |
| Vectors | testdata/trust |
| Why | A client holds one key that it was built with. Everything else it trusts is a file that this key, or the key that key names, has signed |

This contract fixes the files that carry trust, and the walk that a client makes over them. A client that follows it can start with one root and be told, safely, which hub keys, witnesses and sources are current.

## The chain

| Link | What it is | Signed by |
| --- | --- | --- |
| Root | One key set, built into the client. The root file lists the root key and the hub key | The root key, and the one before it when the root key changes |
| Targets | The hashes of trust.json and sigstore-root.json | The root key |
| trust.json | Hub, operator, release and witness keys with their ranges, the CI issuers and the sources | Named by the targets |
| Timestamp, snapshot, status | The three files that say what is current. They share one version and one end time | The hub key |
| Checkpoint | The log's newest cosigned head | The hub key and the witnesses |

The root has one key set, a hybrid pair of ML-DSA-65 and Ed25519. It has no end date. It is replaced at any time by a new root that the old root key signs. There is no threshold.

## Go API

```go
package trust

type State struct {
    Built      int64
    Checkpoint *translog.Checkpoint
    Cosigned   int64
    Epoch      int64
    Expires    int64
    Fresh      int64
    Root       []byte
    Start      string
    Status     []byte
    Targets    int64
    Trust      []byte
    Version    int64
}

type Bundle struct {
    Hub          []translog.KeyRange
    Operator     []translog.KeyRange
    Release      []translog.KeyRange
    Witnesses    translog.Witnesses
    Epoch        int64
    Sources      []Source
    Issuers      []string
    Workflow     string
    SigstoreRoot []byte
    Status       []byte
    Stale        bool
}

type Source struct{ Blob, Read, Write string }

type Fetcher interface {
    translog.Fetcher
}

var ErrNotFound error

func Adopt(saved, builtin []byte, built int64) (State, error)
func Update(st State, f Fetcher, now int64) (State, error)
func Load(saved []byte, now int64) (Bundle, error)
func (b Bundle) Fresh() error
func (b Bundle) Holds(role, keyID string, index int64) bool
func (b Bundle) CheckSigstore(file []byte) error
func (s State) Encode() []byte
func ParseState(data []byte) (State, error)
func ParseTrust(data []byte, root Root) (Trust, error)
func ParseRoot(data []byte) (Root, error)
func Sign(signed []byte, signers ...hybrid.Signer) ([]Signature, error)

package role

type File struct {
    Hash    string
    Length  int64
    Version int64
}

type Fields struct {
    Version, Expires, Cosigned, Size    int64
    Root, Prev                          string
    Heads, Notices, Trust, Sigstore     File
    Targets, Status, Snapshot           File
}

func Build(kind string, f Fields, signers ...hybrid.Signer) ([]byte, error)
func Parse(kind string, data []byte) (Fields, Signature, []byte, error)
```

- Root, Trust and Signature are the parsed forms of a root file, a trust.json and one signature entry. A Bundle is built from a Trust and holds no more than it.
- kind is timestamp, snapshot, status or targets. Build gives the one byte string for the fields, signed under the tuf context of hybrid. Parse refuses anything that Build would not give, so there is one spelling of each file.
- Sign signs the canonical bytes of a signed value under the tuf context, one signature for each signer, ascending by key id. The offline tool uses it for the root and targets files.
- trust and trust/role import no os, net, os/exec, syscall or unsafe, so both build for GOOS=js GOARCH=wasm. Time, files and the network come in as arguments.
- A State is never changed in place. Update gives a new one and the caller saves its Encode. Load gives a Bundle from a saved state. A caller that takes anything new from a stale Bundle calls Fresh first.
- Fetcher is the one of translog with one more rule: a path that is not there gives ErrNotFound, and any other fault gives its own error, which Update passes up unchanged.

## Files

| Path | What |
| --- | --- |
| `trust/N.root.json` | The root of version n, for n above 1 |
| trust/root.json | The newest root. A client never reads it |
| trust/targets.json | The targets role |
| trust/snapshot.json, trust/timestamp.json, trust/status.json | The online roles |
| trust.json | The trust file |
| sigstore-root.json | The trusted root of the keyless service |
| log/checkpoint | The newest cosigned checkpoint, a signed note of translog |
| notices.json | Notices. A client does not read it |

Every JSON file is canonical (canon) and ASCII. A reader refuses any other bytes of it with the code of its file.

## Root, format 1

```json
{"signatures":[{"keyid":"3f9a...","sig":"MEUC..."}],"signed":{"_type":"root","consistent_snapshot":false,"keys":{"3f9a...":{"keytype":"mldsa65-ed25519","keyval":{"public":"q83v..."},"scheme":"mldsa65-ed25519-sha512"}},"roles":{"root":{"keyids":["3f9a..."],"threshold":1}},"spec_version":"1.0","version":2}}
```

- signed has exactly these members. It has no expires.
- roles has exactly root, targets, snapshot, timestamp and status, each with one key id and threshold 1. root and targets name the root key. snapshot, timestamp and status name the hub key. The two keys differ, and keys holds exactly these two.
- A key id is the hybrid key id of the public key, and the public key is canonical base64 of 1984 bytes.
- signatures holds one or two entries, ascending by key id, each of 3373 bytes in canonical base64. The signed bytes are the canonical bytes of the signed value, under the tuf context.
- The root built into a client is self-signed: exactly one signature, by its own root key.
- Root n+1 follows root n when its version is n plus 1 and it carries exactly the signatures of the old root key and of its own root key, which is one signature when they are the same key. Each verifies under its own key. A root does not change the hub key without a new version, and a new version is how the hub key changes.
- A client walks the chain: it asks for `trust/N+1.root.json` from its own version, accepts each file that follows, and stops at the first not found, or after MAX_ROOT_STEPS files. It does not check the time of a root.

## Targets, format 1

The targets role is signed by the root key and has no end date. It names trust.json and sigstore-root.json by SHA-256 and length. Its version only rises.

## Online roles

The hub signs three roles with one key. They carry one version and one expires, which is the time of signing plus ROLE_LIFE. A role is built by role.Build and by nothing else.

- The timestamp names the snapshot and gives cosigned, the size of the checkpoint the hub has in log/checkpoint.
- The snapshot names the status and the targets, each with its version.
- The status is a targets role with two files: heads.json, which stands for log/checkpoint (its hash and length are those of the note, and custom holds cosigned, prev, root and size), and notices.json. size is the hub's newest size, and cosigned the size of the checkpoint. prev is the hash of the checkpoint note before, and of zero bytes for the first.
- The hub writes a new version about every ROLE_EVERY, even when nothing changed.
- When the hub key is replaced, the first status of the new range carries the new key's version, at least start.version in trust.json.

Fields and the exact templates are in role/ and role.tsv. Every file there that is good is the one byte string of its Fields.

## trust.json, format 1

```json
{"format":1,"hub":{"epoch":1,"keys":[{"from":0,"key":"..."}],"origin":"rattlery.dev/log"},"keyless":{"issuers":["https://token.actions.githubusercontent.com"],"root":"sha256:..."},"operator":{"keys":[{"from":0,"key":"..."}]},"release":{"keys":[{"from":0,"key":"..."}],"workflow":"ci:github:4401122/812345678:.github/workflows/release.yml@refs/tags/v*"},"sources":[{"blob":"https://blob.example/","read":"https://read.example/"}],"witnesses":{"keys":[{"from":0,"key":"...","name":"rattlery.dev/witness/1"}],"required":2}}
```

ParseTrust gives bad_trust for anything below.

- It is canonical, at most MAX_TRUST bytes, with exactly these members and no null. format is 1.
- hub has epoch 1 or above, origin rattlery.dev/log and 1 to MAX_RANGES key ranges. A range has from, key and optionally to, and a range after the first also has start. The first range starts at 0. Each range starts where the one before ends, and only the last has no to. to is above from. A range after the first has start, with note (a hash), version (1 or above, rising from one range to the next) and optionally until (at least from minus 1). A range holds a size n when from is at most n and n is below to.
- keyless has 1 to MAX_ISSUERS issuers, ascending and distinct, each an https address of no path and at most MAX_URL bytes. root is the hash of sigstore-root.json, and it must equal the hash that the targets role names.
- operator and release have 1 to MAX_RANGES key ranges: from, key and optionally to, ascending, each starting at or after the end of the one before, only the last without to. release has a workflow, the publisher string of the CI publisher, of 1 to MAX_URL printable bytes.
- sources has 1 to MAX_SOURCES entries, each with blob and read, and write on the first only. An address is https, lower case, at most MAX_URL bytes, and ends in a slash. The addresses of one entry have pairwise distinct origins.
- witnesses has key ranges with a name, ascending by name and then from, 1 to MAX_WITNESSES names with at most MAX_RANGES ranges each, and required from 1 to the number of names. A name is 1 to 64 bytes from 0x21 to 0x7E without +, and is not the origin. A witness not listed here is ignored when a checkpoint is checked, so a public witness that adds its line to a note changes nothing.
- Every public key stands once in the whole file, and the root key does not stand in it.
- The key of the last hub range is the hub key of the root.

trustjson.tsv holds each case and the root it is read against. The largest file, with every list at its cap, is below MAX_TRUST.

## Update

Update takes a state, a fetcher and now, and gives a new state. The first check that fails decides the code. A state is only replaced when every check passes.

1. now below built is clock_skew.
2. The root walk. A file that does not follow is bad_root.
3. timestamp.json is read. A file that Parse refuses, is signed by another key than the hub key of the root, or signed under another context is bad_role. Then expires above now plus ROLE_AHEAD is clock_skew, and expires at or below now is trust_expired.
4. snapshot.json must be the file the timestamp names (hash, length, version equal to the timestamp's). Then it must parse, be signed by the hub key, and carry the version and the expires of the timestamp. Else bad_role.
5. status.json, the same, against the snapshot.
6. targets.json must be the file the snapshot names, parse, be signed by the root key, and carry the version the snapshot names. Else bad_role.
7. trust.json and sigstore-root.json must be the files the targets role names, and ParseTrust must accept the first, with keyless.root the hash of the second. Else bad_trust.
8. Floors, all role_rollback. An epoch below the saved one. A version below the floor. A targets version below the saved one. A timestamp cosigned below the saved one. When the epoch rose, the saved checkpoint and cosigned are dropped first. The floor is the saved version, except when the open hub range has a start whose note is not the saved one: then it is the start's version. This lets a stolen hub key that raised the version be replaced by a new key.
9. log/checkpoint is checked with translog.VerifyCheckpoint under the hub ranges and witnesses of trust.json. bad_note passes, and time_ahead is clock_skew.
10. Then bad_status: the status heads must name this note by hash and length, the checkpoint size must equal the timestamp's cosigned and the status's cosigned, the status size must be at least the checkpoint size, and with an equal size the status root must be the checkpoint root.
11. With a saved checkpoint: a smaller size is rollback, the same size with another root is log_fork, and a larger size is checked with translog.Extends (any code of it passes up).
12. The Required-th newest of the verified cosignature times, more than ROLE_LIFE before now, is trust_expired.

The new state holds the file bytes of the walk, the version, the cosigned size, the checkpoint, the expires time, the epoch, the start note (empty when the open range has none) and fresh, which is now. built never changes in Update.

Cases are in update.tsv, each as a base tree and overrides.

## State

The state file is canonical JSON with these members: built, checkpoint (absent when none, then root in base64 and size), cosigned, epoch, expires, fresh, root, start (a hash, or empty), status, targets, trust and version. root, status and trust are base64 of the file bytes, empty when there is none. ParseState refuses anything else, and a root or trust file that does not parse (trust against its root), with bad_state.

## Adopt

Adopt makes the state a program starts from. The built-in root must parse and carry exactly its own signature, else bad_root. With no saved state the result is empty but for built and root. With a saved state that does not parse, bad_state. Otherwise the root of the saved state is replaced by the built-in one only when the built-in has a higher version, every floor is kept, and built is the higher of the two. A client released after a root change therefore moves on at once, and never backwards.

## Load

Load reads a saved state and gives a Bundle.

- now below built is clock_skew. A state without a trust file is trust_expired.
- The limit is the lower of expires minus 1 and fresh plus ROLE_LIFE. Until the limit the bundle is fresh. Up to STALE_GRACE after it, the bundle is stale, with Stale true. After that it is trust_expired. A stale bundle may be used to verify what is already held and not to take anything new: Fresh gives trust_expired for it.

## Errors

| Code | Meaning |
| --- | --- |
| bad_root | A root that is not whole, not signed as the rules need, or does not follow the one before |
| bad_role | A role file that is not the template, not signed by its key, or not the file that names it |
| bad_trust | A trust.json that breaks the grammar, or a file that the targets do not name |
| bad_state | A saved state that is not whole |
| role_rollback | A role or an epoch older than the state holds |
| trust_expired | The roles ran out, or the newest cosignatures are older than ROLE_LIFE |
| clock_skew | A clock behind the build, or a file dated too far ahead |
| log_fork | A checkpoint of the saved size with another root |
| rollback | A checkpoint smaller than the saved one |
| bad_note | A checkpoint that translog refuses |
| bad_status | A status that does not agree with the checkpoint or the timestamp |
| not_found | A file of the walk is not there |

bad_proof comes from translog.Extends and passes unchanged.

## Constants

| Name | Value |
| --- | --- |
| MAX_ROOT | 32768 |
| MAX_ROLE | 8192 |
| MAX_TRUST | 393216 |
| MAX_RANGES | 16 |
| MAX_WITNESSES | 4 |
| MAX_SOURCES | 4 |
| MAX_ISSUERS | 4 |
| MAX_URL | 200 |
| MAX_ROOT_STEPS | 64 |
| ROLE_LIFE | 691200 s |
| ROLE_EVERY | 21600 s |
| ROLE_AHEAD | 777600 s |
| STALE_GRACE | 2592000 s |

## Vectors

- constants.tsv, errors.tsv and keys.tsv hold the numbers, the codes and the test keys. sigs.tsv holds the signatures, since ML-DSA signing is hedged.
- update.tsv, with update/base, update/case, update/state, update/want and update/builtin: every Update case.
- load.tsv, adopt.tsv and adopt/: the cases of Load and Adopt.
- role.tsv and role/: each role in its one spelling, and the files Parse refuses.
- trustjson.tsv and trustjson/: each trust.json, its root, and the result.
- derive.py rebuilds every file from these rules, with its own model of the walk, and fails when a file differs.

## Must be refused

| Case | Code |
| --- | --- |
| A root that skips a version, lacks the old or the new key's signature, adds a third signature, has a threshold of 2, holds an unused key or the same key for root and hub, or has a bad signature | bad_root |
| A role signed by another key or under another context, a version or expires that differs from the timestamp's, a hash that is not the named one, or any byte that differs from the template | bad_role |
| A trust.json with an unknown member, epoch 0, a gap in the hub ranges, a root key in the lists, a repeated key or one source with two addresses of one origin | bad_trust |
| A checkpoint under the wrong hub range, with too few witnesses, or cosigned by witnesses that are not in trust.json | bad_note |
| A status that disagrees with the checkpoint | bad_status |
| A saved version, epoch, targets version or cosigned that is higher than the served one | role_rollback |
| A saved state that is spelled another way | bad_state |

## Tests that vectors cannot hold

- A checkpoint larger than the saved one goes to translog.Extends, which has its own vectors. Update passes its code up.
- A trust.json of MAX_TRUST bytes and a root of MAX_ROOT bytes are checked in derive.py by size, and the Go test builds the largest of each.
- MAX_ROOT_STEPS: a walk that stops at the cap and is continued by the next Update.
- A package that builds for GOOS=js GOARCH=wasm: a build step in the gate of core.
- A trust file whose hub ranges exceed what a saved state may hold: the state file is bounded by canon.

## Decided here

- One root key set, no threshold and no end date. A new root is signed by the old root key. The Update walk does not check root time, so a root file never needs to be re-signed to stay valid. The cost is that a client built long ago learns of a freeze by the roles alone, which is why each client release carries the newest root.
- The hub key is named in the root, so a new hub key is a new root version, signed by the root key.
- The targets role has no end date and is signed by the root key. A copy of the hub key and of the store could hold a client at older targets. The floors stop a rollback, and a freeze is shown by the checkpoint age.
- There is no lost_range: hub ranges are contiguous from 0, so every size is held by one range.
- A state older than limit plus STALE_GRACE is trust_expired and needs an Update. A stale state still verifies what the client holds.
- Public witnesses are optional: their lines are ignored. The listed witnesses decide.
- The numbers are the limits of the formats. How often a client may ask, and what a user may upload in a day, are the hub's own settings and are not here.
- The package imports no operating system parts, so one implementation can run in a Worker built for WebAssembly, in the client and in the hub.
