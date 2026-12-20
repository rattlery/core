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
    CosignTime int64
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

type Signature struct {
    KeyID string
    Sig   []byte
}

type Root struct {
    Version int64
    RootKey []byte
    HubKey  []byte
}

type Start struct {
    Note     string
    Version  int64
    Until    int64
    HasUntil bool
}

type Trust struct {
    Epoch     int64
    Hub       []translog.KeyRange
    Operator  []translog.KeyRange
    Release   []translog.KeyRange
    Witnesses translog.Witnesses
    Required  int
    Sources   []Source
    Issuers   []string
    Workflow  string
    Keyless   string
    Start     *Start
}

type Bundle struct {
    Trust Trust
    Stale bool
}

type Source struct{ Blob, Read, Write string }

type Fetcher interface {
    File(path string, limit int64) ([]byte, error)
}

var ErrNotFound, ErrTooLarge error

func Adopt(saved, builtin []byte, built int64) (State, error)
func Update(st State, fs []Fetcher, now int64) (State, bool, error)
func Load(saved, builtin []byte, now int64) (Bundle, error)
func (b Bundle) Fresh() error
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
    RootVersion                         int64
    Root, Prev                          string
    Heads, Notices, Trust, Sigstore     File
    Targets, Status, Snapshot           File
}

func Build(kind string, f Fields, signers ...hybrid.Signer) ([]byte, error)
func Parse(kind string, data []byte) (Fields, Signature, []byte, error)
```

- Root, Trust and Signature are the parsed forms of a root file, a trust.json and one signature entry. Start is the start of the open hub range, nil when it has none. Keyless is the sha256: hash that trust.json names for sigstore-root.json. A Bundle is a Trust and the flag Stale, and holds no more than the file. Which key holds a role at an index, and whether a sigstore file matches Keyless, are the business of the modules that read a Bundle: a range holds n when from is at most n and n is below to, as in translog.
- kind is timestamp, snapshot, status or targets. Build gives the one byte string for the fields, signed under the tuf context of hybrid. Parse refuses anything that Build would not give, so there is one spelling of each file.
- Sign signs the canonical bytes of a signed value under the tuf context, one signature for each signer, ascending by key id. The offline tool uses it for the root and targets files.
- trust and trust/role import no os, net, os/exec, syscall or unsafe, so both build for GOOS=js GOARCH=wasm. Time, files and the network come in as arguments.
- A State is never changed in place. Update gives a new one and the caller saves its Encode. Load gives a Bundle from a saved state. A caller that takes anything new from a stale Bundle calls Fresh first.
- A Fetcher reads one path from one source. It reads at most limit bytes, checked before the body is taken: a longer body gives ErrTooLarge, and a path that is not there gives ErrNotFound. Any other fault, such as no connection, a timeout or a TLS fault, gives its own error, which Update reads as unavailable. Update reads tiles for translog.Extends through a TileReader that maps a level, an index and a width to the path of translog.Path and calls File with the limit 8192, which is 256 hashes of 32 bytes. translog.Extends runs once for each source over the tiles of that source alone.
- Sources. Update takes one Fetcher for each source, in the order of the client's list. For every file it asks each source in that order and takes the first usable file. A source is skipped for that file on any fault: an error, ErrNotFound, ErrTooLarge, a body that is not the named length or hash, or a file that does not verify at that step. Update fails only when no source gives a usable file. Then the code is the first fault in source order that is not not_found, and not_found when every source said so. A transport fault is unavailable and never the code of a file, so a client that is offline does not look like one with a hostile hub. A file above its cap is a fault of that source with the code of its file. The order of use is: root N+1 (the first file that follows, and a file that does not follow counts as not there), then timestamp, snapshot and status as one set, targets (the highest version that the root key signed, the first source on a tie), the files that a role names (the first with the named hash and length), log/checkpoint (the first that verifies under the trust file and has the size of the timestamp's cosigned) and the tiles (the first source whose tiles prove the new tree extends the saved one). A source that errs therefore costs a client nothing while another is live.
- Update gives true when the walk of roots stopped at MAX_ROOT_STEPS and a next root that follows is there. The state it then gives holds the last root of the MAX_ROOT_STEPS that it read. The root after it is checked and not kept. It keeps the floors and the checkpoint of the state it was given, and it keeps trust, status and targetsfile unless that root names another hub or root key than the saved root or ParseTrust refuses the trust file against it, since ParseState would refuse a trust file that does not fit its root. The caller saves it and calls Update again, and a client that is far behind is never stuck.
- Every file that is read has a cap that is checked before the read: MAX_ROOT for a root, MAX_ROLE for a role, MAX_TRUST for trust.json, MAX_SIGSTORE for sigstore-root.json, the note limit of translog for the checkpoint and MAX_STATE for a state. A role names its next file with a length, and a length above the cap of that file is refused before any fetch.
- expires is the text YYYY-MM-DDTHH:MM:SSZ in a file, with seconds and a Z and nothing else, and int64 seconds since 1970 in Fields.

## Files

| Path | What |
| --- | --- |
| `trust/N.root.json` | The root of version n, for n above 1 |
| trust/root.json | The newest root. A client never reads it |
| trust/targets.json | The targets role |
| trust/snapshot.json, trust/timestamp.json, trust/status.json | The online roles |
| trust/status/N.json | The status role of version n, kept by the hub for the witness step. Update does not read it |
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
- signatures holds one or two entries, ascending by key id, each of 3373 bytes, which is 4500 characters of canonical base64. The signed bytes are the canonical bytes of the signed value, under the tuf context.
- The root built into a client is self-signed: exactly one signature, by its own root key.
- Root n+1 follows root n when its version is n plus 1 and it carries exactly the signatures of the old root key and of its own root key, which is one signature when they are the same key. Each verifies under its own key. A root does not change the hub key without a new version, and a new version is how the hub key changes.
- A client walks the chain: it asks for `trust/N+1.root.json` from its own version, accepts each file that follows, and stops at the first one that is not there or does not follow. A file that does not follow is a fault of its source and gives no error, since one source that serves junk must not stop a client. A real root that is hidden this way is caught by the timestamp as root_stale. After MAX_ROOT_STEPS files in one pass it stops, saves the last root it read and gives more to the caller, which calls Update again from that state. A pass that stopped runs no role step. A client reads each path from every source and takes the first file that follows. It does not check the time of a root.
- An operator publishes root N+1 before it publishes the targets and trust.json that need it, since a client that reads them first gives bad_trust until it has the root.

## Targets, format 1

The targets role is signed by the root key and has no end date. It names trust.json and sigstore-root.json by SHA-256 and length. Its version only rises. A client reads targets.json from every source and takes the highest version that the root key has signed. A version above the one the snapshot names is accepted as it stands, and one of the same version must be the file the snapshot names.

## Online roles

The hub signs three roles with one key. They carry one version and one expires, which is the time of signing plus ROLE_LIFE. A role is built by role.Build and by nothing else.

- The timestamp names the snapshot and gives cosigned, the size of the checkpoint the hub has in log/checkpoint, and root, the version of the newest root. A client below that version gives root_stale.
- The snapshot names the status and the targets, each with its version.
- The status is a targets role with two files: heads.json and notices.json. It is the status role of the log contract. The hash and length of heads.json are those of the root node file of the map of chain heads (translog HeadsRoot), and Update does not read that map. custom holds cosigned, prev, root and size. size is the hub's newest size, cosigned the size of the checkpoint, and root the tree root at size. prev is the hash of the file of the status role before, and of zero bytes for the first. The hub keeps every status role at `trust/status/N.json`, so the chain has no gap, and the witness step and Resume read it there. Update does not walk it.
- The binding to the checkpoint is the timestamp's cosigned and the note itself. Update checks that the status agrees with both.
- The hub writes a new version about every ROLE_EVERY, even when nothing changed.
- When the hub key is replaced, the first status of the new range carries the new key's version, at least start.version in trust.json.

The fields of each role are these. A file has exactly these members and no more.

| Role | Members |
| --- | --- |
| timestamp | version, expires, cosigned, root, and the snapshot file with its hash, length and version |
| snapshot | version, expires, and the status and targets files, each with hash, length and version |
| status | version, expires, heads.json (hash, length, and the member custom with cosigned, prev, root and size), notices.json (hash, length) |
| targets | version, and the sigstore-root.json and trust.json files, each with hash and length |

A hash in a role is the bare hex of SHA-256. The forms inside custom are root in canonical base64 of the 32 bytes and prev as sha256: and hex. keyless.root in trust.json is sha256: and hex, which a client compares with sha256: plus the hash that targets names. The hash of heads.json is the hex of the SHA-256 of the root node file of the map of heads (log contract: 256 lines of sha256: hashes, at least 18432 bytes), and its length is that file's length. The vectors hold the root node file of an empty map, update/heads-root.txt.

The start note of trust.json and the start of a state are sha256: and hex.

Fields and the exact templates are in role/ and role.tsv. Every file there that is good is the one byte string of its Fields.

## trust.json, format 1

```json
{"format":1,"hub":{"epoch":1,"keys":[{"from":0,"key":"..."}],"origin":"rattlery.dev/log"},"keyless":{"issuers":["https://token.actions.githubusercontent.com"],"root":"sha256:..."},"operator":{"keys":[{"from":0,"key":"..."}]},"release":{"keys":[{"from":0,"key":"..."}],"workflow":"ci:github:4401122/812345678:.github/workflows/release.yml@refs/tags/v*"},"sources":[{"blob":"https://blob.example/","read":"https://read.example/"}],"witnesses":{"keys":[{"from":0,"key":"...","name":"rattlery.dev/witness/1"}],"required":2}}
```

ParseTrust gives bad_trust for anything below.

- It is canonical, at most MAX_TRUST bytes, with exactly these members and no null. format is 1.
- hub has epoch 1 or above, origin rattlery.dev/log and 1 to MAX_RANGES key ranges. A range has from, key and optionally to, and a range after the first also has start. The first range starts at 0. Each range starts where the one before ends, and only the last has no to. to is above from. A range after the first has start, with note (a hash), version (1 or above, rising from one range to the next) and optionally until (at least from minus 1). A range holds a size n when from is at most n and n is below to. An absent until is the only form of unset: there is no explicit -1.
- Every list of ranges, in operator, release and witnesses, has from of 0 or above, and to above from. A range starts at or after the end of the one before and only the last is open. A witness name has its own ranges in order. Witness names are strictly ascending, each name with its ranges in a run.
- keyless has 1 to MAX_ISSUERS issuers, ascending and distinct, each an https address of no path and at most MAX_URL bytes. root is the hash of sigstore-root.json, and it must equal the hash that the targets role names.
- operator and release have 1 to MAX_RANGES key ranges: from, key and optionally to. release has a workflow, the publisher string of the CI publisher, of 1 to MAX_URL printable bytes.
- sources has 1 to MAX_SOURCES entries, each with blob and read, and write on the first only. An address is https, lower case, at most MAX_URL bytes, and ends in a slash. The addresses of one entry have pairwise distinct origins.
- witnesses has key ranges with a name, ascending by name and then from, 1 to MAX_WITNESSES names with at most MAX_RANGES ranges each, and required from 1 to the number of names whose last range is open, since no checkpoint could verify otherwise. A name is 1 to 64 bytes from 0x21 to 0x7E without +, and is not the origin. A witness not listed here is ignored when a checkpoint is checked, so a public witness that adds its line to a note changes nothing.
- Every public key stands once in the whole file, and the root key does not stand in it.
- The key of the last hub range is the hub key of the root.

trustjson.tsv holds each case and the root it is read against. The largest file, with every list at its cap, is below MAX_TRUST.

## Update

Update takes a state, the fetchers of the sources and now, and gives a new state and a flag. The first check that fails decides the code. A state is only replaced when every check passes. Files are read in this order, so the first failing check is the same for every client.

1. now below built is clock_skew. now more than WITNESS_SKEW below fresh is clock_skew too, since a clock set back would make every file look younger than it is.
2. The root walk, as in Root. It gives no error. When MAX_ROOT_STEPS roots were read and a root that follows is there, Update gives the state at the last root read, with the flag more, and runs no step below.
3. The set of timestamp, snapshot and status. A timestamp is usable when it parses and is signed by the hub key of the root under the tuf context, else bad_role. Usable timestamps are tried from the highest version down, the first source first on a tie, and the first whose snapshot and status are both found is taken. So a source that already serves a newer timestamp but not yet its snapshot costs a client nothing while another source holds a whole older set. When no set is whole, the code is that of the highest timestamp. A client behind a hub rotation reads a timestamp signed by a key it does not hold, and gets bad_role and not root_stale. For the taken timestamp, expires above now plus ROLE_AHEAD is clock_skew, expires at or below now is trust_expired, and a root version above the walk's is root_stale.
4. The snapshot is the file the timestamp names (hash, length, version equal to the timestamp's), by the rule of Sources. It must parse, be signed by the hub key, and carry the version and the expires of the timestamp. Else bad_role. This is part of the choice in step 3.
5. The status is the same against the snapshot, and part of step 3 as well.
6. targets.json, by the rule of Sources: usable when it parses and the root key signed it, bad_role otherwise. It must not be below the version the snapshot names, and at that version it must be the file the snapshot names. Else bad_role.
7. trust.json and sigstore-root.json must be the files the targets role names, by the rule of Sources, and a length above MAX_TRUST or MAX_SIGSTORE is refused before the fetch. ParseTrust must accept trust.json, with keyless.root the hash of the second. Else bad_trust.
8. Floors, all role_rollback. An epoch below the saved one. A version below the floor. A targets version below the saved one. A timestamp cosigned below the saved one. When the epoch rose, the saved checkpoint and cosigned are dropped first. The floor is the saved version, except when the open hub range has a start whose note is not the saved one: then it is the start's version. A first run has no saved start, so the floor is the start's version. This lets a stolen hub key that raised the version be replaced by a new key.
9. log/checkpoint is checked with translog.VerifyCheckpoint under the hub ranges and witnesses of trust.json. bad_note passes, and time_ahead passes under the same name.
10. Then bad_status: the checkpoint size must equal the timestamp's cosigned and the status's cosigned, the status size must be at least the checkpoint size, with an equal size the status root must be the checkpoint root, and when the state holds a status whose version is the new one minus 1, in the same epoch and with the same start note, prev must be the hash of the saved status file, in the form sha256: and hex. A larger gap is not checked here, since the client skipped versions, and neither is the first status after a hub rotation or an epoch change. heads is not read. A first run holds no status and checks no prev. The hub gives the first status the hash of zero bytes.
11. With a saved checkpoint: the same size with another root is fork, and a larger size is checked with translog.Extends, fed the saved checkpoint (the root and size of the state). It runs once for each source over the tiles of that source, and the first source for which it passes is taken. When none passes, the code is the first that is not not_found: a tile that is not there is not_found, a tree that the new one does not extend is fork, and any other code of Extends passes up.
12. The Required-th newest of the verified cosignature times, more than ROLE_LIFE before now, is trust_expired.

The new state holds the file bytes of the walk, with the targets file, the version, the cosigned size, the checkpoint and the note of it, the epoch, the start note (empty when the open range has none) and fresh, which is the higher of the saved fresh and now, so a clock that is set back by less than WITNESS_SKEW cannot ratchet it down. A clock set ahead by up to ROLE_AHEAD holds fresh there, so Update gives clock_skew until real time catches up. That is bounded and local. built never changes in Update. A smaller checkpoint cannot occur: the cosigned floor of step 8 fires first, and the state holds cosigned equal to the checkpoint size.

The cosigntime that Load computes is the Required-th newest cosignature time. A seal of the log takes the Required-th lowest, and the two differ when more than Required witnesses cosign.

A hub that is frozen, or whose key is stolen, ends in trust_expired and not in a stuck client. Witnesses stop cosigning checkpoints of a replaced hub key, so the newest cosignature ages, and the roles run out at expires. Both are bounded by ROLE_LIFE. A client reads root and targets from every source, so a root or targets file that the root key signed reaches it even when one source is frozen. A source that serves older roles than another loses to it at step 3.

Cases are in update.tsv, each as a base tree and overrides. A second source is a copy of the base tree with the overrides that start with @2:.

## State

The state file is canonical JSON of at most MAX_STATE bytes with these members: built, checkpoint (root in canonical base64 and size, absent when there is none, and when it is there cosigned equals its size), cosigned, checkpointfile, epoch, fresh, root, start (a hash, or empty), status, targets, targetsfile, trust and version. root, status, targetsfile, checkpointfile and trust are base64 of the file bytes, empty when there is none. targetsfile is the targets file that the trust file came from, and checkpointfile is the checkpoint note. Both are empty exactly when trust is. The state holds no expires and no cosigntime: Load takes both from the signed files, and a state with those members is bad_state. The start is sha256: and hex. ParseState refuses anything else, a root or trust file that does not parse (trust against its root), and a status whose version is not the state's version, with bad_state. A state with no status has any version.

## Adopt

Adopt makes the state a program starts from. The built-in root must parse and carry exactly its own signature, else bad_root. With no saved state the result is empty but for built and root. With a saved state that does not parse, bad_state. Then:

- The built-in has a higher version than the saved root: it replaces it, and built is the higher of the two. When its hub key differs from the saved one, the state starts clean, with only built and the root, since a client built with a new hub key does not hold the old one. This drops the floors, unlike a hub rotation that Update reads, which keeps them behind its start note. Otherwise the floors and the checkpoint are kept. Trust, status, targetsfile and checkpointfile stay when the new root has the same root key and hub key and ParseTrust accepts the trust file against it, and are dropped when not.
- The versions are equal and the bytes differ: the built-in wins and the state starts clean. A saved root that the program did not ship is not trusted over the one it did.
- The saved root has the higher version: Adopt walks it from the built-in root. It is kept when it follows the built-in root as Update reads a root (the next version, signed by the old and the new root key), or when it has the root key of the built-in root, with one signature by that key. Otherwise it is dropped and the state starts clean. So a state that someone else wrote cannot plant a root, and a client whose root key moved more than one version past its build loses its floors and walks again from the built-in root.
- A saved state whose targetsfile does not verify, as in Load, or whose checkpointfile is missing with a trust file, is dropped first, as if there were none. A kept root that names another hub or root key, or whose trust file ParseTrust refuses, drops trust, status, targetsfile and checkpointfile and keeps the floors.

A client released after a root change therefore moves on at once, and never backwards.

## Load

Load reads a saved state and gives a Bundle. It takes the root built into the program and trusts nothing that the state says about itself. Empty or nil bytes are bad_state. Then everything below is re-verified, and a state that fails any of it gives the answer of a missing state: trust_expired in Load, and, for the root and targets checks, a clean state in Adopt. Adopt does not check the status and the checkpointfile.

- The saved root is the built-in root, or has a higher version and chains from it by the rule of Adopt. Any other root is trust_expired, so a state that brings its own root plants nothing.
- The targetsfile parses, carries the version in targets, is signed by the root key of the saved root, and names the hash and length of the trust file and, as keyless.root, the hash of sigstore-root.json.
- The status is signed by the hub key of the root. The checkpointfile verifies under the trust file, as translog.VerifyCheckpoint reads it without the check of time ahead, and its size and root are those of the checkpoint, with cosigned the size in the status.
- expires is the expires of the status. cosigntime is the Required-th newest cosignature time of the checkpointfile.

- now below built, or more than WITNESS_SKEW below fresh, is clock_skew. A state without a trust file is trust_expired.
- The limit is the lower of expires minus 1 and cosigntime plus ROLE_LIFE, so a bundle is at most ROLE_LIFE behind a real cosignature. Up to and including the limit the bundle is fresh. Up to STALE_GRACE after it, the bundle is stale, with Stale true. After that it is trust_expired. A stale bundle may be used to verify what is already held and not to take anything new: Fresh gives trust_expired for it.

## Errors

| Code | Meaning |
| --- | --- |
| bad_root | A built-in root that is not whole or not self-signed. Update gives no bad_root, since a root that does not follow is skipped |
| bad_role | A role file that is not the template, not signed by its key, or not the file that names it |
| bad_trust | A trust.json that breaks the grammar, or a file that the targets do not name |
| bad_state | A saved state that is not whole |
| role_rollback | A role or an epoch older than the state holds |
| trust_expired | The roles ran out, or the newest cosignatures are older than ROLE_LIFE |
| clock_skew | A clock behind the build or the saved fresh, or a role dated too far ahead |
| time_ahead | A cosignature dated more than WITNESS_SKEW ahead of now |
| fork | A checkpoint of the saved size with another root, or a saved tree that the new one does not extend |
| bad_note | A checkpoint that translog refuses |
| bad_status | A status that does not agree with the checkpoint or the timestamp |
| not_found | A file of the walk is not there on any source |
| unavailable | No source could be reached for a file: no connection, a timeout or a TLS fault. It is never a fault of a file |
| root_stale | The timestamp names a root version above the one the walk reached |

Under several sources, the code is the first in source order that is not not_found. bad_proof comes from translog.Extends and passes unchanged, and so does time_ahead from translog.VerifyCheckpoint, under its own name. fork is the code of translog, used under one name: Update gives it for a saved checkpoint of the same size with another root and for a tree that Extends proves is not a prefix.

## Constants

| Name | Value |
| --- | --- |
| MAX_ROOT | 32768 |
| MAX_ROLE | 8192 |
| MAX_TRUST | 393216 |
| MAX_SIGSTORE | 131072 |
| MAX_STATE | 1048576 |
| MAX_RANGES | 16 |
| MAX_WITNESSES | 4 |
| MAX_SOURCES | 4 |
| MAX_ISSUERS | 4 |
| MAX_URL | 200 |
| MAX_ROOT_STEPS | 16 |
| WITNESS_SKEW | 600 s |
| ROLE_LIFE | 691200 s |
| ROLE_EVERY | 21600 s |
| ROLE_AHEAD | 777600 s |
| STALE_GRACE | 2592000 s |

## Vectors

- constants.tsv, errors.tsv and keys.tsv hold the numbers, the codes and the test keys. sigs.tsv holds the signatures, since ML-DSA signing is hedged.
- update.tsv, with update/base, update/case, update/state, update/want and update/builtin: every Update case. want is ok, more or a code. A case with ok or more has the state after it.
- load.tsv, adopt.tsv and adopt/: the cases of Load and Adopt.
- role.tsv and role/: each role in its one spelling, and the files Parse refuses.
- trustjson.tsv and trustjson/: each trust.json, its root, and the result.
- derive.py rebuilds every file from these rules, with its own model of the walk, and fails when a file differs.

## Must be refused

| Case | Code |
| --- | --- |
| A root that skips a version, lacks the old or the new key's signature, adds a third signature, has a threshold of 2, holds an unused key or the same key for root and hub, or has a bad signature: skipped, and root_stale when the timestamp names it | root_stale |
| A role signed by another key or under another context, a version or expires that differs from the timestamp's, a hash that is not the named one, or any byte that differs from the template | bad_role |
| A trust.json with an unknown member, epoch 0, a gap in the hub ranges, a root key in the lists, a repeated key or one source with two addresses of one origin | bad_trust |
| A checkpoint under the wrong hub range, with too few witnesses, or cosigned by witnesses that are not in trust.json | bad_note |
| A status that disagrees with the checkpoint | bad_status |
| A saved version, epoch, targets version or cosigned that is higher than the served one | role_rollback |
| A saved state that is spelled another way | bad_state |
| A checkpoint that the saved tree does not prefix, or the same size with another root | fork |
| A file above its cap, or one that is longer than the length that names it | bad_role, bad_trust or bad_note, by file |
| A clock more than WITNESS_SKEW below the saved fresh | clock_skew |
| A timestamp that names a root version the walk did not reach | root_stale |

## Tests that vectors cannot hold

- translog.Extends has its own vectors. The vectors here hold a tile of up to 255 entries only, so a tree larger than one partial tile is for the module build.
- A trust.json of MAX_TRUST bytes and a root of MAX_ROOT bytes are checked in derive.py by size, and the Go test builds the largest of each. A state file of MAX_STATE bytes is built by the Go test.
- The first implementation of Update, Load and Adopt is accepted only when it passes every row of update.tsv, load.tsv and adopt.tsv.
- The Go test reads the tables and checks their shape, the constants and that every good file is canonical. The module build runs the walk of every table over the implementation, and derive.py runs it over its own model, so the two agree before the module does.
- A package that builds for GOOS=js GOARCH=wasm: a build step in the gate of core.
- A trust file whose hub ranges exceed what a saved state may hold: the state file is bounded by canon.

## Decided here

- One root key set, no threshold and no end date. A new root is signed by the old root key. The Update walk does not check root time, so a root file never needs to be re-signed to stay valid. The cost is that a client built long ago learns of a freeze by the roles alone, which is why each client release carries the newest root.
- The hub key is named in the root, so a new hub key is a new root version, signed by the root key.
- The targets role has no end date and is signed by the root key. A copy of the hub key and of the store could hold a client at older targets. The floors stop a rollback, and a freeze is shown by the checkpoint age.
- A bundle is at most ROLE_LIFE behind a real cosignature: the Load limit counts from cosigntime, not from the time of the last call.
- A built-in root with the same version as the saved one and other bytes wins, and one with a new hub key starts the state clean.
- WITNESS_SKEW is owned by the log contract and repeated in this table so that the vectors hold it.
- Update reads every source and takes the highest valid version of timestamp and targets, so one frozen source costs a client nothing while another is live.
- A root that does not follow is a fault of its source, never an error of Update: one junk file on one source must not stop a client. The timestamp's root member catches a hidden real root.
- The newest set of timestamp, snapshot and status that is whole wins, so a source ahead of its own files costs nothing.
- Under several sources the failure code is the first that is not not_found, and a transport fault is unavailable.
- Adopt keeps a saved root of a higher version only when it chains from the built-in root.
- There is no lost_range: hub ranges are contiguous from 0, so every size is held by one range.
- A state older than limit plus STALE_GRACE is trust_expired and needs an Update. A stale state still verifies what the client holds.
- Public witnesses are optional: their lines are ignored. The listed witnesses decide.
- The numbers are the limits of the formats. How often a client may ask, and what a user may upload in a day, are the hub's own settings and are not here.
- The package imports no operating system parts, so one implementation can run in any WebAssembly host.
