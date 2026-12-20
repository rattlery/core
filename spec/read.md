# Reading the hub

| Item | Value |
| --- | --- |
| Package | verify |
| Imports | accept, archive, manifest, translog (log.md), trust (trust.md), ledger (ledger.md), hybrid, canon. Standard library otherwise |
| Paths | translog.Path builds every path below. This file owns what is at a path and what a reader does with it |
| Vectors | testdata/read: derive.py computes every file and table with its own code. tree/ is a small tree of the files that name themselves by hash, and the display files |
| Why | Reading is static files that anyone can copy. A reader trusts no copy: everything is proved against the cosigned checkpoint, offline, from the bytes alone |

Every example here is canonical JSON with its hashes cut short. The vectors hold whole ones. A reader needs nothing but this file, the files below and the keys in the root of trust.

## Paths

Under the `read` base of `trust.json`, except the last two rows. `<hex>` is the 64 digits of a hash.

| Path | What | Proved by |
| --- | --- | --- |
| `trust/root.json`, `trust/<n>.root.json`, `trust/targets.json`, `trust/snapshot.json`, `trust/timestamp.json`, `trust/status.json`, `trust/status/<n>.json` | The TUF tree. Every status role stays under its version | trust.md |
| `trust.json`, `sigstore-root.json` | The targets | The targets role |
| `notices.json` | Notices from the hub | The status role |
| `log/checkpoint` | The newest cosigned checkpoint | Its signatures |
| `log/tile/<level>/<n>`, `log/tile/entries/<n>` | C2SP tiles and entry bundles | The checkpoint |
| `log/seal` | The index of the newest seal, as decimal digits and nothing else | An inclusion proof of that entry |
| `heads/sha256/<hex>` | A file of the map of heads, for a seal or for a status role | Its name |
| `chain/<chain>/<page>` | A page of a chain, for example `chain/owner/acme/0` | The `prev` links from the head |
| `evidence/sha256/<hex>` | What an entry's `evidence` names: a statement wrapper. For a seal, the cosigned note with that hash. For any other entry by `hub` there is no file, and a reader computes the hash from the entry | The entry |
| `key/<key id>` | A public key, the 1984 bytes of hybrid.md | Its id |
| `receipt/sha256/<hex>` | The receipt of the entry with that hash | Itself |
| `package/<owner>/<name>.json`, `owner/<owner>.json`, `search/<prefix>.json`, `cache/sha256/<hex>` | Display files, for the website and for finding things | Nothing. A reader never decides on them |
| `blob/sha256/<hex>`, under the `blob` base | A file of a version | Its name |
| `blob/tombstone/sha256/<hex>`, under the `blob` base | The tombstone of a file that was ended (log.md). It stays when the same bytes are served again | The entry it names |

- `translog.Path` has the kinds `key` (a key id) and `tombstone` (a hash) for the two rows above that log.md does not list. Their forms are the two paths in the table.
- A display file is rendered from the ledger's views, and its members are in the table below. It has a hard size: a package file lists the newest `PAGE_SIZE` versions and says `more` when older ones exist, a search file larger than `MAX_SEARCH_SHARD` splits by a longer prefix, and a cache file lists at most `MAX_CACHE_LINES` manifests of any tier, each with its owner and its log index, the ones with a `match` first and then the lowest log index. The reader decides which line it may use (Cache hits).
- Labels shown are those of the label table of ledger.md: those of accept.md, and `withdrawing` for display, which a reader drops before `accept.Check`.
- A display file may gain members. A reader ignores a member it does not know and decides on none of them.

## Serving

- A blob is served as `application/octet-stream` with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and a sandboxing content security policy. Every other file carries `nosniff` too.
- A file named by a hash and a file under the blob base never change, and are cached for `CACHE_BLOB`. Every other file is cached for `CACHE_CHANGING`. The header is `Cache-Control: public, max-age=<seconds>`.
- A path that holds nothing is answered as not found. That answer is cached for `CACHE_MISS` on a path named by a hash, and not at all (`no-store`) on any other path, so it never hides the next tile, a new chain page or a new package. The hub puts a checkpoint on a source no sooner than `CACHE_MISS` after the last file below it.
- A source may answer 429 or 503 when too many reads were asked of it, with `Retry-After`. That is a refusal of this source for a time. It is never a not-found answer and never a fault of the reader. A source refuses nobody for what the connection is: not for the key exchange of its TLS, not for an address. It may label the traffic.
- The promise of `/v1/`: a path never changes its meaning. A display file may gain members. A break needs `/v2/`, with `/v1/` served beside it for at least `V1_OVERLAP`. This is the version of the format of the paths and nothing else.

## Display files

Canonical JSON. A member is the Go field name of the view in lower case, as in ledger.md. The vectors hold one of each.

| File | Members | From |
| --- | --- | --- |
| `notices.json` | `format`, `notices`: objects with `at`, `id`, `text` of at most `MAX_TEXT` bytes, and `url` | The hub's settings. The one file here that a role signs, and still only text to show |
| `package/<owner>/<name>.json` | `format`, `more`, `name`, `publishers`, `versions`: objects with `by`, `labels`, `manifest`, `publish`, `rechecks`, `roles`, `state`, `version` | `ledger.PackageView` |
| `owner/<owner>.json` | `format`, `keys`, `labels`, `owner`, `packages`, `rule`, `waiting`. A key is an object with `id`, `index`, `login`. `waiting` is objects with `counts` and `entry` | `ledger.OwnerView`, and the names of the owner's packages |
| `search/<prefix>.json` | `format`, `prefix`, and either `packages`: objects with `description`, `name`, `version`, or `shards`: the longer prefixes it was split into | Every `PackageView` whose name starts with the prefix, with its newest available version |
| `cache/sha256/<hex>` | `format`, `key`, `lines`: objects with `index`, `manifest`, `owner`, `rechecks` | Every published manifest with that `cache_key` (manifest.md) |

- `login` is true for a key that its owner registered while logged in, so that a key added that way shows on the owner's page and in the log, and a reader can tell it from a key added by a signature.
- `format` is 1 in every file.

## What a reader does

```go
package verify

type Keyless interface {
    Verify(bundle []byte, digest [32]byte, trustedRoot []byte) (translog.Parts, error)
}
type Input struct {
    Name, Version string
    Manifest      string
}
type Limits struct {
    Packages, Depth int
    Bytes, Entries  int64
}
type Fetcher interface {
    Chain(owner string) (*ledger.Chain, error)
    Manifest(hash string) ([]byte, error)
}
type Resolved struct {
    Name, Version, Manifest string
    Files                   map[string]string
    Result                  accept.Result
}
type Mode uint8
const (
    Install Mode = iota + 1
    Upgrade
    Urgent
)
type Sums struct {
    Source string
    Files  map[string]string
}

func Evidence(e translog.Entry, wrapper []byte, pub hybrid.PublicKey, b trust.Bundle, k Keyless) error
func Facts(v ledger.Version, o ledger.OwnerView, stale bool) accept.Facts
func Package(in Input, c *ledger.Chain, b trust.Bundle, k Keyless, p accept.Policy) (accept.Result, error)
func Tree(root Input, fetch Fetcher, b trust.Bundle, k Keyless, p accept.Policy, max Limits) ([]Resolved, error)
func ParseChecksums(data []byte, source bool) (Sums, error)
func Release(product string, mode Mode, c *ledger.Chain, checksums, bundle []byte, b trust.Bundle, k Keyless, now int64) error
```

`Input.Manifest` is the hash from the lock, or empty. `Resolved.Files` maps a role to a file hash. `Fetcher.Chain` returns a chain that `translog.VerifyChain` has proved. `Facts` gives only the labels that accept.md lists and drops every other label of a view, so a label accept does not know never reaches `accept.Check`. The parts of a CI identity are `translog.Parts` (log.md), so core does not import rtly. A fetch of one package:

1. `trust.Update`, then `translog.VerifyCheckpoint` on a checkpoint no smaller than the timestamp's `cosigned` and than the saved one. Freshness is below. A source whose checkpoint is below the timestamp's `cosigned` is older, and the reader takes the checkpoint from the other source. The hub never puts a timestamp on a source before the checkpoint it names.
2. `translog.VerifyChain` for the owner's chain. For each delayed entry, and each entry by an operator key, prove the index hints the page gives.
3. `ledger.Reduce` over the chain. Then take the newest status role, walk the map it names to this chain, and read the chain's entries above the proved head (log.md). Apply each stop among them: as a refusal for a key, a publisher, a version or a file it ends, and as a warning otherwise. A stop the witness has not seen never gives a right, and no other entry above the cosigned size counts for anything.
4. For the version: fetch the manifest by its hash, check it against the lock if there is one, check the publish entry's evidence (`Evidence`: the signature or the bundle, `by`, and that the entry's `time` lies within the statement's life), then `accept.Check` with the merged policy.
5. Fetch each file by hash and unpack with `archive.Extract`. A file that a source serves with its hash is used, whatever tombstone lies beside it. Only when neither source has the file does the reader ask for its tombstone, and the answer is then `gone` or `bad_tombstone`.

### Freshness

The reader's clock is `now`. `newest` is the newest cosignature time of the checkpoint. `as_of` is its cosignature time, the lowest where several witnesses are required.

- `newest` more than `WITNESS_SKEW` ahead of `now`: `clock_skew`.
- `now - newest` above `ROLE_LIFE`: `trust_expired`. A project with a lock goes on instead, with every version marked `stale` for `Facts`, until `now - newest` is above `ROLE_LIFE` plus `STALE_GRACE`.
- A reader may ask for a fresher state with `--max-age` (cli.md): `now - newest` above that is `trust_expired` and no grace applies.
- A checkpoint smaller than the timestamp's `cosigned` is older: the other source is asked. A checkpoint smaller than the saved one is `rollback`. Two cosigned checkpoints that disagree are `log_fork`.
- Nothing in the root chain has an end date. A reader never refuses on the age of a root, only on the roles above.

### Sources

Either source may serve any file. A source that is older is used as far as it goes. A reader that a verified checkpoint, chain or manifest leads to a path treats not found there, a refusal (429 or 503) and bytes whose hash is not the name all alike: a fault of that source. It asks the other source, then the first once more. When both fail, a path of a blob is followed by the tombstone question of step 5, and any other path is unavailable and is tried again later. The fixed names are the paths of the rows above that hold no number and no hash: a source never refuses these for load, and a reader takes them from either.

## Dependency trees

`Tree` walks without recursion. Every manifest it fetches must carry the name and version the dependency named, else `dep_mismatch`. It counts distinct manifest hashes, so one name at two versions is allowed, the store is keyed by manifest hash and the lock lists both. A tree that has at most the limit in each of `MAX_TREE_PACKAGES`, `MAX_TREE_DEPTH`, `MAX_TREE_BYTES` of declared size and `MAX_TREE_ENTRIES` archive entries is allowed. One more in any of the four is `tree_limit`. A mismatch is found when the manifest is fetched, before it is counted, so it wins over a limit. A flag can lower the byte limit. rtly checks free bytes and free inodes against the totals before it unpacks.

## Cache hits

A dependency's files always come from the manifest the lock names. For the project's own build a line of the cache file is used only when the reader has proved its publish entry in the owner's chain, and its owner is the project's own or is on the user's trusted list in the settings file (cli.md). A setting also takes lines of the tier Re-checked from any owner. The reader concludes the tier itself with the accept rule, and the `rechecks` of a line are only a hint for the order. The setting is off at first: a re-check says that one builder got the same bytes, and a build that breaks out of its sandbox on that builder could sign its own match. Among the lines a reader may use, the cache file's order decides. A hit never changes the lock.

## Releases

A release is an entry of kind `release` in the chain `product/<product>` that names the hash of `checksums.txt`. The product is `rtly`, `rattleryd`, `toolchain` or `checker`. `Release` accepts one only when all of these hold, checked in this order:

1. The entry is by a release key whose range holds its index. Else `release_refused`.
2. For `rtly` and `rattleryd`, which a workflow builds: a Sigstore bundle over `checksums.txt` verifies and its publisher string equals `release.workflow` of the targets. A release key and no bundle is `release_refused`. The bundle's time is not compared with the entry's (keyless.md).
3. No advisory names the version. Else `release_refused`. For `Upgrade` and `Urgent` it is also the highest version that no advisory names.
4. Others stand behind it, by `recheck` entries in the chain with result `match` that name the hash of `checksums.txt`. A `recheck` with another result counts for nothing. `rtly` and `rattleryd` need one. `toolchain` and `checker` have no workflow identity and need two, from two different jobs on two different builder names. Fewer is `release_wait`, since the others may come later.
5. For `Upgrade` only: `RELEASE_DELAY` has passed since a seal covered the release entry. Else `release_wait`. `Urgent` skips this wait and nothing else: the key, the bundle, the re-checks and the advisory check stay. It is for an urgent fix that the user has read about. `Install` of a hash that a manifest or a lock names has no delay and no highest.

So a stolen release key is never enough alone, and nor is a takeover of the GitHub organisation or of one builder. The rebuild says that the files are what the source of `checksums.txt` gives. It says nothing about the source. `rtly` never replaces itself unasked (cli.md).

### checksums.txt

- Bytes of ASCII, lines ending in a line feed, at most `MAX_CHECKSUMS` bytes, with at least one file line.
- For `toolchain` and `checker` the first line is `source <hash>` in the hash form of manifest.md: the hash of the source that the re-checks rebuilt from. For the others there is no such line.
- Each file line is 64 lower-case hex digits, two spaces and a name of 1 to 100 bytes from `a-z A-Z 0-9 . _ -`. Names are unique and in ascending bytewise order. Nothing else: no blank line, no comment, no tab, no carriage return.
- `ParseChecksums` gives `bad_checksums` for anything else.

Assets of `rtly`: an archive for each platform, an SPDX file, `checksums.txt`, its Sigstore bundle and its receipt, as assets of the GitHub release. The hub's own program is logged the same way and has no public assets. Assets of `toolchain` and `checker`: the archives and `checksums.txt`, each under the blob address by its hash.

### Toolchain install

A manifest names a toolchain by the hash of its archive. A reader installs it so:

1. Walk `product/toolchain`, newest release first, read the `checksums.txt` of each (blob address, by the hash the entry names, then `ParseChecksums` with `source`) and stop at the first whose files hold the hash. No release names it: `release_refused`.
2. `Release("toolchain", Install, ...)` for that release. This is the install evidence. Anything it gives but nil means the toolchain is not installed.
3. Fetch the archive by its hash from the blob base, check the hash, and unpack with `archive.Extract`. A different hash is `bad_file`.

The same walk finds a `checker` that `accept` names. The evidence is whatever the chain holds. A reader cannot tell which machine started a builder, so a public text claims no more than the two `match` entries from two builder names.

## Errors

The errors of `verify` itself, closed. Errors of the packages it calls pass through unchanged, and so do those of trust.md that the freshness rules name. `errors.tsv` holds a case for each.

| Code | Function | Meaning |
| --- | --- | --- |
| `bad_evidence` | Evidence | A signature or a bundle that does not verify, a `by` the evidence does not give, an entry whose `time` lies outside its statement's life, or a publish bundle outside that life |
| `lock_mismatch` | Package | The manifest is not the one the lock names |
| `dep_mismatch` | Tree | A manifest with another name or version than the dependency named |
| `tree_limit` | Tree | A dependency tree past one of its four limits |
| `bad_file` | Package | A file with another hash or size than the manifest states |
| `gone` | Package | A tombstone that an entry stands behind. The message says which reason |
| `bad_tombstone` | Package | A tombstone that no entry stands behind |
| `unseen_stop` | Package | A stop that the witness has not yet seen ends what was asked for |
| `bad_checksums` | ParseChecksums | A checksums file that is not in the form above |
| `release_refused` | Release | A release that fails the key, the bundle or the advisory check, or that no entry names |
| `release_wait` | Release | A release with too few matching re-checks, or inside `RELEASE_DELAY` |

## Vectors

- `tree/` is the files that name themselves or hold no signature: one of each display file, `heads/sha256/<hex>`, `log/seal`, a blob and its tombstone. A hub's writer must give the same bytes from the same views. The signed files (checkpoint, tiles, roles, keys) are in the vectors of log.md, trust.md and hybrid.md.
- `constants.tsv`, `errors.tsv`.
- `serve.tsv`: the status, the `Cache-Control` value and the type of a file of each class.
- `fresh.tsv`: freshness. `tree.tsv`: dependency trees at and over each limit.
- `sums.tsv`: the checksums file, good and bad.
- `release.tsv` and `install.tsv`: releases and the toolchain install.
- `source.tsv`: what a reader does with two sources. `cache.tsv`: which line of a cache file it may use, and `cachelist.tsv`: which lines a cache file keeps.
- `scenarios.tsv`: a case for each refusal below that needs a signed log. The module's test builds the log itself.

## Constants

| Name | Value | Meaning |
| --- | --- | --- |
| RELEASE_DELAY | 86400 s | `rtly upgrade` waits this long after a seal covered the release entry |
| V1_OVERLAP | 31536000 s | `/v1/` is served this long beside a `/v2/` |
| MAX_TREE_PACKAGES | 2048 | Distinct manifests in one dependency tree |
| MAX_TREE_DEPTH | 64 | Levels of a dependency tree |
| MAX_TREE_BYTES | 8589934592 | Declared bytes of a tree |
| MAX_TREE_ENTRIES | 1000000 | Archive entries of a tree |
| CACHE_CHANGING | 60 s | Cache lifetime of a file that changes |
| CACHE_MISS | 10 s | Cache lifetime of a not-found answer on a path named by a hash |
| CACHE_BLOB | 86400 s | Cache lifetime of a file named by a hash and of a blob |
| MAX_CACHE_LINES | 32 | Manifests listed for one cache key |
| MAX_SEARCH_SHARD | 262144 | Bytes of one search file. A larger one splits by a longer prefix |
| MAX_CHECKSUMS | 65536 | Bytes of a checksums file |

`ROLE_LIFE` (8 days), `STALE_GRACE` (30 days) belong to trust.md, `WITNESS_SKEW`, `PAGE_SIZE` and `MAX_TEXT` to log.md.

## Must be refused and must pass

Refused:

- A chain page whose link breaks, a head that the map does not hold, a seal further than `MAX_SCAN` back, a delayed entry with no proved seal treated as in force.
- A manifest whose name differs from the dependency.
- A tombstone no entry stands behind, a `blocked` tombstone whose entry is not by an operator key, a file refused for a tombstone while a source serves it with its hash.
- A not-found answer, a 429 or a 503 from one source taken as final for a path that a verified file names.
- A checkpoint whose newest cosignature is older than `ROLE_LIFE` (unless the lock grace applies) or ahead of the reader's clock by more than `WITNESS_SKEW`.
- A map file that is not the one the status role names, a stop above the cosigned size that is passed over, an entry logged after its statement expired.
- A cache line whose entry the owner's chain does not hold, a cache line of a stranger taken with the setting off, a display file used for a decision.
- A release of `rtly` with a key signature and no bundle, and one with a bundle and no `match`. A toolchain release with one `match`, or with two from one builder name or one job.
- A checksums file with a blank line, a duplicate name, names out of order or a carriage return.

Must pass:

- A tree of exactly each limit.
- One name at two versions in one tree.
- A source that is down when the other has the file.
- A source that answers 429, then serves the file from the other.
- A checkpoint exactly `ROLE_LIFE` old, and one exactly `WITNESS_SKEW` ahead.

## Decided here

- Reading needs no state of the hub that is not in a file above. The files are the whole interface.
- Nothing in the root chain expires. A reader checks the age of the roles above it only.
- A source that is under load refuses a path for a time and says so with 429 or 503. It refuses nobody for the form of their connection.
- The owner file lists the keys with whether a login added them.
- A toolchain or checker release stands on two matching re-checks from two builder names. The reader checks the names and the matches, not how a builder was started.
- `/v1/` is the version of the paths. It names no program and no release.
