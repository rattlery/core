# Reading the hub

| Item | Value |
| --- | --- |
| Package | verify |
| Imports | accept, archive, manifest, translog (log.md), trust (trust.md), ledger (ledger.md), hybrid, canon. Standard library otherwise |
| Paths | translog.Path builds every path below. This file owns what is at a path and what a reader does with it |
| Vectors | testdata/read: derive.py computes every file and table with its own code. tree/ is a small tree of the files that name themselves by hash or by key id, and the display files |
| Why | Reading is static files that anyone can copy. A reader trusts no copy: everything is proved against the cosigned checkpoint, offline, from the bytes alone |

Every example here is canonical JSON with its hashes cut short. The vectors hold whole ones. A reader needs nothing but this file, the files below and the keys in the root of trust. No path, file or member carries a version number of the hub or of this format. A file says its `format` and a reader refuses one it does not know.

## Paths

Under the `read` base of `trust.json`, except the last two rows. `<hex>` is the 64 digits of a hash and `<id>` the 64 digits of a key id.

| Path | What | Proved by |
| --- | --- | --- |
| `trust/root.json, trust/<n>.root.json, trust/targets.json, trust/snapshot.json, trust/timestamp.json, trust/status.json, trust/status/<n>.json` | The TUF tree. Every status role stays under its version | trust.md |
| `trust.json, sigstore-root.json` | The targets | The targets role |
| `notices.json` | Notices from the hub | The status role |
| `log/checkpoint` | The newest cosigned checkpoint | Its signatures |
| `log/tile/<level>/<n>, log/tile/entries/<n>` | C2SP tiles and entry bundles, with their partial forms, as translog.Path gives them | The checkpoint |
| `log/seal` | The index of the newest seal, as decimal digits and nothing else | An inclusion proof of that entry |
| `heads/sha256/<hex>` | A file of the map of heads, for a seal or for a status role | Its name |
| `chain/<chain>/<page>` | A page of a chain, for example `chain/owner/acme/0` | The `prev` links from the head |
| `evidence/sha256/<hex>` | What an entry's `evidence` names: a statement wrapper. For a seal, the cosigned note with that hash. For any other entry by `hub` there is no file, and a reader computes the hash from the entry | The entry |
| `key/<id>` | A public key, the 1984 bytes of hybrid.md | Its id |
| `receipt/sha256/<hex>` | The receipt of the entry with that hash | Itself |
| `package/<owner>/<name>.json, owner/<owner>.json, search/<prefix>.json, cache/<owner>/sha256/<hex>` | Display files, for the website and for finding things | Nothing. A reader never decides on them |
| `blob/sha256/<hex>`, under the `blob` base | A file of a version | Its name |
| `blob/tombstone/sha256/<hex>`, under the `blob` base | The tombstone of a file that was ended (log.md). It stays when the same bytes are served again | The entry it names |

- translog.Path must list the kinds `key` (an id), `tombstone` (a hash) and `cache` (an owner and a hash), which log.md does not list yet. Their forms are the paths in the table.
- A display file is rendered from the ledger's views, and its members are in the table below. It has a hard size: a package file lists the newest `PAGE_SIZE` versions and says `more` when older ones exist, a search file larger than `MAX_SEARCH_SHARD` splits by a longer prefix, and a cache file lists at most `MAX_CACHE_LINES` manifests of one owner, the lowest log index first.
- A label shown is one of those that ledger.md lists for a version: advisory, pending, quarantined, revoked, yanked.
- A display file may gain members. A reader ignores a member it does not know and decides on none of them. A file with a `format` the reader does not know is refused with `bad_format`, and the reader goes on without it.
- The fixed names are `trust/*`, `trust.json`, `sigstore-root.json`, `notices.json`, `log/checkpoint` and `log/seal`. A source never refuses these for load.

## Serving

- The blob base serves every file, a tombstone too, as `application/octet-stream` with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`. Every other file carries `nosniff` too. `*.json` is `application/json`, `log/checkpoint` and `log/seal` are `text/plain; charset=utf-8`, and the rest is `application/octet-stream`.
- A file whose path holds `sha256/`, and `key/<id>`, never changes and is cached for `CACHE_BLOB`, except a cache file. A cache file (`cache/<owner>/sha256/<hex>`) grows and is cached for `CACHE_CHANGING` with every other file. The header is `Cache-Control: public, max-age=<seconds>`.
- A path that holds nothing is answered as not found. That answer is cached for `CACHE_MISS` on a path that never changes, and is `no-store` on any other path, a cache file included, so it never hides the next tile, a new chain page, a new package or a new cache line. The hub puts a checkpoint on a source no sooner than `CACHE_MISS` after the last file below it.
- A source may answer 429 or 503 when too many reads were asked of it, with `Retry-After` and `Cache-Control: no-store`. That is a refusal of this source for a time. It is never a not-found answer and never a fault of the reader. A reader waits for no `Retry-After` longer than `WRITE_RETRY` (api.md), counted from its first send. A source refuses nobody for what the connection is: not for the key exchange of its TLS, not for an address. It may label the traffic.

## Display files

Canonical JSON. A member is a name that ledger.md gives to a view. The vectors hold one of each.

| File | Members | From |
| --- | --- | --- |
| `notices.json` | `format, notices`: objects with `at, id, text` of at most `MAX_TEXT` bytes, and `url` | The hub's settings. The one file here that a role signs, and still only text to show |
| `package/<owner>/<name>.json` | `format, more, name, publishers, rule, versions`: objects with `version, manifest, publish, index, by, state, labels, withdrawn` | One package of `Chain.Owner` |
| `owner/<owner>.json` | `format, chain, reserved, released, tag, keys, waiting, packages`: `keys` and `waiting` as ledger.md gives them, `packages` objects with `name` and `rule`. `lapses` is not published | `Chain.Owner` |
| `search/<prefix>.json` | `format, prefix`, and either `packages`: objects with `description, name, version`, or `shards`: the longer prefixes it was split into | Every package whose name starts with the prefix: its newest available version, and the description of its manifest |
| `cache/<owner>/sha256/<hex>` | `format, key, owner, lines`: objects with `index, manifest` | Every manifest of that owner with that `cache_key` (manifest.md), and the log index of its publish entry |

- `key` of a cache file is the `cache_key` in the hash form. A key in `keys` has `id, origin, state, added, since, ends, via`. `origin` is `own` or `login` and shows who added the key. `via` is `key` or `login` and shows how the key was ended, and is empty while it is in force. `released` is false on a live chain.
- `format` is 1 in every file. `withdrawn` is a boolean. A package of `Chain.Owner` has no `rechecks` or `roles`, and a display file carries none.
- A key id in a file is the bare 64 digits. A `by` is `key:<id>`, as log.md has it.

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
type Source interface {
    Chain(chain string) (*ledger.Chain, error)
    File(path string) ([]byte, error)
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

var ErrNotFound, ErrUnavailable error

func Evidence(e translog.Entry, wrapper []byte, pub hybrid.PublicKey, b trust.Bundle, k Keyless) error
func Facts(v ledger.Version, o ledger.OwnerView, stale bool) accept.Facts
func Package(in Input, s Source, b trust.Bundle, k Keyless, p accept.Policy, now int64) (accept.Result, error)
func Tree(root Input, s Source, b trust.Bundle, k Keyless, p accept.Policy, max Limits, now int64) ([]Resolved, error)
func ParseChecksums(data []byte, source bool) (Sums, error)
func Release(product string, mode Mode, c *ledger.Chain, index int64, checksums, bundle []byte, b trust.Bundle, k Keyless, now int64) error
```

`Input.Manifest` is the hash from the lock, or empty. `Resolved.Files` maps a role to a file hash. `Source.Chain` returns a chain that `translog.VerifyChain` has proved, for `owner/<owner>` or `product/<product>`. `Source.File` reads a path from the sources by the rules of Sources, and gives `ErrNotFound` when every source answered 404 and `ErrUnavailable` when any other failure remains. `Facts` gives only the labels that ledger.md lists, so a label accept does not know never reaches `accept.Check`, and `Rechecked` is false in this version, since a re-check of a package is not in the first release. `Evidence` is what `Facts` takes for `accept.Facts.Evidence`. The parts of a CI identity are `translog.Parts` (log.md), so core does not import rtly. A fetch of one package:

1. The reader holds a `trust.Bundle` from `trust.Update` and `trust.Load`, whose checkpoint is the one that `translog.VerifyCheckpoint` proved. Freshness is below. Every error of trust.md passes unchanged, `fork` and `rollback` among them.
2. `translog.VerifyChain` for the owner's chain. For each delayed entry, and each entry by an operator key, prove the index hints the page gives.
3. `ledger.Reduce` over the chain. Then take the newest status role, walk the map it names to this chain, and read the chain's entries above the proved head (log.md). Apply each stop among them: as a refusal for a key, a publisher, a version or a file it ends, and as a warning otherwise. A stop the witness has not seen never gives a right, and no other entry above the cosigned size counts for anything. A stop of this kind that ends what was asked for is `unseen_stop`.
4. For the version: fetch the manifest by its hash, check it against the lock if there is one (`lock_mismatch`), check the publish entry's evidence (`Evidence`: the signature or the bundle, `by`, and that the entry's `time` lies within the statement's life), then `accept.Check` with the merged policy.
5. Fetch each file by hash and unpack with `archive.Extract`. A file that every source gives with the right hash but another size or other entries than the manifest states is `bad_file`. A file that a source serves with its hash is used, whatever tombstone lies beside it. Only when every source answered 404 for the file does the reader ask for its tombstone (Sources).

### Freshness

Freshness is trust.md's. The time of a checkpoint is `cosigntime`, the Required-th newest of its cosignature times, and the limit is the lower of `expires - 1` and `cosigntime + ROLE_LIFE` (Load). The checkpoint's size equals the timestamp's `cosigned`, and `trust.Update` decides everything about its size. A cosignature dated more than `WITNESS_SKEW` ahead of the reader's clock is `time_ahead`, which `trust.Update` and `translog.VerifyCheckpoint` give for any verified cosignature, and it passes unchanged. Checked in this order:

1. A reader may ask for a fresher state with `--max-age` (cli.md): `now - cosigntime` above that is `trust_expired`, and no grace applies. A value above `ROLE_LIFE` changes nothing, since the limit is lower.
2. `now` up to the limit: fresh. Above it, a project with a lock goes on for `STALE_GRACE` with every version marked `stale` for `Facts`, to use what it already holds and take nothing new. Above that, or with no lock, it is `trust_expired`.

Nothing in the root chain has an end date. A reader never refuses on the age of a root, only on the roles above.

### Sources

Each source may serve any file. A source that is older is used as far as it goes. A reader asks each source in order, then the first once more. A source's final answer is the file, 404, a refusal (429 or 503), or bytes whose hash is not the name. A tombstone path is the exception: its name is the hash of the blob it speaks of, so it is judged by the entry behind it and never by its own hash. The last three are faults of that source, and the reader does not tell them apart. The result of a path that a verified checkpoint, chain or manifest names:

- Any source gave the file: the file.
- Every source answered 404: for a blob, the tombstone question, for any other path `ErrNotFound`.
- Any other pair: `ErrUnavailable`, and the reader tries again later.

The tombstone question asks every source for `blob/tombstone/sha256/<hex>`. No source has one, or none parses: `ErrUnavailable`. One parses and an entry stands behind it: `gone`, and the message says which reason. One parses and no entry stands behind it: `bad_tombstone`. A `blocked` tombstone needs an entry by an operator key.

## Dependency trees

`Tree` walks without recursion, with a visited set of manifest hashes, so a walk always ends. The root counts as one package at depth 1, and `depth` is the number of manifests on the longest path from the root through the graph of distinct manifests, whatever order the walk took. A dependency cycle has no longest path and is `tree_limit`. It hashes the bytes `Source.File` gives. Every manifest it fetches must carry the name and version the dependency named, else `dep_mismatch`. It counts distinct manifest hashes, so one name at two versions is allowed, the store is keyed by manifest hash and the lock lists both. A tree that has at most the limit in each of `MAX_TREE_PACKAGES`, `MAX_TREE_DEPTH`, `MAX_TREE_BYTES` of declared size and `MAX_TREE_ENTRIES` archive entries is allowed. One more in any of the four is `tree_limit`. A mismatch is found when the manifest is fetched, before it is counted, so it wins over a limit. `Limits` can only lower these constants. rtly checks free bytes and free inodes against the totals before it unpacks.

## Cache hits

A dependency's files always come from the manifest the lock names. For the project's own build a line of a cache file is used only when all of these hold: the file is that of the project's own owner or of an owner on the user's trusted list in the settings file (cli.md), the file's name is the `cache_key` of the manifest it names, and the reader has proved the manifest's publish entry in that owner's chain, with the same manifest hash as the line. The `index` of a line is a hint. A hit never changes the lock. A line of another owner is never used, and nothing else decides the tier: the reader concludes it with the accept rule.

## Releases

A release is an entry of kind `release` in the chain `product/<product>`. The products are `rtly`, `toolchain` and `checker`. The chain holds `release`, `advisory` and `recheck` entries. ledger.md must admit `recheck` there, asked by a `job:` form. The release names the hash of `checksums.txt` in `checksums`. `Release` judges the entry at `index` and accepts it only when all of these hold, checked in this order:

1. The mode fits the product: `Upgrade` and `Urgent` for `rtly`, `Install` for the others. Else `release_refused`.
2. The entry is by a release key whose range holds its index. Else `release_refused`.
3. For `rtly`, which a workflow builds: a Sigstore bundle over `checksums.txt` verifies and its publisher string equals `release.workflow` of the targets. A release key and no bundle is `release_refused`. The bundle's time is not compared with the entry's (keyless.md).
4. No advisory names the version or the hash of `checksums.txt`. No earlier release of the chain names that hash. For `Upgrade` and `Urgent` it is also the highest version that no advisory names, and a reader never moves down from the version it runs. Else `release_refused`.
5. Others stand behind it. A `recheck` counts when it is by a `job:` key, its result is `match`, its `manifest` is the hash of `checksums.txt`, and its product and version are the release's. `rtly` needs one. `toolchain` and `checker` have no workflow identity and need two, from two different keys and two different `builder` names. Fewer is `release_wait`, since the others may come later.
6. For `Upgrade` only: `RELEASE_DELAY` has passed since the seal that first covered the release entry, counted from the lower of its `at` and its own time (log.md). Exactly `RELEASE_DELAY` is enough. Else `release_wait`. `Urgent` skips this wait and nothing else: the key, the bundle, the advisory check and the re-checks stay. It is for an urgent fix that the user has read about.

So a stolen release key is never enough alone, since it cannot ask a `recheck`, and nor is a takeover of the GitHub organisation or of one builder. The rebuild says that the files are what the source of `checksums.txt` gives. It says nothing about the source. `rtly` never replaces itself unasked (cli.md).

### checksums.txt

- Bytes of ASCII, lines ending in a line feed, at most `MAX_CHECKSUMS` bytes, with at least one file line.
- For `toolchain` and `checker` the first line is `source <hash>` in the hash form of manifest.md: the hash of the source that the re-checks rebuilt from. For `rtly` there is no such line.
- Each file line is 64 lower-case hex digits, two spaces and a name of 1 to 100 bytes from `a-z A-Z 0-9 . _ -`. Names are unique and in ascending bytewise order. Nothing else: no blank line, no comment, no tab, no carriage return.
- `ParseChecksums` gives `bad_checksums` for anything else.

Assets of `rtly`: an archive for each platform, an SPDX file, `checksums.txt`, its Sigstore bundle and its receipt, as assets of the GitHub release. Assets of `toolchain` and `checker`: the archives and `checksums.txt`, each under the blob address by its hash. The hub's own program is not a product of this file and has no public chain.

### Toolchain install

A manifest names a toolchain by the hash of its archive. A reader installs it so:

1. Walk `product/toolchain`, newest release first, at most `MAX_RELEASE_WALK` releases. For each, read its `checksums.txt` (blob address, by the hash the entry names, then `ParseChecksums` with `source`). A release whose file is missing, does not parse or does not list the hash is passed over.
2. For the first release that lists the hash, `Release("toolchain", Install, ...)`. The first that gives nil is the install evidence. When none does, the reader returns the error of the newest release that listed the hash, and `release_refused` when none listed it.
3. Fetch the archive by its hash from the blob base, with the rules of Sources, and unpack with `archive.Extract`.

The same walk finds a `checker` that `accept` names. A reader cannot tell which machine started a builder, so a public text claims no more than the two `match` entries from two keys and two builder names.

## Errors

The errors of `verify` itself, closed. Errors of the packages it calls pass through unchanged, and so do those of trust.md. `errors.tsv` holds a case for each.

| Code | Function | Meaning |
| --- | --- | --- |
| `bad_evidence` | Evidence | A signature or a bundle that does not verify, a `by` the evidence does not give, an entry whose `time` lies outside its statement's life, or a publish bundle outside that life |
| `lock_mismatch` | Package | The manifest is not the one the lock names |
| `dep_mismatch` | Tree | A manifest with another name or version than the dependency named |
| `tree_limit` | Tree | A dependency tree past one of its four limits, or with a cycle |
| `bad_file` | Package | A file with the right hash and another size or other entries than the manifest states |
| `gone` | Package | A tombstone that an entry stands behind. The message says which reason |
| `bad_tombstone` | Package | A tombstone that parses and that no entry stands behind |
| `unseen_stop` | Package | A stop that the witness has not yet seen ends what was asked for |
| `bad_checksums` | ParseChecksums | A checksums file that is not in the form above |
| `bad_format` | Display | A display file with a `format` the reader does not know |
| `release_refused` | Release | A release that fails the mode, the key, the bundle or the advisory and hash checks, or that no entry names |
| `release_wait` | Release | A release with too few matching re-checks, or inside `RELEASE_DELAY` |

## Vectors

- `tree/` is the files that name themselves or hold no signature: one of each display file, two keys, `heads/sha256/<hex>` (a root node, a node and a bucket), `log/seal`, a blob and its tombstone. A hub's writer must give the same bytes from the same views. The signed files (checkpoint, tiles, roles) are in the vectors of log.md and trust.md.
- `constants.tsv`, `errors.tsv`.
- `serve.tsv`: the status, the `Cache-Control` value and the type of a file of each class.
- `fresh.tsv`: freshness. `tree.tsv`: dependency trees at and over each limit.
- `sums.tsv`: the checksums file, good and bad.
- `release.tsv` and `install.tsv`: releases and the toolchain install.
- `source.tsv`: what a reader does with the final answers of two sources, and `tomb.tsv`: the tombstone question. `cache.tsv`: which line of a cache file it may use, and `cachelist.tsv`: which lines a cache file keeps.
- `scenarios.tsv`: a case for each refusal below that needs a signed log. The module's test builds the log itself.

## Constants

| Name | Value | Meaning |
| --- | --- | --- |
| RELEASE_DELAY | 86400 s | `rtly upgrade` waits this long after a seal covered the release entry |
| MAX_TREE_PACKAGES | 2048 | Distinct manifests in one dependency tree |
| MAX_TREE_DEPTH | 64 | Levels of a dependency tree |
| MAX_TREE_BYTES | 8589934592 | Declared bytes of a tree |
| MAX_TREE_ENTRIES | 1000000 | Archive entries of a tree |
| CACHE_CHANGING | 60 s | Cache lifetime of a file that changes |
| CACHE_MISS | 10 s | Cache lifetime of a not-found answer on a path that never changes |
| CACHE_BLOB | 86400 s | Cache lifetime of a file that never changes |
| MAX_CACHE_LINES | 32 | Manifests listed in one cache file |
| MAX_SEARCH_SHARD | 262144 | Bytes of one search file. A larger one splits by a longer prefix |
| MAX_CHECKSUMS | 65536 | Bytes of a checksums file |
| MAX_RELEASE_WALK | 64 | Releases a toolchain install reads |

`ROLE_LIFE` (8 days) and `STALE_GRACE` (30 days) belong to trust.md, `WITNESS_SKEW, PAGE_SIZE` and `MAX_TEXT` to log.md, and `WRITE_RETRY` to api.md.

## Must be refused and must pass

Refused:

- A chain page whose link breaks, a head that the map does not hold, a seal further than `MAX_SCAN` back, a delayed entry with no proved seal treated as in force.
- A manifest whose name differs from the dependency.
- A tombstone no entry stands behind, a `blocked` tombstone whose entry is not by an operator key, a file refused for a tombstone while a source serves it with its hash.
- A not-found answer, a 429 or a 503 from one source taken as final for a path that a verified file names.
- A checkpoint past the limit of freshness (unless the lock grace applies) or with any verified cosignature time ahead of the reader's clock by more than `WITNESS_SKEW` (`time_ahead`).
- A map file that is not the one the status role names, a stop above the cosigned size that is passed over, an entry logged after its statement expired.
- A cache line whose entry the owner's chain does not hold, a cache line of a stranger, a cache file whose name is not the `cache_key` of the manifest a line names, a display file used for a decision, a display file of an unknown format used at all.
- A release of `rtly` with a key signature and no bundle, and one with a bundle and no `match`. A toolchain release with one `match`, with two from one key or one builder name, or with a `recheck` asked by the release key.
- A release that names a checksums hash an earlier release or an advisory names.
- A checksums file with a blank line, a duplicate name, names out of order or a carriage return.

Must pass:

- A tree of exactly each limit.
- One name at two versions in one tree.
- A source that is down when the other has the file.
- A source that answers 429, then serves the file from the other.
- A checkpoint exactly at the limit of freshness, and one exactly `WITNESS_SKEW` ahead.
- An upgrade exactly `RELEASE_DELAY` after the covering seal.

## Decided here

- Reading needs no state of the hub that is not in a file above. The files are the whole interface.
- No path, file member or constant carries a version. A file says its `format`, a reader refuses one it does not know, and a break is a new file name beside the old one.
- Nothing in the root chain expires. A reader checks the age of the roles above it only.
- A source that is under load refuses a path for a time and says so with 429 or 503. It refuses nobody for the form of their connection.
- A toolchain or checker release stands on two matching re-checks from two keys and two builder names. The reader checks the keys, the names and the matches, not how a builder was started.
- The cache file is per owner, so one owner's lines never push another's off the list.
