# Ledger

Version 1. This is the contract for `core/ledger`, the one reducer that turns the chains of the transparency log into what a client may trust: who owns a name, which keys count, who may publish, which versions are served and under which labels. The hub runs it before it logs an entry and every client runs it after it reads the log, so both must reach the same answer from the same entries. The vectors in `testdata/ledger` are part of the contract. The Go signatures below are the single source.

| | |
| --- | --- |
| Package | `core/ledger` |
| Imports | translog, manifest |
| Vectors | `testdata/ledger`, built by `derive.py` from the rules below and shared with no Go code |
| Why | A key can be lost or stolen and a name can be squatted. One reducer, with waits that anyone can watch in the log, lets an owner recover with a wait that a key holder can cancel and lets a client refuse what the log has not shown |

## Scope

This file fixes the chains of an owner and of a product, and the checks the hub makes before it logs. It does not fix who may ask (the statement and its signature are translog's), how a login becomes a tag, how a rate limit works or what the hub shows before a checkpoint covers an entry. Limits on counts, such as keys for each owner or packages for each owner, are settings of the hub and are not in this file. Only formats and rules that a client must repeat are here.

Entries of kinds that have no effect yet (recheck on an owner chain, policy other than recover on a name, labels other than yanked, a label with no version, a cancel of unhold, a key op other than add, revoke and recover) get the finding `later`. They stay in the chain and keep the links. A later version of this file gives them effect, and a reader of this version shows nothing for them.

## Go API

```go
package ledger

type Fact struct {
    Entry  translog.Entry
    Index  int64
    Seal   int64
    Counts int64
    Files  []string
}

type Roles interface {
    Holds(role, keyID string, index int64) bool
}

type Finding struct {
    Entry string
    Index int64
    Code  string
}

type Lapse struct {
    Tag string
    At  int64
}

type Chain struct{ /* unexported */ }

func Reduce(name string, facts []Fact, roles Roles, blocks Blocks) (*Chain, error)
func (c *Chain) Sealed(index, seal, counts int64)
func (c *Chain) Findings() []Finding
func (c *Chain) Lapses(asOf int64) []Lapse
func (c *Chain) Check(f Fact) string
func (c *Chain) Apply(f Fact) string
func (c *Chain) Owner(asOf int64) OwnerView
func (c *Chain) Product(asOf int64) ProductView

type Hub struct{ /* unexported */ }

type Claim struct {
    Login string
    Tag   string
    Now   int64
}

type Blocks interface {
    Blocked(file string, index int64) bool
}

func NewHub(roles Roles, reserved []string) *Hub
func LoadHub(data []byte, roles Roles, reserved []string) (*Hub, string, error)
func (h *Hub) Marshal(root string) []byte
func (h *Hub) Check(f Fact, claim Claim) string
func (h *Hub) Apply(f Fact, claim Claim) string
func (h *Hub) Chain(name string) *Chain

type OwnerView struct {
    Chain    string        `json:"chain"`
    Reserved bool          `json:"reserved"`
    Released bool          `json:"released"`
    Tag      string        `json:"tag"`
    Keys     []KeyView     `json:"keys"`
    Waiting  []WaitView    `json:"waiting"`
    Lapses   []Lapse       `json:"lapses"`
    Packages []PackageView `json:"packages"`
}

type KeyView struct {
    ID     string `json:"id"`
    Origin string `json:"origin"`
    State  string `json:"state"`
    Added  int64  `json:"added"`
    Since  int64  `json:"since"`
    Ends   int64  `json:"ends"`
    Via    string `json:"via"`
}

type WaitView struct {
    Entry   string `json:"entry"`
    Index   int64  `json:"index"`
    Of      string `json:"of"`
    Subject string `json:"subject"`
    Counts  int64  `json:"counts"`
}

type PackageView struct {
    Name       string          `json:"name"`
    Rule       string          `json:"rule"`
    Publishers []PublisherView `json:"publishers"`
    Versions   []VersionView   `json:"versions"`
}

type PublisherView struct {
    Publisher string `json:"publisher"`
    Bound     int64  `json:"bound"`
    Since     int64  `json:"since"`
}

type VersionView struct {
    Version   string   `json:"version"`
    Manifest  string   `json:"manifest"`
    Publish   string   `json:"publish"`
    Index     int64    `json:"index"`
    By        string   `json:"by"`
    State     string   `json:"state"`
    Labels    []string `json:"labels"`
    Withdrawn bool     `json:"withdrawn"`
}

type ProductView struct {
    Chain      string         `json:"chain"`
    Releases   []ReleaseView  `json:"releases"`
    Advisories []AdvisoryView `json:"advisories"`
}

type ReleaseView struct {
    Version   string `json:"version"`
    Commit    string `json:"commit"`
    Checksums string `json:"checksums"`
    Index     int64  `json:"index"`
    Hash      string `json:"hash"`
}

type AdvisoryView struct {
    Versions []string `json:"versions"`
    Hashes   []string `json:"hashes"`
    Entry    string   `json:"entry"`
}

type Error struct{ Code string }

func (e *Error) Error() string
```

- The views are the exported types above, with the JSON members of the section Views as their tags. A reader such as read.md may rely on these and on nothing else of the chain. `Withdrawn` is true when any role of the version is withdrawn.
- `name` is the chain name of translog: `owner/<owner>` or `product/<product>`. A chain holds only the entries of that chain, in log order. A fact that is not of this chain, an order or a seal included, is `bad_target`. It does not move the head and does not use its evidence.
- `Index` is the log index of the entry. `Seal` is the log index of the first seal that covers the entry, or -1 if none does. `Counts` is the second from which a wait of the entry counts, which is the lower of the seal's at and the seal's time, or 0 if Seal is -1. All of them are int64, as in translog.
- `Roles` answers whether a key held a role at a log index. The role is operator, release or job. A key holds it from the index that put it in the trust bundle up to but not including the index that took it out. The implementation is trust.Bundle.
- `Reduce` applies every fact in order with Apply and never refuses one. Its error is an `*Error` with the code `bad_name` for a name that is neither of the two forms, or `bad_order` for indexes that do not rise, and the chain is then nil. A refused fact is a Finding and changes nothing, except that a fact that links is part of the chain and moves the head. `blocks` answers whether a file was blocked at a log index by the quarantine entries of the whole log, from any chain, that were live then: a quarantine blocks from the index after its own, and a cancel lifts the block from its own index. A publish with a blocked file is `blocked`. The hub refuses it and never logs it, so a chain that a client reads holds none, and it does not move the head. The `.replay` files carry the blocks as `block` rows.
- `Sealed` tells a chain that a seal now covers an entry. Reduce over facts that hold their final Seal and Counts gives the same chain as Apply of each fact followed by Sealed when its seal passes.
- `Check` gives the finding code Apply would give and changes nothing. `Check` and `Apply` of a chain that has no owner give `no_right` for any entry that is not an owner entry. `Apply` gives the same code and then changes the chain. The empty string means the entry has effect or is a delayed entry that is now waiting.
- `Owner` and `Product` give the view at a time in seconds. Neither changes the chain. The view of a name that is not a chain of that form is the zero view. `Lapses` lists each claim that lapsed and a new owner entry restarted, and the current claim if it has no effective publish and `LAPSE_CLAIM` has passed since its time (the chain is then released), and the tag of each is barred from a new claim.
- `Hub` holds many chains, the reserved names and the blocked files. `Chain(name)` is nil for a chain the hub does not hold. `Check` and `Apply` send the fact to its chain, which is made on the first owner entry or, for a product, on its first entry, and do the admission rules of the section Hub. A refused first entry leaves no chain. `Claim` is what the hub knows about the asker and the entry cannot say: the GitHub login name, the tag of that login, and the hub's clock. A `Chain` and a `Hub` are not safe for concurrent use: the caller holds one lock around every call, `Check` and the views included.
- `reserved` is the lines of `spec/reserved.txt`. NewHub takes them as given. The file holds valid owner names, one in a line, sorted bytewise, with no repeat, no two of the same skeleton and a final line feed.

## Judging an entry

An entry is judged once, in log order, against the chain as it stands at the entry's index. Judging gives a finding code or none. A refused entry changes nothing.

- The time of an entry is its `carried` if it has one and its `time` if not. `carried` counts only on a carryable entry, as the class table of translog's log.md says: every stop, and every cancel whatever its `of`. On any other entry `carried` is ignored. Entries are judged in index order, so a carried entry never sees the effect of a later index that carries an earlier time. A carried stop is tested, including its asker, at its carried time. Everything below that says "at the time" means that.
- Checks go in this order: chain membership (`bad_target`), then `bad_link`, then `replayed`, then `later`, then the rights and the rest. An entry whose `prev` is not the head of the chain is `bad_link`. It is not part of the chain, does not move the head and does not use its evidence. The first entry of a chain has no prev and the head is then empty. A log never holds an entry that does not link, since the hub and the witness refuse it. `bad_link` is what the fold gives a fact list that the hub did not build: it judges every fact it is given, and a `bad_link` fact is not part of the chain.
- An entry whose `evidence` an earlier entry of the chain has already used is `replayed`. A refused entry other than bad_link and bad_target of another chain uses its evidence all the same, so a refused statement cannot be asked again. The used evidence stays after a lapse restarts the chain.
- An entry that is not of this chain's kind set, or names an owner or a product other than the chain's, is `bad_target`.
- A kind that has no effect yet is `later`. This is judged before the rights, so a later entry is later for anyone.
- On an owner chain with no owner, because none was ever claimed or the owner was released, every entry but an owner entry is `no_right`, and this is judged before `later`.
- Every other refusal is in the section Findings.

### Delayed entries and seals

A delayed entry does not act when it is logged. It acts at `Counts` plus its delay, and only if its Seal is below the index of the entry that is being judged. A seal that comes after the entry in the log never counts for it. A delayed entry whose Seal is -1 never acts until a seal covers it. So no wait can be shortened by the hub or by the asker, and a reader that has only a prefix of the log judges each entry the same way as one that has all of it.

- The effects of a chain are replayed in order of the time they act. At the same time, a wait that ends comes before an entry that acts at once, and then the lower index comes first.
- A delayed entry that acts but whose asker is a key that is no longer in force at that time has no effect. An operator-asked add is void if the operator range has ended by then. Every wait asked by a login-origin key is tested against the owner-wide strict bar again when it acts, and fails if any name of the owner is strict then.
- A waiting act needs its right twice: at the index of the asking entry and at the maturing entry. The maturing entry is the first entry of the chain whose time is at or after the second the wait ends, or the judged entry if none is. A role that ended between them voids it. A view uses the head index when no such entry exists. A role rotation after the maturing entry changes nothing.
- A wait is inclusive: an entry acts at the second `Counts` plus the delay, not one second before.
- A cancel removes a waiting entry. It cannot remove one that has acted, that has no effect or that is already cancelled, which is `bad_target`. Log.md's class table says what a cancel may target. A wait that is only the matured part of a revoke, or the asker of a wait that is no longer in force, is judged again when the wait ends, so a right that went in the meantime stops it.

## Who may ask what

The first column is the kind, the others the forms of `by` that may ask it. A form not listed is `no_right`. translog checks the grammar of `by` and this table fixes the rights.

| Kind | key (account key) | key (publisher only) | ci | login | operator | release | job, hub |
| --- | --- | --- | --- | --- | --- | --- | --- |
| owner | no | no | no | with a key | without a key | no | no |
| key add | yes | no | no | yes | on a reserved owner | no | no |
| key revoke | yes | no | no | yes | no | no | no |
| key recover | no | no | no | yes | no | no | no |
| bind | yes | no | no | no | no | no | no |
| cancel (add, unhold, rule, withdraw) | yes | no | no | yes | no | no | no |
| cancel (recover) | own key | no | no | no | no | no | no |
| cancel (revoke) | yes | no | no | yes | no | no | no |
| cancel (quarantine) | no | no | no | no | yes | no | no |
| policy recover with the value key | yes | no | no | yes | no | no | no |
| policy recover with the value login | own key | no | no | yes, waits | no | no | no |
| publish | the publisher | the publisher | the publisher | no | no | no | no |
| withdraw | yes | no | no | no | no | no | no |
| label yanked set | yes | the publisher | the publisher | no | no | no | no |
| label yanked clear | yes | no | no | no | no | no | no |
| quarantine, advisory | no | no | no | no | yes | no | no |
| release | no | no | no | no | no | yes | no |
| recheck (product chain) | no | no | no | no | no | no | job: yes |

- The login wrapper of log.md, the unsigned form, covers only key add and revoke, policy recover with the value key or login, and cancel.
- Strict works per owner. Once any name of an owner is strict, the login and every key a login added (origin login) may ask only the loosening of a name that is strict, which waits. The loosening of any other name of that owner is `no_right` too, since the rights are judged first. Everything else they ask on that owner, on any name or on keys, including a cancel, a bind and a key add, revoke or recover, is `no_right`, until the loosening has acted. Any own key in force cancels a login's loosening. The vector `strict_owner` has one strict and one loose name.
- An account key is a key that the chain knows and has not ended, whether it has a publisher binding or not. On a strict name only own keys count as account keys for that name, and the owner-wide bar above also holds for keys of login origin. A key that is ended never asks and never publishes again.
- The form hub acts on no chain and gets `no_right`. The form job acts only on a product chain, and only with a recheck.
- On a name that is not strict the login is the identity and acts at once. A stolen login that owns a name that is not strict is the accepted price. Strict mode is the only defence. The trust in a login rests on the hub's word, and the tag in `login:<tag>` must derive from the immutable GitHub account number, never from the login name.
- The operator and release forms need `Roles.Holds` to say the key holds that role at the entry's index.
- A login is the form `login:<tag>` where the tag is the tag of the owner entry. A reserved owner has no tag, so no login acts on it.
- A key that acts for an owner is the owner's. The key of a publish must also be bound and in force, as below.

## The owner chain

### Owner

- `owner` by a login with a key claims the name. The key is an own key from the time of the entry. `owner` by the operator without a key reserves the name for the operator and has no tag. Any other form, or a key on a reservation, or no key on a claim, is `no_right`.
- A second owner entry on a chain that is not released is `name_taken`.
- A claim with no effective publish (any accepted publish) `LAPSE_CLAIM` after its time is released. A released chain acts as empty: every entry but an owner entry is `no_right` and the view says released. A new owner entry on a released chain starts the chain again with nothing carried over, and the lapsed claim stays as a lapse record in `Lapses` that the hub reads. A reservation never lapses. A chain that has had an effective publish never lapses.

### Keys

A key has an origin, and the origin is public. `own` is the key of the owner entry and any key that an own key added. `login` is any key that a login added, a key that a login-origin key added and the key of a recovery.

- `key add`. A key asks, or the login asks, or the operator asks on a reserved owner that has no key and no waiting add. The key added is not known to the chain and has no waiting add and no waiting recover, or the entry is `no_op`. It acts at once if the login asks or if no publish has taken effect on the chain, and after `DELAY_ADD` otherwise. The operator's add always waits and needs the operator role again when it acts. The origin is that of the key that asks, `login` for the login, `own` for the operator. A key that was ever ended is never added again, so that add is `no_op`.
- `key revoke`. A key or the login asks. The target must be a key of the chain, or the entry is `bad_target`. A key that is already ended is `no_op`, and so is a key revoke of a key that has a waiting revoke already. `from`, if present, is at most the entry's own index, or the entry is `bad_target`. A revoke that would leave no key in force is `no_op`. A waiting add counts as a key left only if its asker is not the target and is still in force. By the login it acts at once and the key is ended `via login`, and every waiting revoke of that key is killed, so a later cancel of one is `bad_target`. By a key it acts at once if the key revokes itself, or if an own key revokes a login-origin key, and after `DELAY_REVOKE` otherwise. Any account key, the target included, may cancel the wait.
- The part of a revoke that reaches back, which is a `from` below the entry's own index, waits `DELAY_REVOKE` as a wait of its own whoever asks, even when the key is ended at once. The part at or above the entry acts at once. Only an own key in force may cancel the retro wait.
- `key recover`. Only the login. The new key must not be known and must not have a waiting add, or the entry is `no_op`. It waits `DELAY_ADD`, whether or not a publish has taken effect, and an own key in force may cancel the wait. A second recover to a key that already has a waiting one is `no_op`. When the wait ends it ends every key in force `via login`, ends every binding that a key it ends added, fails every wait asked before it, and adds the new key with the origin `login`. The new key is a key of the chain only from then on. A key id once known is never added again. The login alone asks. An entry with a cosigners field is `bad_entry` in the log and never reaches the fold.
- A key that is ended is never in force again. A bound publisher whose key is ended no longer publishes, strict name or not. A revoked key never returns, whatever happens to the rule of a name later. Revocation is decided when the revoke acts and never when a view is made.

### Names, bindings and publishers

A name belongs to the owner whose part it carries. `acme/geo` is a name of `acme`.

- `bind add`. An account key asks. A key publisher must be a key in force, or the entry is `bad_target`. A binding that exists or waits is `no_op`. It acts at once if no publish has taken effect on the chain, and after `DELAY_ADD` otherwise. A CI publisher is bound the same way and needs no key of its own.
- `bind remove`. An account key asks. It acts at once, ends the binding and cancels a waiting add of it. A binding that does not exist and does not wait is `no_op`.
- `publish`. The `by` is a publisher bound to the name. A key publisher must be in force. A publish of a version that exists is `version_exists`. A publish whose files hold one that a quarantine blocked is `blocked`. The version is shown with its manifest hash and the log index. A publish is never changed: the later entries add labels.
- `withdraw`. An account key asks. roles is an array, as translog's log.md says. The version must exist. It waits `DELAY_WITHDRAW` for the roles it names and can be cancelled. When the wait ends the roles are listed as withdrawn: a client no longer fetches the file of that role from the hub. It is `no_op` only if every role it names is already withdrawn or waiting.
- `label yanked`. `set` by an account key or by a bound publisher, `clear` by an account key. The version must exist. Setting a set label or clearing a clear one is `no_op`. Both act at once. A yank is advice: a client resolves to another version and keeps the one it already holds.

### Strict names

A name is `login` by default. `policy recover` with the value `key` makes it `key` (strict) and with the value `login` makes it login again. A name must have a binding or a version, or the entry is `bad_target`.

- Setting strict is a stop. An account key or the login asks, and it acts at once. Already strict is `no_op`.
- Turning strict off is a rule change that waits. An own key asks and the wait is `DELAY_ADD`. The login asks and the wait is `DELAY_REGAIN`, and any own key in force may cancel it. A login-origin key cannot ask. A name already login, or with a waiting loosening, is `no_op`.
- On a strict name only own keys count as account keys for bind, withdraw, yank and cancel on that name. The owner-wide bar above holds for the login and for login-origin keys: they cannot add, revoke or recover keys, bind or publish on that owner. Only the loosening of a strict name is open to the login. The owner who loses every own key regains a strict name by the login's loosening after `DELAY_REGAIN`, which any own key in force can cancel.
- A binding made before the name turned strict stays. The owner removes it.

### Cancel

`of` names the kind of the target and `target` is the hash of the entry, with the values that log.md gives. An `of` that does not match the target, a target that is not waiting, a target of another chain and a target that is not an entry of this chain are `bad_target`. An `of` of `revoke` names a key revoke or its retro wait.

- To cancel a key add or a key revoke: an account key or the login. To cancel a retro wait or a key recover: an own key in force. To cancel a bind add, a rule or a withdraw: an own key if the name is strict, any account key or the login if not.
- `cancel of quarantine` is the operator's. It ends the quarantine and its blocks at once.
- A cancel acts at once. The class table of log.md says which cancels are stops. A cancel of quarantine is not a stop but is carryable.

### Quarantine and advisory

- `quarantine`. The operator asks. The target is one version of a name of the chain, or the whole owner. A version that does not exist is `bad_target`. A version already quarantined is `no_op` only if every hash in `blocks` is already held by a live quarantine that covers it, an empty `blocks` included. Otherwise the entry is a quarantine of its own with its own blocks, and the version stays quarantined while any live quarantine covers it. A whole-owner quarantine is never `no_op`. A cancel lifts the blocks of its own quarantine only. It acts at once. The version has the state `quarantined` and a hub does not serve it. A quarantine of the whole owner covers every version below the entry's index and none that come later. `blocks` are file hashes the hub refuses in a later publish, from any name, until the quarantine is cancelled.
- `recheck`. A `job:` key that holds the role `job` at the entry's index asks, and any other form is `no_right`. It is logged and has no effect on any view in this version. On an owner chain a recheck is `later`.
- `advisory`. The operator asks. Every listed version must exist or the entry is `bad_target`. It gives the label `advisory` to each. It is never lifted.

### Revoked versions

A key revoke may carry `from`, a log index. When the revoke has acted, every version that the key published at an index of `from` or above is `revoked`, and every binding the key added at or above `from` ends with them. A version published through such a binding is revoked too, at or above `from`. A key already ended gets `no_op` for a later retro. With no `from` the index is that of the revoke itself, so a version published before the revoke stays. While a revoke or its retro wait is pending, the versions it will cover and that exist already carry the label `pending`, until it is cancelled or fails. A revoked version has the state `revoked`, is not resolved by a client and is not hidden by the hub.

## The product chain

A release may not re-name a checksums hash that an earlier release or an advisory named, which is `bad_version`. A recheck names the checksums hash of its release as `manifest`, with the product and version of that release, or is `bad_target`. Releases whose hash an advisory names count as advised for the major limit. The major limit counts unadvised releases only.

A product chain is `product/<product>` and holds `release`, `advisory` and `recheck`.

- `release`. A key that holds the release role asks. The version must be above every version in the chain that no advisory covers, by manifest's `CompareVersions`, with a major at most one above the highest major, or the entry is `bad_version`. The first release has no limit, and neither has a release when every release of the chain is advised, since then nothing counts. A release acts at once.
- `advisory`. The operator asks. It names versions, hashes of release checksums or both, and at least one, as translog's log.md says. Every version must be a release of the chain and every hash the checksums of one, or the entry is `bad_target`. An advised release no longer counts when a later release is ordered.

## Hub

The hub makes these checks and a client does not repeat them, since they need what only the hub knows. A client that reads the log only sees the entries that passed.

- A claim of an owner name that is a live owner, a reserved name or has the same skeleton as either is `name_taken`. The skeleton is manifest.Skeleton of the owner part. `reserved.txt` lists reserved names.
- A released name can be claimed only by the login whose GitHub login name is the name, compared after ASCII lowercase, until `RECLAIM_WAIT` after the release, and then by anyone. `Claim.Now` is the hub's clock for this and the time of the entry is not compared. The tag of a lapsed claim, a pending lapse included, never claims it again. Both refusals are `no_right`.
- The operator's own reservation entry is exempt from `reserved.txt` and the skeleton check and is refused only for a live name.
- The tag in the `by` of a login entry must be the tag the hub got for the asker, or the entry is `no_right`.
- A publish whose files hold a hash that a live quarantine blocked is `blocked`.
- Every other check is Chain.Check.

## Views

`Owner` gives, as JSON members of a view: `chain`, `reserved`, `released`, `tag` (empty if reserved), `keys`, `waiting`, `lapses`, `packages`. A key is `id`, `origin`, `state` (in_force or revoked), `added` (the log index), `since` (seconds), `ends` (seconds, 0 if in force) and `via` (key or login, empty if in force), sorted by id. A wait is `entry`, `index`, `of`, `subject` and `counts`, which is the second it acts, or 0 while no seal covers it, sorted by index. `of` is add_key, recover, add_bind, revoke, retro, rule or withdraw, and `subject` is the key id (of a recover, the new key), `<name> <publisher>`, `<name> <value>` or `<name> <version>`. `lapses` is the list of `tag` and `at`. A package is `name`, `rule`, `publishers` and `versions`, packages sorted by name, publishers by publisher and versions by `CompareVersions`. A version is `version`, `manifest`, `publish`, `index`, `by`, `state`, `labels` and `withdrawn`. `state` is available, revoked or quarantined, and quarantined beats revoked, which beats available. `labels` is bytewise ascending from advisory, pending, quarantined, revoked and yanked. A reader adds `stale` for a checkpoint it holds too long, which this file does not decide. `Product` gives `chain`, `releases` in version order, each `version`, `commit`, `checksums`, `index` and `hash`, and `advisories`, each `versions`, `hashes` and `entry`. A `publishers` list is of `bound`, `publisher` and `since`.

The labels held, disputed and impersonation and the states held and lapsed are reserved for the later versions. No view of this version holds one.

## Fold

`Hub.Marshal(root)` writes the canonical JSON `{"chains":{name:[{entry,index,seal,counts,files}]},"format":1,"index":n,"root":"sha256:..."}`, with sorted keys, no spaces and a final newline. The root is the seal or tree hash the fold is taken at. `LoadHub` reads the facts in index order, replays each chain with Reduce, gives back the root and returns a `bad_fold` error when an index does not rise, the format is not 1, a seal is below -1 or is not below its own index, a count is negative or is not 0 with a seal of -1, or `Marshal` of the loaded hub is not the input byte for byte. The vector `fold/roundtrip.fold` with its `.want` holds one round trip.

## Findings

A finding is a code, the entry hash and the index. The list is closed.

| Code | Meaning |
| --- | --- |
| no_right | The form of by may not ask this, or its key is not in force |
| no_op | The entry would change nothing, or it leaves the owner without a key |
| name_taken | The owner name is live, reserved or too like one |
| version_exists | The version is published already |
| blocked | A file of the publish is blocked |
| bad_target | The entry names something the chain does not have |
| bad_link | prev is not the head of the chain |
| replayed | The evidence was used before |
| later | The kind has no effect yet |
| bad_version | A release is not above the earlier ones |

## Vectors

`derive.py` models the rules above and shares no code with Go. It writes every file below and checks the files on disk in the gate. Each case holds entries in order, a `.replay` file the Go tests read, and a `.want` file that holds the findings and the view at the `asof` second.

| File | Holds |
| --- | --- |
| constants.tsv | The rows of the Constants table, in seconds |
| cases.tsv | Each replay case, the rule it holds and what it shows |
| findings.tsv | One case and entry for each finding code |
| names.tsv | The hub admission rows: owner, GitHub login, tag, now and the result |
| skeleton.tsv | Owner names and their skeleton |
| `replay/<case>.replay` | `asof` seconds, an `opening` row with the index of a hub-key opening if the case has one, one `role` row for each role window (role, key id, from index, to index, 0 for open), then `fact` rows (index, seal, counts, entry JSON) each followed by a `files` row if it has files |
| `replay/<case>.want` | The findings and the view, as JSON with sorted members |

Until `core/ledger` has an implementation the Go test in `ledger/vectors_test.go` checks shape only: the constants, the finding codes, the rows of the files and the well-formedness of each replay. It does not replay. The implementation's own test replays each case with Reduce and compares the findings and the views as decoded JSON.

## Constants

The rows this contract owns. constants.tsv holds the same rows. Counts of keys, bindings and packages are the hub's own settings.

| Name | Value | Meaning |
| --- | --- | --- |
| DELAY_ADD | 259200 s | A key add or a bind add once a publish exists, a key recover, and turning strict off by an own key |
| DELAY_REVOKE | 259200 s | A revoke of another key by a key |
| DELAY_WITHDRAW | 2592000 s | A withdraw |
| DELAY_REGAIN | 2592000 s | Turning strict off by the login |
| LAPSE_CLAIM | 7776000 s | A claim with no publish is released after this |
| RECLAIM_WAIT | 2592000 s | After a release only the login of that name may claim it |

## Must be refused and must pass

- A second owner entry on a live name, a key owner entry, a login claim with no key, an operator claim with a key and a login on a reservation are refused.
- A key added after the first publish does nothing for `DELAY_ADD` counted from a seal, and nothing at all with no seal or with a seal logged after the entry that needs it.
- A key revoked by the login stops at once. A new key added by the login cannot publish until an account key binds it.
- A recovery waits `DELAY_ADD` and an own key in force cancels it, and the login and a login-origin key cannot. When it acts it ends every key, every binding those keys added and fails every wait asked before it, and a second recovery to the same key is `no_op`.
- The last key never goes, whoever asks.
- Once any name of an owner is strict, the login and login-origin keys may ask only the loosening of a strict name on that owner, per owner and not per name. A key that was revoked never publishes again, whatever the rule later becomes.
- A carried stop is judged at its carried time.
- A lapsed claim restarts the chain, and a chain with a publish never lapses.
- A publish with a blocked file is refused and the same publish passes once the quarantine is cancelled.
- A release that is not above the highest, or is two majors up, is refused, and a pre-release of the next minor passes.
- `acme`, `acme0` and `vvhat` may share a hub while `num1` and `numl` may not.

## Tests that vectors cannot hold

- Check changes nothing, and Check followed by Apply give the same code.
- Reduce over a prefix of the log and then Apply of the rest give the same chain as Reduce over all of it.
- The judging of an entry never reads a seal at or above its own index, which a fuzz test over the position of the seal checks.
- A view at a later time never undoes a stop that an earlier view showed.

## Decided here

- Rights of a login: a logged-in owner adds and revokes keys at once and recovers them after `DELAY_ADD`, so a key holder can veto a recovery made with GitHub alone. The answer to a lost key is the login, not a second key or a person. The hub sends no mail. The public log shows every key and its origin, so a wrong key is seen, and strict mode is the owner's protection.
- Strict names are per name and opted into. They make the login unable to bind or publish for that name. The login can loosen the rule after `DELAY_REGAIN` unless an own key cancels it.
- There is no cap in this file on keys, bindings, names or versions and no daily limit. A hub setting applies them and the reducer never knows. A label with no version is `later` in this version, decision 159 is out of v0.
- Quarantine, advisory, label yanked and the lifting of a quarantine are all at once. Withdraw is the only wait that an owner cannot shorten.
- Operator reservations never lapse and need an operator key with the role. The operator's first key for a reserved owner waits like any other add, so the log shows it.
- `Hold`, `recheck`, `disputed`, `impersonation` and `order` are left out of this version. The labels, over_cap, frozen and waiting findings of the earlier outline are dropped, and `from` acts as the section Revoked versions says.
