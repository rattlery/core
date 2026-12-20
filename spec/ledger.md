# Ledger

Version 1. This is the contract for `core/ledger`, the one reducer that turns the chains of the transparency log into what a client may trust: who owns a name, which keys count, who may publish, which versions are served and under which labels. The hub runs it before it logs an entry and every client runs it after it reads the log, so both must reach the same answer from the same entries. The vectors in `testdata/ledger` are part of the contract. The Go signatures below are the single source.

| | |
| --- | --- |
| Package | `core/ledger` |
| Imports | translog, manifest |
| Vectors | `testdata/ledger`, built by `derive.py` from the rules below and shared with no Go code |
| Why | A key can be lost or stolen and a name can be squatted. One reducer, with waits that anyone can watch in the log, lets an owner recover at once and lets a client refuse what the log has not shown |

## Scope

This file fixes the chains of an owner and of a product, and the checks the hub makes before it logs. It does not fix who may ask (the statement and its signature are translog's), how a login becomes a tag, how a rate limit works or what the hub shows before a checkpoint covers an entry. Limits on counts, such as keys for each owner or packages for each owner, are settings of the hub and are not in this file. Only formats and rules that a client must repeat are here.

Entries of kinds that have no effect yet (recheck, order, seal, policy other than recover on a name, labels other than yanked, a cancel of recover or unhold, a key op other than add, revoke and recover) get the finding `later`. They stay in the chain and keep the links. A later version of this file gives them effect, and a reader of this version shows nothing for them.

## Go API

```go
package ledger

type Fact struct {
    Entry  translog.Entry
    Index  uint64
    Seal   int64
    Counts uint64
    Files  []string
}

type Roles interface {
    Holds(role, keyID string, index uint64) bool
}

type Finding struct {
    Entry string
    Index uint64
    Code  string
}

type Lapse struct {
    Tag string
    At  uint64
}

type Chain struct{ /* unexported */ }

func Reduce(name string, facts []Fact, roles Roles) (*Chain, error)
func (c *Chain) Findings() []Finding
func (c *Chain) Lapses() []Lapse
func (c *Chain) Check(f Fact) string
func (c *Chain) Apply(f Fact) string
func (c *Chain) Owner(asOf uint64) OwnerView
func (c *Chain) Product(asOf uint64) ProductView

type Hub struct{ /* unexported */ }

type Claim struct {
    Login string
    Tag   string
    Now   uint64
}

func NewHub(roles Roles, reserved []string) *Hub
func (h *Hub) Check(f Fact, claim Claim) string
func (h *Hub) Apply(f Fact, claim Claim) string
func (h *Hub) Chain(name string) *Chain

type Error struct{ Code string }

func (e *Error) Error() string
```

- `name` is the chain name of translog: `owner/<owner>` or `product/<product>`. A chain holds only the entries of that chain, in log order, so a fact of another chain is a `bad_target` finding in Reduce and the caller does not pass one.
- `Index` is the log index of the entry. `Seal` is the log index of the first seal that covers the entry, or -1 if none does. `Counts` is the second from which a wait of the entry counts, which is the lower of the seal's at and the seal's time, or 0 if Seal is -1. `Files` is the file hashes of a publish and is nil for anything else.
- `Roles` answers whether a key held a role at a log index. The role is operator or release. A key holds it from the index that put it in the trust bundle up to but not including the index that took it out. The implementation is trust.Bundle.
- `Reduce` applies every fact in order with Apply and never refuses one. Its error is an `*Error` with the code `bad_name` for a name that is neither of the two forms, or `bad_order` for indexes that do not rise. A refused fact is a Finding and changes nothing, except that a fact that links is part of the chain and moves the head.
- `Check` gives the finding code Apply would give and changes nothing. `Apply` gives the same code and then changes the chain. The empty string means the entry has effect or is a delayed entry that is now waiting.
- `Owner` and `Product` give the view at a time in seconds. Neither changes the chain. The view of a name that is not a chain of that form is the zero view.
- `Hub` holds many chains, the reserved names and the blocked files. `Check` and `Apply` send the fact to its chain, which is made on the first owner entry, and do the admission rules of the section Hub. `Claim` is what the hub knows about the asker and the entry cannot say: the GitHub login name, the tag of that login and now.
- `reserved` is the lines of `spec/reserved.txt`. NewHub takes them as given.

## Judging an entry

An entry is judged once, in log order, against the chain as it stands at the entry's index. Judging gives a finding code or none. A refused entry changes nothing.

- The time of an entry is its `carried` if it has one and its `time` if not. Everything below that says "at the time" means that.
- An entry whose `prev` is not the head of the chain is `bad_link`. It is not part of the chain, does not move the head and does not use its evidence. The first entry of a chain has no prev and the head is then empty.
- An entry whose `evidence` an earlier entry of the chain has already used is `replayed`. A refused entry other than bad_link uses its evidence all the same, so a refused statement cannot be asked again.
- An entry that is not of this chain's kind set, or names an owner or a product other than the chain's, is `bad_target`.
- A kind that has no effect yet is `later`. This is judged before the rights, so a later entry is later for anyone.
- Every other refusal is in the section Findings.

### Delayed entries and seals

A delayed entry does not act when it is logged. It acts at `Counts` plus its delay, and only if its Seal is below the index of the entry that is being judged. A seal that comes after the entry in the log never counts for it. A delayed entry whose Seal is -1 never acts until a seal covers it. So no wait can be shortened by the hub or by the asker, and a reader that has only a prefix of the log judges each entry the same way as one that has all of it.

- The effects of a chain are replayed in order of the time they act. At the same time, a wait that ends comes before an entry that acts at once, and then the lower index comes first.
- A delayed entry that acts but whose asker is a key that is no longer in force at that time has no effect.
- A cancel removes a waiting entry. It cannot remove one that has acted, that has no effect or that is already cancelled, which is `bad_target`.

## Who may ask what

The first column is the kind, the others the forms of `by` that may ask it. A form not listed is `no_right`. translog checks the grammar of `by` and this table fixes the rights.

| Kind | key (account key) | key (publisher only) | ci | login | operator | release |
| --- | --- | --- | --- | --- | --- | --- |
| owner | no | no | no | with a key | without a key | no |
| key add | yes | no | no | yes | on a reserved owner | no |
| key revoke | yes | no | no | yes | no | no |
| key recover | no | no | no | yes | no | no |
| bind | yes | no | no | no | no | no |
| cancel (add, revoke, rule, withdraw) | yes | no | no | yes | no | no |
| cancel (quarantine) | no | no | no | no | yes | no |
| policy recover with the value key | yes | no | no | yes | no | no |
| policy recover with the value login | own key | no | no | no | no | no |
| publish | the publisher | the publisher | the publisher | no | no | no |
| withdraw | yes | no | no | no | no | no |
| label yanked set | yes | the publisher | the publisher | no | no | no |
| label yanked clear | yes | no | no | no | no | no |
| quarantine, advisory | no | no | no | no | yes | no |
| release | no | no | no | no | no | yes |

- An account key is a key that the chain knows and has not ended, whether it has a publisher binding or not. A publisher-only key is a key that is not an account key but is a bound publisher. This happens after a key is revoked by login on a strict name, and nowhere else.
- The operator and release forms need `Roles.Holds` to say the key holds that role at the entry's index.
- A login is the form `login:<tag>` where the tag is the tag of the owner entry. A reserved owner has no tag, so no login acts on it.
- A key that acts for an owner is the owner's. The key of a publish must also be bound, as below.

## The owner chain

### Owner

- `owner` by a login with a key claims the name. The key is an own key from the time of the entry. `owner` by the operator without a key reserves the name for the operator and has no tag. Any other form, or a key on a reservation, or no key on a claim, is `no_right`.
- A second owner entry on a chain that is not released is `name_taken`.
- A claim with no effective publish `LAPSE_CLAIM` after its time is released. A released chain acts as empty: every entry but an owner entry is `no_right` and the view says released. A new owner entry on a released chain starts the chain again with nothing carried over, and the lapsed claim stays as a lapse record in `Lapses` that the hub reads. A reservation never lapses. A chain that has had an effective publish never lapses.

### Keys

A key has an origin, and the origin is public. `own` is the key of the owner entry and any key that an own key added. `login` is any key that a login added, a key that a login-origin key added and the key of a recovery.

- `key add`. A key asks, or the login asks, or the operator asks on a reserved owner that has no key and no waiting add. The key added is not known to the chain and has no waiting add, or the entry is `no_op`. It acts at once if the login asks or if no publish has taken effect on the chain, and after `DELAY_ADD` otherwise. The operator's add always waits. The origin is that of the key that asks, `login` for the login, `own` for the operator.
- `key revoke`. A key or the login asks. The target must be a key of the chain, or the entry is `bad_target`. A key that is already ended, or has a waiting revoke, is `no_op`. `from`, if present, is at most the entry's own index, or the entry is `bad_target`. A revoke that would leave no key in force or waiting to be added is `no_op`. By the login it acts at once and the key is ended `via login`. By a key it acts at once if the key revokes itself, or if an own key revokes a login-origin key, and after `DELAY_REVOKE` otherwise. Any account key, the target included, may cancel the wait.
- `key recover`. Only the login. The new key must not be known, or the entry is `no_op`. It acts at once. It ends every key in force `via login`, cancels every waiting entry of the chain, and adds the new key with the origin `login`. A key id once known is never added again.
- A key that is ended is never in force again. A bound publisher whose key is ended by a revoke or a recovery by a key no longer publishes. See Publish for the exception on a strict name.

### Names, bindings and publishers

A name belongs to the owner whose part it carries. `acme/geo` is a name of `acme`.

- `bind add`. An account key asks. A key publisher must be a key in force, or the entry is `bad_target`. A binding that exists or waits is `no_op`. It acts at once if no publish has taken effect on the chain, and after `DELAY_ADD` otherwise. A CI publisher is bound the same way and needs no key of its own.
- `bind remove`. An account key asks. It acts at once, ends the binding and cancels a waiting add of it. A binding that does not exist and does not wait is `no_op`.
- `publish`. The `by` is a publisher bound to the name. A key publisher must be in force, except that a key that the login ended stays a publisher on a name whose rule is strict. A publish of a version that exists is `version_exists`. A publish whose files hold one that a quarantine blocked is `blocked`. The version is shown with its manifest hash and the log index. A publish is never changed: the later entries add labels.
- `withdraw`. An account key asks. The version must exist. It waits `DELAY_WITHDRAW` for the roles it names and can be cancelled. When the wait ends the roles are listed as withdrawn: a client no longer fetches the file of that role from the hub. A roles set already withdrawn or waiting is `no_op`.
- `label yanked`. `set` by an account key or by a bound publisher, `clear` by an account key. The version must exist. Setting a set label or clearing a clear one is `no_op`. Both act at once. A yank is advice: a client resolves to another version and keeps the one it already holds.

### Strict names

A name is `login` by default. `policy recover` with the value `key` makes it `key` (strict) and with the value `login` makes it login again. A name must have a binding or a version, or the entry is `bad_target`.

- Setting strict is a stop. An account key or the login asks, and it acts at once. Already strict is `no_op`.
- Turning strict off waits `DELAY_ADD`. Only an own key asks, so a login-origin key cannot. A name already login, or with a waiting loosening, is `no_op`. An own key may cancel the wait.
- On a strict name only own keys count as account keys for bind, withdraw, yank and cancel on that name, and a key that the login revoked stays a valid publisher of it. A key that a key revoked, or a binding that was removed, does not. A login can still add and revoke keys, but it cannot bind, publish or loosen. This is the price of the mode: an owner who loses every own key loses the strict names until the operator is asked, which this file does not cover.
- A binding made before the name turned strict stays. The owner removes it.

### Cancel

`of` names the kind of the target and `target` is the hash of the entry. `add` cancels a key add or a bind add, `revoke` a key revoke, `rule` a policy, `withdraw` a withdraw, and `quarantine` lifts a quarantine. An `of` that does not match the target, a target that is not waiting, a target of another chain and a target that is not an entry of this chain are `bad_target`.

- To cancel a key add or a key revoke: an account key or the login. To cancel a bind add, a rule or a withdraw: an own key if the name is strict, any account key or the login if not.
- `cancel of quarantine` is the operator's. It ends the quarantine and its blocks at once.
- A cancel is a stop. It acts at once.

### Quarantine and advisory

- `quarantine`. The operator asks. The target is one version of a name of the chain, or the whole owner. A version that does not exist is `bad_target`. A version already quarantined is `no_op`. It acts at once. The version has the state `quarantined` and a hub does not serve it. A quarantine of the whole owner covers every version that exists at the entry's index and none that come later. `blocks` are file hashes the hub refuses in a later publish, from any name, until the quarantine is cancelled.
- `advisory`. The operator asks. Every listed version must exist or the entry is `bad_target`. It gives the label `advisory` to each. It is never lifted.

### Revoked versions

A key revoke may carry `from`, a log index. When the revoke has acted, every version that the key published at an index of `from` or above is `revoked`. With no `from` the index is that of the revoke itself, so a version published before the revoke stays. While a revoke waits, the versions it will cover and that exist already carry the label `pending`. A cancel removes it. A version that a key published on a strict name is not covered when the login ended the key. A revoked version has the state `revoked`, is not resolved by a client and is not hidden by the hub.

## The product chain

A product chain is `product/<product>` and holds `release` and `advisory`.

- `release`. A key that holds the release role asks. The version must be above every version in the chain by the semantic version order, with a major at most one above the highest major, or the entry is `bad_version`. The first release has no limit. A release acts at once.
- `advisory`. The operator asks and every listed version must be a release of the chain, or the entry is `bad_target`.

## Hub

The hub makes these checks and a client does not repeat them, since they need what only the hub knows. A client that reads the log only sees the entries that passed.

- A claim of an owner name that is a live owner, a reserved name or has the same skeleton as either is `name_taken`. The skeleton is manifest.Skeleton of the owner part. `reserved.txt` lists reserved names.
- A released name can be claimed only by the login whose GitHub login name is the name, until `RECLAIM_WAIT` after the release, and then by anyone. The tag of the lapsed claim never claims it again. Both refusals are `no_right`.
- The tag in the `by` of a login entry must be the tag the hub got for the asker, or the entry is `no_right`.
- A publish whose files hold a hash that a live quarantine blocked is `blocked`.
- Every other check is Chain.Check.

## Views

`Owner` gives, as JSON members of a view: `chain`, `reserved`, `released`, `tag` (empty if reserved), `keys`, `waiting`, `packages`. A key is `id`, `origin`, `state` (in_force or revoked), `added` (the log index), `since` (seconds), `ends` (seconds, 0 if in force) and `via` (key or login, empty if in force). A wait is `entry`, `index`, `of`, `subject` and `counts`, which is the second it acts, or 0 while no seal covers it. A package is `name`, `rule`, `publishers` and `versions`, in order of the version. A version is `version`, `manifest`, `publish`, `index`, `by`, `state`, `labels` and `withdrawn`. `state` is available, revoked or quarantined, and quarantined beats revoked, which beats available. `labels` is bytewise ascending from advisory, pending, quarantined, revoked and yanked. A reader adds `stale` for a checkpoint it holds too long, which this file does not decide. `Product` gives `chain`, `releases` in version order and `advisories`.

The labels held, disputed and impersonation and the states held and lapsed are reserved for the later versions. No view of this version holds one.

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
| `replay/<case>.replay` | `asof` seconds, one `role` row for each role window (role, key id, from index, to index, 0 for open), then `fact` rows (index, seal, counts, entry JSON) each followed by a `files` row if it has files |
| `replay/<case>.want` | The findings and the view, as JSON with sorted members |

The Go test replays each case with Reduce and compares the findings and the views as decoded JSON.

## Constants

The rows this contract owns. constants.tsv holds the same rows. Counts of keys, bindings and packages are the hub's own settings.

| Name | Value | Meaning |
| --- | --- | --- |
| DELAY_ADD | 259200 s | A key add or a bind add once a publish exists, and turning strict off |
| DELAY_REVOKE | 259200 s | A revoke of another key by a key |
| DELAY_WITHDRAW | 2592000 s | A withdraw |
| LAPSE_CLAIM | 7776000 s | A claim with no publish is released after this |
| RECLAIM_WAIT | 2592000 s | After a release only the login of that name may claim it |

## Must be refused and must pass

- A second owner entry on a live name, a key owner entry, a login claim with no key, an operator claim with a key and a login on a reservation are refused.
- A key added after the first publish does nothing for `DELAY_ADD` counted from a seal, and nothing at all with no seal or with a seal logged after the entry that needs it.
- A key revoked by the login stops at once. A new key added by the login cannot publish until an account key binds it.
- A recovery ends every key and every wait and a second recovery to the same key is `no_op`.
- The last key never goes, whoever asks.
- A strict name ignores login-origin keys for every act on that name and still honours the publisher that the login ended.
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

- Rights of a login: a logged-in owner adds, revokes and recovers keys at once. The answer to a lost key is the login, not a second key or a person. The hub tells the owner by email and the log shows every key and its origin, so a wrong key is seen. Whether the email is sent is the hub's matter.
- Strict names are per name, asked by a key and opted into. They make the login unable to bind or publish for that name, and they leave the key the login ended as a publisher until a key or a binding removal ends it.
- There is no cap in this file on keys, bindings, names or versions and no daily limit. A hub setting applies them and the reducer never knows.
- Quarantine, advisory, label yanked and the lifting of a quarantine are all at once. Withdraw is the only wait that an owner cannot shorten.
- Operator reservations never lapse and need an operator key with the role. The operator's first key for a reserved owner waits like any other add, so the log shows it.
- `Hold`, `recheck`, `disputed`, `impersonation` and `order` are left out of this version and have names and room in the entry formats, so adding them changes this file and its vectors and no entry.
