# accept

| Item | Value |
| --- | --- |
| Owner | `core/accept`, and the Rattle checker `rattlery-accept` in `core/rattle` |
| Imports | `canon`, `manifest` |
| Golden files | `core/testdata/accept/` |
| Used by | Anything that decides whether a version may be used: clients, and services that check uploads or audit a store |

Accept is the one rule that says whether a version may be used. It is a pure function of three inputs: the manifest bytes, the facts about the version and the policy. It reads no clock, file or network. It exists twice, as the Go function `Check` and as the Rattle checker `rattlery-accept`, and both must give the same answer for every input. This file is the whole contract: a module is built from it and the golden files, and from nothing else.

## API

```go
package accept

type Code = manifest.Code

type Tier string

const (
    Signed    Tier = "signed"
    Rechecked Tier = "re-checked"
)

const (
    EvidenceNone = "none"
    EvidenceKey  = "key"
    EvidenceCI   = "ci"
)

const (
    KindAny  = "any"
    KindKey  = "key"
    KindCI   = "ci"
    KindNone = "none"
)

type Facts struct {
    Evidence  string
    Rechecked bool
    Labels    []string
}

type Policy struct {
    Lowest    Tier
    Publisher string
    Refuse    []string
}

type Result struct {
    Accepted bool
    Tier     Tier
    Evidence string
    Code     Code
    Warnings []string
}

type Checker interface {
    Check(ctx context.Context, data []byte, facts Facts, policy Policy) (Result, error)
}

var ErrChecker = errors.New("accept: checker failed")

type Mismatch struct{ Go, Other string }

func (e *Mismatch) Error() string

func Check(data []byte, facts Facts, policy Policy) (Result, error)
func Rattle(binary string) Checker
func Both(ctx context.Context, other Checker, data []byte, facts Facts, policy Policy) (Result, error)

func EncodeInput(data []byte, facts Facts, policy Policy) ([]byte, error)
func DecodeInput(input []byte) (data []byte, facts Facts, policy Policy, err error)
func (r Result) String() string
func ParseResult(line string) (Result, error)

func ParsePolicy(line string) (Policy, error)
func (p Policy) String() string
func (p Policy) Merge(q Policy) Policy

type Pin struct{ Name, Version, Manifest, Publisher string }

type Lock struct {
    Policy Policy
    Pins   []Pin
}

type LockError struct {
    Line   int
    Reason string
}

func (e *LockError) Error() string

func ParseLock(data []byte) (Lock, error)
func (l Lock) Encode() []byte
```

- A module takes `MAX_MANIFEST` from `manifest.MaxManifest` and the codes of rule 1 from `manifest.Codes`, and keeps no copy.
- `Code` is `manifest.Code`. Accept adds the codes of the table below and owns them. Their constants are `Quarantined`, `Revoked`, `Held`, `Unsigned`, `PublisherKind`, `TierTooLow`, `Advisory`, `Disputed`, `Impersonation`, `Pending`, `Stale` and `Yanked`. The labels have the constants `LabelHeld`, `LabelQuarantined`, `LabelRevoked`, `LabelAdvisory`, `LabelDisputed`, `LabelImpersonation`, `LabelPending`, `LabelStale` and `LabelYanked`.
- Every kind, tier, label and code is lower case or upper case as written here and is compared byte for byte.
- `Rechecked` is true when the caller knows that an independent re-check of this version matched. Accept does not look for it.
- `Check` returns an error, and a zero `Result`, only when the facts or the policy are not valid, and it judges that before it looks at the manifest. A manifest that breaks a rule is a reject, never an error. The facts are valid when the evidence is one of the three kinds and `Labels` holds known labels, each once, in bytewise order. A label that accept does not know, such as one a store shows for a withdrawal under way, makes the facts invalid, so the caller drops it. The policy is valid when `Lowest` is a tier, `Publisher` is a publisher kind and `Refuse` holds soft labels only, each once, in bytewise order. A nil and an empty slice are the same.
- A reject `Result` has `Accepted` false and only `Code` set. An accept has `Accepted` true, the tier reached, the evidence kind, no code, and one warning for each soft label of the facts in bytewise order. `Warnings` is nil, not empty, when there is none. Two results are equal when their `String` lines are equal.
- With the default policy a version that carries any soft label is accepted with a warning. A caller must show `Warnings` to the person who decides.
- `Merge`, `Policy.String` and `Lock.Encode` are defined for valid policies and valid locks only.
- `Mismatch.Go` and `Mismatch.Other` hold the two `Result.String` lines. `Mismatch.Error` is `accept: checkers differ: go "<Go>" other "<Other>"`. `LockError.Error` is `accept: lock line <Line>: <Reason>`, and `Reason` is a short lower-case phrase. A caller compares neither text.
- `ParsePolicy` takes one line without its line feed and returns the policy or an error. `Policy.String` writes the line back. A policy that `Merge` returns always passes `ParsePolicy` again.
- `ParseLock` returns a `*LockError` for the first fault, with the 1-based number of its line. `Encode(ParseLock(data))` gives `data` again for every lock that `ParseLock` accepts.

## Rule

The first line of this table that applies decides, and no later line is looked at.

| Rule | Applies when | Result |
| --- | --- | --- |
| 1 | `manifest.Parse` gives a code | Reject with that code |
| 2 | The label `quarantined` is set | Reject `QUARANTINED` |
| 3 | The label `revoked` is set | Reject `REVOKED` |
| 4 | The label `held` is set | Reject `HELD` |
| 5 | The evidence is `none` | Reject `UNSIGNED` |
| 6 | The policy publisher is `none`, or is `key` or `ci` and is not the evidence kind | Reject `PUBLISHER_KIND` |
| 7 | The tier is below the policy's lowest | Reject `TIER_TOO_LOW` |
| 8 | A soft label is set and the policy refuses it | Reject with the label's name in capitals. With several, the first in bytewise order |
| 9 | Always | Accept with the tier and the evidence kind, and a warning for each soft label set |

- The tier is `re-checked` when `Rechecked` is true and the label `disputed` is not set. Otherwise it is `signed`. The order is `signed` below `re-checked`.
- Rules 2 to 4 are the hard labels. A policy cannot let one pass and cannot name one. They are tested in the order of the table, not in bytewise order, so `held` and `revoked` together give `REVOKED`.
- Rules 8 and 9 are the soft labels. A policy refuses the ones it lists and warns of the others.
- The manifest holds no tier and no label, so the same bytes can be judged under any facts.
- The rule never looks at a lock. A caller merges the lock's policy with its own and passes the result, so a lock can only narrow what is accepted.
- Each file of `valid/` and `refuse/` in `canon` and `manifest` is also a case, with the default facts of the case `accept-key`. A refuse vector of `manifest` gives its code. A refuse vector of `canon` gives `MANIFEST_SIZE` when its input is longer than 65536 bytes and `NOT_CANONICAL` otherwise, the empty input included. A valid vector of `canon` within the cap gives the code `manifest.Parse` gives for it, which is never `MANIFEST_SIZE` or `NOT_CANONICAL`. The one over the cap, `canon/valid/at-cap.json`, gives `MANIFEST_SIZE` by rule 1. An entry `repeat:<hex byte>:<count>` in `canon/refuse.tsv` is that byte `count` times. The harness of each checker lists those folders and reads both `refuse.tsv` files itself, and fails when a file or a row has no case. `caps.tsv`, `encode.tsv` and `base64.tsv` of `canon` are not manifests and are no cases.

## Labels

| Label | Kind | Code |
| --- | --- | --- |
| `held` | Hard | `HELD` |
| `quarantined` | Hard | `QUARANTINED` |
| `revoked` | Hard | `REVOKED` |
| `advisory` | Soft | `ADVISORY` |
| `disputed` | Soft | `DISPUTED` |
| `impersonation` | Soft | `IMPERSONATION` |
| `pending` | Soft | `PENDING` |
| `stale` | Soft | `STALE` |
| `yanked` | Soft | `YANKED` |

The facts hold each label once.

## Evidence

| Kind | What it is | Classical only |
| --- | --- | --- |
| `none` | No signature that can be checked | Not applicable: rule 5 refuses it |
| `key` | The publisher's own key: the hybrid Ed25519 and ML-DSA-65 signature of hybrid.md | No: it holds a post-quantum part |
| `ci` | Sigstore keyless evidence from a CI publish | Yes: the certificate and the signature are classical, and the default policy takes it |

When a version has verifying evidence of both kinds, the caller reports `key`, so a policy with kind `ci` refuses that version with `PUBLISHER_KIND`. That is on purpose: the kind says which evidence the policy trusts. The post-quantum claim of `key` covers the publisher's signature on the manifest only, and says nothing of how the publisher's identity was bound to the key. Every hash of a manifest, a file or a toolchain is SHA-256. A rule that binds a package name to one evidence kind is the caller's, since a policy is judged one version at a time.

## Codes

The codes of `manifest` are in manifest.md and are the codes of rule 1. These are the codes that accept adds.

| Code | Rule | Refused for |
| --- | --- | --- |
| `QUARANTINED` | 2 | The label `quarantined` |
| `REVOKED` | 3 | The label `revoked` |
| `HELD` | 4 | The label `held` |
| `UNSIGNED` | 5 | Evidence `none` |
| `PUBLISHER_KIND` | 6 | A publisher kind that the evidence does not meet |
| `TIER_TOO_LOW` | 7 | A tier below the policy's lowest |
| `ADVISORY` | 8 | The label `advisory`, refused by the policy |
| `DISPUTED` | 8 | The label `disputed`, refused by the policy |
| `IMPERSONATION` | 8 | The label `impersonation`, refused by the policy |
| `PENDING` | 8 | The label `pending`, refused by the policy |
| `STALE` | 8 | The label `stale`, refused by the policy |
| `YANKED` | 8 | The label `yanked`, refused by the policy |

The code strings are the names above. No code outranks another: the first failing rule decides. A code never changes its meaning, and a new code means a new protocol format number.

## Constants

| Name | Value | Meaning |
| --- | --- | --- |
| `MAX_MANIFEST` | 65536 | Bytes of a manifest (manifest.md) |
| `MAX_FACTS_LINE` | 512 | Bytes of the facts line, not counting its line feed |
| `MAX_COUNT` | 65537 | The largest manifest byte count a checker reads: `MAX_MANIFEST` plus one |
| `MAX_CHECK_OUT` | 256 | Bytes of standard output that `Rattle` reads |
| `MAX_CHECK_MS` | 10000 | Milliseconds that `Rattle` waits for one answer |
| `MAX_PIN_PUBLISHER` | 320 | Bytes of the publisher of a pin. A CI publisher is a prefix, two numeric ids, a workflow path of at most 200 bytes and a tag ref of at most 80 bytes: about 308 bytes at most, so the cap leaves a margin |
| `MAX_LOCK_PINS` | 2048 | Pins in a lock |
| `MAX_LOCK` | 2097152 | Bytes of a lock. A pin line is at most 567 bytes with its line feed (name 104, version 64, hash 71, publisher 320, the keyword and the spaces), so `MAX_LOCK_PINS` pins and two header lines are under 1.17 million bytes |

The longest valid facts line is 357 bytes, so `MAX_FACTS_LINE` only bounds what a checker reads.

## Policy

One line, with single spaces and no line feed in it:

```text
policy <lowest tier> <publisher kind> <labels to refuse, or a hyphen>
```

The labels are soft labels joined by commas in bytewise order, each once. A hyphen alone means none. The default is `policy signed any -`. The kind `none` can be written, since it is what a merge of `key` and `ci` gives, and it refuses every package at rule 6.

`Merge` takes the stricter of each part, so it is the same in both orders:

- The lowest tier is the higher of the two.
- The publisher kind: `any` with a kind gives that kind. The same kind twice gives that kind. `key` with `ci` gives `none`. `none` with anything gives `none`.
- The refuse list is the union, in bytewise order.

## Lock

The file is `rattlery.lock`. It is text with line feeds only.

```text
rattlery.dev/lock/v1
policy signed any -
pkg acme/algebra 2.1.0 sha256:77c0... key:77b2
```

- The first line is the format. The second is a policy line. Each line after is `pkg`, a name, a version, a manifest hash and a publisher, each after a single space. Every line ends with a line feed, the last too.
- The name obeys `manifest.ParseName`, the version `manifest.ValidVersion` and the hash `manifest.ParseHash`. The publisher is 1 to `MAX_PIN_PUBLISHER` bytes of printable ASCII, 0x21 to 0x7E, with no space. Accept checks its form only, since what it names belongs to the store that wrote it.
- Pins ascend by the bytes of the whole name, slash included, then by `manifest.CompareVersions`, a pre-release below its release. One name can appear at several versions. The same name and version twice is refused, whatever the other fields hold.
- At most `MAX_LOCK_PINS` pins and `MAX_LOCK` bytes.
- The fault of a lock is the number of one line, found in this order:
  1. A lock over `MAX_LOCK` bytes: line 1, before anything is read.
  2. The file is split at its line feeds. Text after the last line feed is a last line that lacks its line feed.
  3. Each line present, in order, against its rule. A line with a carriage return is a fault of that line, judged with the rest of that line, so the first line at fault in line order decides, whichever kind of fault it is. A pin over `MAX_LOCK_PINS` is a fault of the first pin over.
  4. If no line is at fault and the last line lacks its line feed: that line.
  5. If nothing is at fault and the file holds fewer than two lines: the number after the last line, so 1 for an empty file.
- The lock is not an input of `Check`.

## Checker protocol

`rattlery-accept` takes no argument and reads no file, clock or network. It reads standard input, writes one line to standard output and exits.

Input, byte for byte:

1. A line of canonical JSON (canon.md) of at most `MAX_FACTS_LINE` bytes, then one line feed. It has exactly the keys `evidence`, `format`, `labels`, `licences`, `lowest`, `publisher`, `rechecked` and `refuse`, in that order. `format` is the number 1. `labels` and `refuse` are arrays of strings in bytewise order. `licences` is `sha256:` and 64 lower-case hex digits: the value of `manifest.LicencesDigest()` (manifest.md), which is the `Hash` of the one `licences.txt` that the checker was built with. The Go twin takes it from that function and never from a copy of its own.
2. The byte count of the manifest in decimal: 1 to 5 digits, no sign, no leading zero except for 0 itself, at most `MAX_COUNT`. Then one line feed.
3. Exactly that many bytes of manifest, then the end of the input.

```text
{"evidence":"key","format":1,"labels":["yanked"],"licences":"sha256:43369a1f...","lowest":"signed","publisher":"any","rechecked":false,"refuse":[]}
1234
<1234 bytes>
```

`EncodeInput` sends at most the first `MAX_COUNT` bytes of a longer manifest, with the count of the bytes it sends. The result is the same, since rule 1 tests the size before anything else. A count of `MAX_COUNT` is always judged `MANIFEST_SIZE`.

The checker never sizes a buffer from the count and reads at most the count plus one bytes of the manifest part: a byte after the count is the fault, and waiting for the end of the input is not needed.

Output, ended by one line feed and then nothing:

| Result | Line |
| --- | --- |
| Accept | `accept <tier> <evidence>` |
| Accept with warnings | `accept <tier> <evidence> warn <labels>` |
| Reject | `reject <CODE>` |

- `<tier>` is `signed` or `re-checked`, and `<evidence>` is `key` or `ci`. `<labels>` is one or more soft labels joined by commas, in bytewise order, each once. `<CODE>` is one of the 26 codes of manifest.md and the table above.
- The checker exits 0 after one of these lines. A line has single spaces, no space at its end and no carriage return.
- `ParseResult` takes a line without its line feed and accepts exactly these three shapes. `Result.String` writes a line without a line feed. The checker adds the line feed.
- `results.tsv` holds lines that `ParseResult` takes and lines that it refuses.

Any fault of the frame or of the facts line is a protocol error: no output, and exit 2. That covers a missing or extra line feed, a carriage return, a length line out of form, a count above `MAX_COUNT`, a count that does not match the bytes, a byte after the manifest, a facts line over `MAX_FACTS_LINE` bytes or not canonical, any key but the eight, a value out of its list, a `licences` hash that is not the checker's own and the validity rules of the API. A protocol error is never an accept and never a reject. `EncodeInput` writes this form and `DecodeInput` reads it with the same refusals.

`Rattle(binary)` runs the file at that path with no argument and an empty environment. The path must be absolute: a relative path is an error that wraps `ErrChecker`, and `PATH` is never searched. The caller pins the binary, for example by its hash, since a swapped binary defeats the check. `Rattle` writes the input, closes standard input, and reads at most `MAX_CHECK_OUT` bytes of standard output. It sends standard error to the null device and never reads it. It ends the process and its children when `MAX_CHECK_MS` milliseconds pass, when `ctx` ends or when the output is longer than `MAX_CHECK_OUT`. A write error, such as a broken pipe when the checker exits at once, wraps `ErrChecker`, unless the checker has already given one valid line and exit 0. After every exit, exit 0 included, it ends the whole process group, so a child that kept standard output open cannot hold the call. A child that leaves the group with `setsid` escapes that kill, and on Linux the checker dies with its parent but a grandchild that escaped is not hunted. It returns an error that wraps `ErrChecker` for those, for any exit but 0, for a signal, for output that is not one line and one line feed and for a line that `ParseResult` refuses.

## Two checkers

- Both checkers must accept every vector, with the same line. A case that one passes and the other fails is a fault, whichever is right.
- Both checkers are built from the same `licences.txt`. A refresh of that file is data, not a change of the contract: run `derive.py --write`, rebuild both checkers and commit, with no new decision row. A checker with another list refuses the facts line, so the fault is seen as an error and never as a silent difference.
- `Both` runs `Check` first and returns its error if the facts or the policy are not valid. Then it runs `other`. When both give the same result it returns it. A result that differs in any part is a `*Mismatch`. Any failure of `other` is an error that wraps `ErrChecker`. `Both` never returns an accept on an error.
- Two rejects with the same code agree. Two rejects with different codes do not.
- A service that checks uploads or audits a store, on x86-64 Linux, runs `Both` and records every error. A client runs the Go twin alone, since the Rattle checker runs on that platform only and a fault in one checker must not stop every fetch.
- A disagreement is fixed in the checker that is wrong, and the case goes into the golden files in the same change.

## Golden files

All are in `testdata/accept/`. Each `.tsv` starts with a `# source:` line and a `# columns:` line. `derive.py` evaluates every file again from its own copy of the table and checks it. `python -I derive.py --write` writes the generated files.

| File | Content |
| --- | --- |
| `cases.tsv` | An id, the manifest file under `testdata/`, the input line as sent, the one output line or `error`, the rule that decides, the later rules that also apply, a note |
| `frames.tsv` | An id, a whole standard input in hex, the output line or `error`, a note |
| `stdin.bin`, `stdout.txt` | One whole exchange, byte for byte |
| `results.tsv` | An output line with a line feed written as `\n`, a carriage return as `\r` and a tab as `\t`, `ok` or `error`, a note. No line holds a backslash, so the escapes cannot be mistaken for text |
| `constants.tsv` | The name and value of each constant of the table above that this contract owns. A test reads the table and compares it |
| `policy.tsv` | A policy line with a line feed written as `\n`, `ok` or `error`, a note |
| `merge.tsv` | Two policy lines, the line that `Merge` gives, a note |
| `lock.tsv` | A file under `lock/`, `ok` or `refuse`, the line of the first fault, a note |
| `lock/` | The lock files, in `valid/` and `refuse/` |

- The input line of a case holds the `licences` hash of `manifest/testdata/licences.txt`. A change of that file changes every line, and `derive.py --write` writes them again.
- A case says `error` when the facts line is not valid. The Go twin gives an error, and the Rattle checker exits 2 with no output. A bad frame or an extra key cannot be a `Facts` value, so the harness of the Go twin calls `DecodeInput` on the built input first, and `Check` after it.
- `cases.tsv` has at least one case for each rule, each code of `manifest`, each pair of neighbouring rules with both applying, each soft label refused and warned, the size limit on both sides and facts that are not valid.
- `merge.tsv` has every pair of publisher kinds, every pair of tiers and refuse lists that overlap.
