# accept

| Item | Value |
| --- | --- |
| Owner | `core/accept`, and the Rattle checker `rattlery-accept` in `core/rattle` |
| Imports | `canon`, `manifest` |
| Golden files | `core/testdata/accept/` |
| Used by | `verify`, `check`, the witness, the client and the hub |

Accept is the one rule that says whether a version may be used. It is a pure function of three inputs: the manifest bytes, the facts about the version and the policy. It reads no clock, file or network. It exists twice, as the Go function `Check` and as the Rattle checker `rattlery-accept`, and both must give the same answer for every input. This file is the whole contract: a module is built from it and the golden files, and from nothing else.

## API

```go
package accept

type Code = manifest.Code

type Tier string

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
    Check(ctx context.Context, manifest []byte, facts Facts, policy Policy) (Result, error)
}

type Mismatch struct{ Go, Other string }

func Check(manifest []byte, facts Facts, policy Policy) (Result, error)
func Rattle(binary string) Checker
func Both(ctx context.Context, other Checker, manifest []byte, facts Facts, policy Policy) (Result, error)

func EncodeInput(manifest []byte, facts Facts, policy Policy) ([]byte, error)
func DecodeInput(data []byte) (manifest []byte, facts Facts, policy Policy, err error)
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

func ParseLock(data []byte) (Lock, error)
func (l Lock) Encode() []byte
```

- `Code` is `manifest.Code`. Accept adds the codes of the table below and owns them. The constants are `Quarantined`, `Revoked`, `Held`, `Unsigned`, `PublisherKind`, `TierTooLow`, `Advisory`, `Disputed`, `Impersonation`, `Pending`, `Stale` and `Yanked`.
- The tiers are the constants `Signed` (`signed`) and `Rechecked` (`re-checked`). The evidence kinds are the strings `none`, `key` and `ci`. The publisher kinds are `any`, `key`, `ci` and `none`. The labels are the nine below. Every one is lower case and compared byte for byte.
- `Check` returns an error, and a zero `Result`, only when the facts or the policy are not valid. A manifest that breaks a rule is a reject, never an error. The facts are valid when the evidence is one of the three kinds and `Labels` holds known labels, each once, in bytewise order. The policy is valid when `Lowest` is a tier, `Publisher` is a publisher kind and `Refuse` holds soft labels only, each once, in bytewise order. A nil and an empty slice are the same.
- A reject `Result` has `Accepted` false and only `Code` set. An accept has `Accepted` true, the tier reached, the evidence kind, no code, and one warning for each soft label of the facts, in bytewise order. Refused labels never reach a warning, since a refused label that is set rejects.
- `Rattle(binary)` gives a `Checker` that runs the binary once for each call with the protocol below, and stops it when `ctx` ends.
- `ParsePolicy` takes one line without its line feed and returns the policy or an error. `String` writes the line back. A policy that `Merge` returns always passes `ParsePolicy` again.
- `ParseLock` gives a `*LockError` for the first fault, with the 1-based number of its line. `Encode` writes the one canonical spelling, and `Encode(ParseLock(data))` gives `data` again for every lock that `ParseLock` accepts.

## Rule

The rule runs on one manifest, its facts and the policy. The first line that applies decides, and no later line is looked at.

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
- Rules 2 to 4 are the hard labels. A policy cannot let one pass, and a policy cannot name one. They are tested in the order of the table, not in bytewise order, so `held` and `revoked` together give `REVOKED`.
- Rules 8 and 9 are the soft labels. A policy refuses the ones it lists and warns of the others.
- The manifest holds no tier and no label (decision 6). The facts come from the ledger and the log, and `verify.Facts` builds them (read.md).
- The rule never looks at a lock. A lock only narrows the policy that is passed in (decision 50).
- Every vector of `canon` and `manifest` is also a case. A refuse vector of `manifest` is rule 1 with its code. A refuse vector of `canon` gives `MANIFEST_SIZE` when its input is longer than `MAX_MANIFEST` bytes and `NOT_CANONICAL` otherwise, the empty input included. A valid vector within the cap never gives either code.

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

The facts hold each label once. A label that the ledger shows but accept does not know, such as `withdrawing`, is not passed in. `verify.Facts` maps the ledger state to these nine.

## Evidence

| Kind | What it is | Classical |
| --- | --- | --- |
| `none` | No signature that the hub can check | Not applicable: rule 5 refuses it |
| `key` | The publisher's own key: the hybrid Ed25519 and ML-DSA-65 signature of hybrid.md | No: it holds a post-quantum part |
| `ci` | Sigstore keyless evidence from a CI publish (action) | Yes: the certificate and the signature are classical, and the default policy takes it |

A policy that wants post-quantum evidence sets the publisher kind `key`. The kind `ci` is for a policy that trusts CI alone. Every hash in all three is SHA-256.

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

The code strings are the names above. No code outranks another: the first failing rule decides. A code never changes its meaning, and a new code means a new format number of the protocol.

## Constants

| Name | Value | Source |
| --- | --- | --- |
| `MAX_MANIFEST` | 65536 | manifest.md |
| `MAX_CHECK_LINE` | 512 | constants.md |
| `MAX_TEXT` | 200 | constants.md, for the publisher of a pin |
| `MAX_TREE_PACKAGES` | 2048 | constants.md, for the pins of a lock |
| `canon.MaxNumber` | 9007199254740991 | canon.md, for the length line |

The longest facts line that is valid is 272 bytes, so `MAX_CHECK_LINE` only bounds what a checker reads before it refuses.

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

The file is `rattlery.lock`. It is text with line feeds only, and every line ends with one, the last too.

```text
rattlery.dev/lock/v1
policy signed any -
pkg acme/algebra 2.1.0 sha256:77c0... key:77b2
```

- The first line is the format. The second is a policy line. Each line after is `pkg`, a name, a version, a manifest hash and a publisher, each after a single space.
- The name obeys `manifest.ParseName`, the version the version rule of manifest.md, and the hash `manifest.ParseHash`. The publisher is 1 to `MAX_TEXT` bytes of printable ASCII, 0x21 to 0x7E, with no space. Its grammar belongs to the log (log.md), and accept only checks the form.
- Pins ascend by the bytes of the whole name, slash included, then by the version order of manifest.md, a pre-release below its release. One name can appear at several versions. The same name and version twice is refused, whatever the other fields hold.
- At most `MAX_TREE_PACKAGES` pins. The fault of a longer lock is the first pin over the cap.
- The first fault decides the line number. A missing final line feed is a fault of the last line. An empty file is a fault of line 1.
- The lock is not an input of `Check`. A caller merges the lock's policy with the client's and passes the result. The lock narrows and never widens (decision 50).

## Checker protocol

`rattlery-accept` reads the whole standard input and writes one line to standard output. It takes no argument and reads no file, clock or network.

Input, byte for byte:

1. A line of canonical JSON (canon.md) of at most `MAX_CHECK_LINE` bytes, then one line feed. It has exactly the keys `evidence`, `format`, `labels`, `lowest`, `publisher`, `rechecked` and `refuse`, in that order. `format` is the number 1. `labels` and `refuse` are arrays of strings in bytewise order.
2. The byte count of the manifest in decimal: 1 to 16 digits, no sign, no leading zero except for 0 itself, at most `canon.MaxNumber`. Then one line feed.
3. Exactly that many bytes of manifest. Nothing follows.

```text
{"evidence":"key","format":1,"labels":["yanked"],"lowest":"signed","publisher":"any","rechecked":false,"refuse":[]}
1234
<1234 bytes>
```

Output, ended by one line feed:

| Result | Line |
| --- | --- |
| Accept | `accept <tier> <evidence>` |
| Accept with warnings | `accept <tier> <evidence> warn <labels joined by commas>` |
| Reject | `reject <CODE>` |

The checker exits 0 after one of these lines. It judges a manifest that is longer than `MAX_MANIFEST` as rule 1 does, with `MANIFEST_SIZE`, once it has read the stated count of bytes.

Any fault of the frame or of the facts line is a protocol error: no output, and exit 2. That covers a missing or extra line feed, a carriage return, a length line out of form, a count that does not match the bytes, a byte after the manifest, a facts line over `MAX_CHECK_LINE` bytes or not canonical, any key but the seven, a value out of its list and the validity rules of the API. A protocol error is never an accept and never a reject. Go's `EncodeInput` writes this form, `DecodeInput` reads it, and `Result.String` and `ParseResult` write and read the output line. `DecodeInput` and `ParseResult` give an error for exactly what the checker refuses.

The Rattle checker needs SHA-256 for the cache key of rule 1. Whether the Rattle library has it is the first question of the checker's build (testing.md, P25).

## Two checkers

- Both checkers must accept every vector, with the same line. A case that one passes and the other fails is a fault, whichever is right.
- `Both` runs `Check` first, and returns its error if the facts or the policy are not valid. Then it runs `other`. When both give the same result it returns it. A result that differs in any part, an exit other than 0, a protocol error, output that does not parse, a timeout or a cancelled `ctx` is an error: a `*Mismatch` that holds the two lines, or the checker's own error. `Both` never returns an accept on an error.
- Two rejects with the same code agree. Two rejects with different codes do not.
- The signer, the builders and `rtly audit` on x86-64 Linux run `Both`. The client runs the Go twin alone, since the Rattle checker runs on that platform only (decision 59). A fault in one checker therefore shows in the hub's and the audit's reports and cannot stop a fetch.
- The upload check (check.md) refuses a version for which `Both` errors, and the audit lists it.
- A disagreement is fixed in the checker that is wrong, and the case goes into the golden files in the same change.

## Golden files

All are in `testdata/accept/`. Each `.tsv` starts with a `# source:` line and a `# columns:` line. `derive.py` evaluates every file again from its own copy of the table and checks it. `python -I derive.py --write` writes the generated files.

| File | Content |
| --- | --- |
| `cases.tsv` | An id, the manifest file under `testdata/`, the input line as sent, the one output line or `error`, the rule that decides, the later rules that also apply, a note |
| `frames.tsv` | An id, a whole standard input in hex, the output line or `error`, a note |
| `stdin.bin`, `stdout.txt` | One whole exchange, byte for byte |
| `policy.tsv` | A policy line with a line feed written as `\n`, `ok` or `error`, a note |
| `merge.tsv` | Two policy lines, the line that `Merge` gives, a note |
| `lock.tsv` | A file under `lock/`, `ok` or `refuse`, the line of the first fault, a note |
| `lock/` | The lock files, in `valid/` and `refuse/` |

- A case says `error` when the facts line is not valid. The Go twin gives an error, and the Rattle checker exits 2 with no output.
- `cases.tsv` has at least one case for each rule, each code of `manifest`, each pair of neighbouring rules with both applying, each soft label refused and not refused, and the size limit on both sides. Both checkers run every row.
- `merge.tsv` has every pair of publisher kinds, every pair of tiers and refuse lists that overlap.
- Every refuse vector of `manifest` and of `canon` is run through `rattlery-accept` as a case with the code above.
