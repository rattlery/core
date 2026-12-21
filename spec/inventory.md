# Inventory, format 1

| Item | Value |
| --- | --- |
| Owner | `core/pqtls`. `rtly audit --hops` runs the measure |
| Imports | `canon`, `hybrid` for the contexts, and the standard library |
| Golden files | `core/spec/inventory.json` itself, and `core/testdata/pqtls/` |
| Used by | Every TLS connection that rtly, the hub and the witness make in Go, the audit, and the site, which renders the file as the page `rattlery.dev/docs/crypto` |

The file makes no claim. It lists every key, signature and link that a user, a builder or an outside party relies on, each with its algorithm and how it is known. Links and keys inside the hub are out of scope, and are listed elsewhere. Symmetric secrets of 256 bits, such as a token, a session key or a key that encrypts data at rest, are out of scope too. A quantum computer at best halves their strength by Grover's search, which leaves 128 bits. This contract is the whole of it: the module is built from it, the file and the golden files, and from nothing else.

## API

```go
package pqtls

const (
    GroupHybrid = "X25519MLKEM768"
    GroupX25519 = "X25519"
    GroupP256   = "P-256"
)

const ProbeMS = 10000

var (
    ErrBadAddress     = errors.New("bad_address")
    ErrUnreachable    = errors.New("unreachable")
    ErrBadCertificate = errors.New("bad_certificate")
    ErrHandshake      = errors.New("handshake_failed")
)

type Result struct {
    Group string
    Leaf  string
}

func Config() *tls.Config
func ThirdParty() *tls.Config
func Client(config *tls.Config) *http.Client
func Probe(ctx context.Context, address string) (Result, error)
func Address(source string) (string, error)

type Code string

const (
    CodeNotCanonical Code = "NOT_CANONICAL"
    CodeNotObject    Code = "NOT_OBJECT"
    CodeFormat       Code = "FORMAT"
    CodeUnknownField Code = "UNKNOWN_FIELD"
    CodeMissingField Code = "MISSING_FIELD"
    CodeValue        Code = "VALUE"
    CodeAlgorithm    Code = "ALGORITHM"
    CodeBy           Code = "BY"
    CodeContext      Code = "CONTEXT"
    CodeReason       Code = "REASON"
    CodeCheck        Code = "CHECK"
    CodeOrder        Code = "ORDER"
)

type Key struct{ Name, Algorithm, Held, Reason string }

type Signature struct{ By, What, Algorithm, Context, Check, Reason string }

type Hop struct{ From, To, Carries, Exchange, HeldBy, Check, Config, Reason string }

type Inventory struct {
    Keys       []Key
    Signatures []Signature
    Hops       []Hop
}

func Parse(data []byte) (Inventory, Code)

func (c Code) Error() string
```

### Which config

One rule picks the config for every TLS connection that rtly, the hub and the witness make in Go: the `held_by` of the far end. A far end held by `edge` is dialled with `Config`, and any other with `ThirdParty`. Each host of the hosts table and each far end of the far ends table has one `held_by`, so an address that trust.json gives takes the config of its role, whatever host it names. When two roles give one address, each dial uses the config of its own role, and the audit compares both hops with one result (step 2 of the nightly measure), so their listed exchanges must agree. The hop's `config` field records the config, and `Parse` checks it.

- `Config` returns a fresh value on every call, with `MinVersion` TLS 1.3, `CurvePreferences` exactly `[tls.X25519MLKEM768]`, and every other field at Go's default. It serves both ends of a connection. A far end that does not agree X25519MLKEM768 fails the handshake, and nothing falls back. The module test proves it against a server that offers X25519 alone. This holds only for a connection made with a config from pqtls: Go's defaults offer X25519 and P-256 as well. A hop dialled with `Config` that the audit measures as `X25519` or `P-256` is one our Go cannot reach. That measure is a finding, a `hops_changed` item, and the file then lists the group measured.
- `ThirdParty` returns a fresh value on every call, with `MinVersion` TLS 1.3 and `CurvePreferences` exactly `[tls.X25519MLKEM768, tls.X25519]`. Each hop that uses it is listed as measured where its check is `rtly audit --hops`. It does not offer P-256: a host that agrees only P-256 is listed so, and rtly cannot reach it.
- A caller must not change, on either value, `MinVersion`, `MaxVersion`, `CurvePreferences`, `InsecureSkipVerify`, `VerifyConnection`, `VerifyPeerCertificate` or `GetConfigForClient`. It may set any other field, such as `ServerName` or `RootCAs`.
- `Client` returns a fresh `http.Client` whose `Transport` is a clone of Go's default transport with `TLSClientConfig` set to `config`, and nothing else changed.
- Outside pqtls, each repo that imports it forbids by package, with forbidigo or a rule like it: every identifier of `crypto/tls`, any value of `http.Client` or `http.Transport` that it builds itself, the package-level functions and variables of `net/http` that send a request (`Get`, `Head`, `Post`, `PostForm`, `DefaultClient` and `DefaultTransport`), and `ListenAndServeTLS` and `ServeTLS`, as a function or a method. So a client comes only from `Client`, and a TLS server only from pqtls by a change to this contract.

### Probe

- `Probe` measures the group that one host agrees with a client that offers, in this order, X25519MLKEM768, X25519 and P-256. So it reports the host's choice, not every group the host has, and a host that falls back shows it.
- `Probe` calls the unexported `probe(ctx context.Context, address string, roots *x509.CertPool, dial func(ctx context.Context, network, address string) (net.Conn, error)) (Result, error)` with nil roots, which means the system roots, and the `DialContext` of a zero `net.Dialer`. The module test drives `probe` with its own root and dial against servers on the loopback.
- `probe` checks the address. It then ends `PROBE_MS` milliseconds after it starts, or when `ctx` ends, whichever comes first. It calls `dial` once with `"tcp"` and runs one TLS 1.3 client handshake on the connection, with `ServerName` the host of the address, `roots`, no ALPN and no session cache. It reads `tls.ConnectionState` and closes the connection. It writes no application data.
- `Result.Group` is the name of the row of the groups table whose `tls.CurveID` was agreed. Only X25519MLKEM768 is hybrid. A `CurveID` outside the table, 0 included, gives `handshake_failed`. Go agrees only a group it offered, so this is a guard.
- `Result.Leaf` is `sha256:` and the 64 lower-case hex digits of the SHA-256 of the DER bytes of the leaf certificate. On an error the result is the zero value.
- A name may resolve to several hosts, and Probe dials the one Go's dialer picks. So one Probe is one sample of a name, and never a claim about each host behind it.

### Address

`Address` turns a source address of trust.json into the address that the audit probes. The source must start with `https://`. Its authority runs from there to the first `/`, `?` or `#`, or to the end. The authority must be a host name, alone or followed by `:443`. A host name here is lower-case labels of `a-z`, `0-9` and inner `-`, of at most 63 bytes each, joined by dots: at least two labels and at most 253 bytes. The last label starts with a letter, and is not `local`, `localhost` or `internal`, which never name a public host. So userinfo, an IP literal in any form, a trailing dot, upper case, an escape and any other port are refused. `Address` returns the host and `:443`, or `ErrBadAddress`. `source.tsv` holds the cases.

### Parse

`Parse` reads an inventory file. On success the code is empty and the slices keep the order of the file. On failure the value is the zero value and the code is the first failure of the order below. `Code.Error` is the code text.

## Groups

| Name | Code point | `tls.CurveID` | Class | Config | ThirdParty | Probe |
| --- | --- | --- | --- | --- | --- | --- |
| `X25519MLKEM768` | 4588 | `tls.X25519MLKEM768` | Hybrid | 1 | 1 | 1 |
| `X25519` | 29 | `tls.X25519` | Classical | - | 2 | 2 |
| `P-256` | 23 | `tls.CurveP256` | Classical | - | - | 3 |

The last three columns give the place of the group in what each offers, and `-` where it is not offered.

## Probe errors

| Error | When |
| --- | --- |
| `bad_address` | The address is not a host and a port joined by a colon, as `net.SplitHostPort` reads it: the host is empty, or the port is not a decimal number from 1 to 65535 in ASCII digits with no leading zero. Probe dials nothing |
| `unreachable` | No connection: the dial fails, or the context ended before the dial or during it |
| `bad_certificate` | The host's chain does not verify for its name against the roots (`tls.CertificateVerificationError`) |
| `handshake_failed` | Any other failure of the handshake: no group in common, a version below TLS 1.3, a group outside the table, a closed connection, or the context ended during the handshake |

Each is an exported value tested with `errors.Is`. `probe` checks the address first, so a bad address gives `bad_address` even when `ctx` has already ended. A context that has ended before the dial gives `unreachable`, and `dial` is not called. After a failed handshake, `probe` reads the context first: an ended context gives `handshake_failed`, whatever the handshake said. Each error that the end of the context caused also wraps the context's error, so `errors.Is(err, context.DeadlineExceeded)` holds when the time ran out.

### When the context ends

| Where the context ended | Error |
| --- | --- |
| a bad address | `bad_address` |
| before the call | `unreachable` |
| dialling | `unreachable` |
| handshake | `handshake_failed` |

`deadline.tsv` holds these rows with a note each.

## The file

`inventory.json` is canonical JSON (canon.md): no whitespace, keys in bytewise order, no final newline. The top level has exactly four fields:

| Field | Value |
| --- | --- |
| `format` | The number 1 |
| `hops` | An array of hops, in order of `from`, then `to` |
| `keys` | An array of keys, in order of `name` |
| `signatures` | An array of signatures, in order of `by`, then `what` |

Each array holds from 1 to `MAX_INVENTORY_ITEMS` items. Each order compares the bytes of the text, and no two items share the same pair (or the same `name`). Every text field is a string of 1 to `MAX_INVENTORY_TEXT` bytes of printable ASCII (0x20 to 0x7e) that neither starts nor ends with a space.

A key:

| Field | Value |
| --- | --- |
| `name` | A lower-case name, `[a-z][a-z0-9-]*`. These are the only key names the docs use |
| `algorithm` | `mldsa65-ed25519`, the one name that hybrid.md gives the hybrid, or `classical` |
| `held` | Who holds the private half, by role |
| `reason` | Only on a classical key, and there required |

A signature:

| Field | Value |
| --- | --- |
| `by` | The `name` of a key in `keys` |
| `what` | What it signs |
| `algorithm` | The algorithm of the key named by `by` |
| `context` | Only on a hybrid signature, and there required: the `String()` of one of the eight named exported `Context` constants of hybrid.md, never a loop over their numbers. Format 1 accepts exactly those eight, and a eighth needs a new format number. The key must be one that hybrid.md lists for that context |
| `check` | Who verifies the signature over what it signs before using it, by role or command, in the order they do. Free text: `Parse` applies only the text rule |
| `reason` | Only on a classical signature, and there required |

A hop:

| Field | Value |
| --- | --- |
| `from` | The near end, one of the near ends below |
| `to` | The far end: a host of the hosts table, or one of the far ends below. Anything else, an IP literal or a port included, is refused |
| `carries` | What passes over it. Two flows between the same ends are one hop, and `carries` names both |
| `exchange` | `X25519MLKEM768`, `X25519` or `P-256`: the group the audit measured. `classical`: another party chooses it, it is classical, and nobody here measures it. `unmeasured`: no recorded measure says what it is, so it is never listed as hybrid |
| `held_by` | Who holds the far end, from the table below. It is the `held_by` of `to` in the hosts table or the far ends table |
| `config` | Which config our Go dials it with, from the table below |
| `check` | How the exchange is known, from the table below |
| `reason` | Only on a classical hop, and there required |

| held_by | Who holds the far end |
| --- | --- |
| `ca` | a certificate authority of the web |
| `cloud` | the provider that hosts our public stores, the mirror and the builders |
| `edge` | the edge in front of our own names, and the store that takes uploads |
| `github` | GitHub |
| `resolver` | the DNS resolver of the client |
| `sigstore` | Sigstore |

| Near end | Runs Go that we ship |
| --- | --- |
| `a builder` | yes |
| `a classical client` | no |
| `a current browser` | no |
| `every client` | no |
| `rtly` | yes |
| `rtly in CI` | yes |
| `the action` | no |
| `the edge` | no |
| `the hub` | yes |
| `the hub's link to the edge` | no |
| `the provider` | no |
| `the witness` | yes |

| Far end | held_by | Measured |
| --- | --- | --- |
| `a builder's boot disk` | `cloud` | no |
| `a certificate authority` | `ca` | no |
| `a presigned staging address` | `edge` | no |
| `any name behind the edge` | `edge` | no |
| `GitHub's token service in the run` | `github` | no |
| `its DNS resolver` | `resolver` | no |
| `the edge` | `edge` | no |
| `the file address in trust.json` | `cloud` | yes |
| `the mirror address in trust.json` | `cloud` | yes |
| `the public store` | `cloud` | no |
| `the read address in trust.json` | `edge` | yes |

A far end is measured when it is a host of the hosts table or a far end marked `yes`.

The lists of `held_by`, near ends, far ends and hosts grow only by a change to this contract, with its vectors. Format 1 stays, since rtly reads only the copy built into it.

| config | Used when |
| --- | --- |
| `Config` | Our Go dials a far end held by `edge` |
| `ThirdParty` | Our Go dials a far end that anyone else holds |
| `none` | The near end is not Go that we ship, or the hop is not TLS |

The `config` of a hop follows from its ends. When `from` runs Go that we ship, it is `Config` for a far end held by `edge` and `ThirdParty` for any other. For every other hop it is `none`.

| check | Meaning | exchange allowed |
| --- | --- | --- |
| `rtly audit --hops` | The audit measures it every night, and anyone can run the same command. Required when `to` is measured, and allowed nowhere else | `X25519MLKEM768`, `X25519`, `P-256`, `unmeasured` |
| `pqtls.Config` | Our near end dials with `Config`, so the hop works with the hybrid or not at all. Only on a hop whose `config` is `Config` | `unmeasured` |
| `edge link` | The hub's link to the edge offers only hybrid groups and fails rather than falls back to a classical one. The source is its near end, the edge's own link program, whose maker documents this for its strict post-quantum mode. Only on the hop from `the hub's link to the edge` to `the edge` | `unmeasured` |
| `none` | Nobody here measures it | `classical`, `unmeasured` |

No hop is hybrid until a recorded measure says so. An `exchange` changes only by a measured run: the commit that changes it carries the audit's line and the `hops_changed` items of a run against the file before it.

### Classical entries

An entry is classical when its `algorithm` is `classical` or its `exchange` is anything but `X25519MLKEM768`, so an unmeasured hop counts as classical. A classical entry carries `reason`: why it is classical or unmeasured, and what it can and cannot touch. A hybrid entry carries no `reason`. A signature by a classical key is classical, and one by a hybrid key is hybrid. The page shows an unmeasured hop as unmeasured, apart from the classical ones.

The hop from `a classical client` is the one hop not of ours. It shows what the edge gives a client that offers no hybrid group.

### What the file may name

The file is public. It names roles, never places: the signer, the write API of the hub, a builder, the witness, the edge. It names the public hosts of the table below, and a provider only as the holder of a hop or a key. It names no private host name, no address, no account, no project id, no file path and no private document. The vectors test scans the file, this spec and the golden files. It refuses an IP literal outside the loopback and the documentation ranges, and a local path. Outside the refuse vectors it also refuses a host name outside the hosts table and the example domains example.com, example.net and example.org.

## Hosts

Every public host name that the file measures, and who holds it. The vectors test checks that this table and the hosts among the `to` fields are the same set, and that every host name a spec in `core/spec/` names in backticks is in this table. It also checks that `held_by` is `edge` exactly where Run by says behind the edge.

| Host | held_by | Run by |
| --- | --- | --- |
| `api.github.com` | `github` | GitHub |
| `api.rattlery.dev` | `edge` | Rattlery, behind the edge |
| `fulcio.sigstore.dev` | `sigstore` | Sigstore |
| `github.com` | `github` | GitHub |
| `rattlery.com` | `edge` | Rattlery, behind the edge |
| `rattlery.dev` | `edge` | Rattlery, behind the edge |
| `rekor.sigstore.dev` | `sigstore` | Sigstore |
| `release-assets.githubusercontent.com` | `github` | GitHub |
| `stats.rattlery.dev` | `edge` | Rattlery, behind the edge |
| `timestamp.sigstore.dev` | `sigstore` | Sigstore |

## Order of the checks

`Parse` checks in this order and returns the first failure:

1. `canon.Parse` with the cap `canon.MaxInput`. Any refusal gives `NOT_CANONICAL`.
2. The top level is an object (`NOT_OBJECT`). Then `format`: absent gives `MISSING_FIELD`, and anything but the number 1 gives `FORMAT`.
3. Unknown fields of the top level, in bytewise key order (`UNKNOWN_FIELD`).
4. `hops`, `keys` and `signatures`, in that order, each array whole before the next. Each: absent gives `MISSING_FIELD`, and a value that is not an array of 1 to `MAX_INVENTORY_ITEMS` items gives `VALUE`. Then each item in order:
   1. An item that is not an object gives `VALUE`.
   2. Unknown fields of the item, in bytewise key order (`UNKNOWN_FIELD`).
   3. Each field of the item but `context` and `reason`, in bytewise key order: absent gives `MISSING_FIELD`, a value that breaks the text rule gives `VALUE`, and then the field's own rule. `algorithm` and `exchange` outside their list give `ALGORITHM`. `by` that names no key gives `BY`. A key's `name` outside its grammar, or a hop's `check`, `config`, `from`, `held_by` or `to` outside its list, gives `VALUE`.
   4. For a signature, `context` (`CONTEXT`): present and one of the eight contexts when the algorithm is hybrid, absent when it is classical.
   5. `reason` (`REASON`): present and a valid text on a classical entry, absent on a hybrid one.
   6. For a signature, its algorithm equals the algorithm of its key (`ALGORITHM`). For a hop (`CHECK`): its `check` allows its `exchange`, `to` is measured exactly when the check is `rtly audit --hops`, `pqtls.Config` is on a hop whose `config` is `Config`, `edge link` is on its one hop, `held_by` is the one that the hosts table or the far ends table gives `to`, `config` follows from the ends as above, and a measured hop lists the same `exchange` as an earlier measured hop with the same `to`. An earlier hop counts only when it passed this check.
   7. The item comes after the one before it in its order, with no repeat (`ORDER`). An item that is not an object, or that has a field of its order absent or refused, is not placed, and the item after it is compared with nothing.

Whether the key of a hybrid signature is one that hybrid.md lists for its context is a rule of the file, checked by the vectors test, and not by `Parse`.

The later codes of an input are the codes these checks give if they go on past each failure, each code once. After `NOT_CANONICAL` they go on only when Go's `encoding/json` reads the input, which keeps the last of a repeated key, and `NOT_OBJECT` ends them. An array that fails is skipped whole, and so is an item that is not an object. A check that reads a field already refused is skipped, and the hop check is skipped when any of `check`, `config`, `exchange`, `from`, `held_by` and `to` was refused. `BY` reads the names of every key, so it is skipped when the keys, a key or its name was refused. The order of the signatures is still checked then.

## Codes

| Code | Refused for |
| --- | --- |
| `NOT_CANONICAL` | Any refusal by `canon.Parse` |
| `NOT_OBJECT` | A top level that is not an object |
| `FORMAT` | A `format` that is not the number 1 |
| `UNKNOWN_FIELD` | A field, at the top or in an item, that format 1 does not have |
| `MISSING_FIELD` | A field, at the top or in an item, that format 1 always needs |
| `VALUE` | An array that is empty, too long or not an array, an item that is not an object, a text that breaks the text rule, a key's `name` outside its grammar, or a hop's `check`, `config`, `from`, `held_by` or `to` outside its list |
| `ALGORITHM` | An `algorithm` or `exchange` outside its list, or a signature whose algorithm is not its key's |
| `BY` | A signature whose `by` names no key |
| `CONTEXT` | A hybrid signature with no context or one outside hybrid.md, or a classical signature with one |
| `REASON` | A classical entry with no valid `reason`, or a hybrid entry with one |
| `CHECK` | A hop whose `check` does not allow its `exchange`, a measured far end that is not measured or the reverse, `pqtls.Config` on a hop that does not dial with `Config`, `edge link` on any other hop, a `held_by` that is not its far end's, a `config` that does not follow from the ends, or two measured hops to one far end with different exchanges |
| `ORDER` | An item out of order, or a repeat |

A code never changes its meaning. A new code means a new format number.

## Constants

These are the same here and in `constants.tsv`.

| Name | Value |
| --- | --- |
| `PROBE_MS` | 10000 |
| `MAX_INVENTORY_TEXT` | 200 |
| `MAX_INVENTORY_ITEMS` | 200 |

## The nightly measure

`rtly audit --hops` reads the copy of this file built into rtly, never one it fetches, and the trust bundle it holds. It measures every hop whose `check` is `rtly audit --hops`, in the order of the file:

1. The addresses of a hop. A host gives the host and `:443`. `the read address in trust.json` gives `Address` of `read`, and `the file address in trust.json` gives `Address` of `blob`, in each source that has `write`. `the mirror address in trust.json` gives `Address` of `read` and of `blob` in each source that has no `write`, both when they differ. A source that `Address` refuses gives the item `probe_failed` with the code `bad_address`. A trust.json role with no such source gives the item `hops_unmeasured`, with `from` and `to`.
2. It runs `Probe` once for each distinct address, one after another, and compares every hop with that address against the one result. That is one sample of each name per run, from the place where the audit runs. Two roles or a role and a host that give one address are compared with the same result, so a file that lists them with different exchanges gets `hops_changed` on every run until it is fixed.
3. A group equal to `exchange` gives nothing. A different group gives the item `hops_changed`, with `from`, `to`, the address, the listed exchange, the measured group and the leaf hash. A move to the hybrid is a change, and so is a first measure of an `unmeasured` hop, since the file is then wrong. An error gives the item `probe_failed`, with `from`, `to`, the address and the error's code.
4. It prints one line, `measured N of M at <time> against inventory sha256:<hex>`. M counts the hops it must measure. N counts the hops that have at least one address and where every address gave a group. N and M are decimal with no leading zero, and N is at most M. The time is the start of the run in UTC, as RFC 3339 section 5.6 writes it to the second: four digits, `-`, two, `-`, two, `T`, two, `:`, two, `:`, two and `Z`, as `2026-12-20T06:55:38Z`. It must be a real time, so `2026-13-45T25:61:61Z` breaks the form. The line is checked without its final newline. The hex is the 64 lower-case hex digits of the SHA-256 of the bytes of the built-in file, and the page shows the same hash. `audit.tsv` holds lines of this form and lines that break it. It exits 0 when no item was given and N equals M and is above 0, and 1 otherwise, so a run that measures nothing exits 1. How the items reach a report is not part of this contract.

A hop with any other `check` is not probed. Its exchange is known by how its near end is built, or not at all, and its `reason` says which. The audit measures with Go's client, offering the hybrid first. For a hop from a browser it shows the host's choice, not what each browser agrees.

### Test servers

`compare.tsv` names the server of each case from this table. The module test runs each against `probe` and checks the outcome. rtly's test runs the comparison on the listed exchange and the outcome.

| Server | What the test runs | Outcome |
| --- | --- | --- |
| `X25519MLKEM768` | A TLS 1.3 server on the loopback that offers X25519MLKEM768 alone, with a certificate from the test's own root | `X25519MLKEM768` |
| `X25519` | The same, offering X25519 alone | `X25519` |
| `P-256` | The same, offering P-256 alone | `P-256` |
| `tls12` | The same, at most TLS 1.2 | `handshake_failed` |
| `untrusted` | The same, with a certificate from a root the probe does not hold | `bad_certificate` |
| `closed` | No server: the dial fails | `unreachable` |
| `bad_source` | A source in trust.json that `Address` refuses, so nothing is dialled | `bad_address` |
| `none` | No source in trust.json for the role, so nothing is dialled | `no_address` |

## Open

- Whether the edge blocks a classical client on the write API after the handshake. The edge cannot refuse a classical handshake. It can see the group a client agreed and act on it afterwards. The reason of the hop from `a classical client` gives what the edge does today, and the site labels a visitor who agreed X25519.

## Golden files

All are in `testdata/pqtls/`, except the file itself. Each `.tsv` starts with a `# source:` line and a `# columns:` line, then one case a line with tab-separated columns.

| File | Holds |
| --- | --- |
| `core/spec/inventory.json` | The inventory. `Parse` accepts it. The vectors test checks it against hybrid.md and this file, below |
| `valid/*.json`, `valid.tsv` | Inventories `Parse` accepts, each with a note |
| `refuse/*.json`, `refuse.tsv` | Inputs `Parse` refuses. Columns: file without `.json`, the code, the later codes by the rule above (`-` for none, commas between several), a note |
| `groups.tsv` | The table of groups above |
| `address.tsv` | An address, `ok` or `bad_address`, a note |
| `source.tsv` | A trust.json source, the address `Address` gives or `bad_address`, a note |
| `deadline.tsv` | Where the context ended, the error, a note: the table above |
| `audit.tsv` | A line of the audit, `ok` or `bad` by the form of step 4 of the nightly measure, a note |
| `compare.tsv` | A listed exchange, a test server, its outcome (a group, an error code or `no_address`), the item it gives (`-` for none), a note |
| `constants.tsv` | The constants above |

The module's own test runs `Parse` on every file of `valid/` and `refuse/` and on `spec/inventory.json`, and checks the code against column 2 of `refuse.tsv`, or the empty code. It runs `Probe` on every address of `address.tsv` with a context that has already ended, so no case opens a connection: an `ok` row gives `unreachable` and a `bad_address` row gives `bad_address`. It runs `Address` on every row of `source.tsv`. It drives `probe` through each row of `deadline.tsv` and each server of `compare.tsv`, with servers on the loopback that it runs itself, and checks that `Leaf` is the hash of the server's certificate. It checks that `Config` and `Client(Config())` fail against the `X25519` server and agree X25519MLKEM768 with the `X25519MLKEM768` server.

The vectors test runs without the module. It reads this format by its own code and the lists from the tables of this spec, and checks every column of every golden file: each refuse file gives exactly the codes of columns 2 and 3, and each valid file gives none. It checks that `inventory.json` is canonical and complete against core's specs:

- Every context in hybrid.md's table is used by a hybrid signature, and the key of each hybrid signature is one that hybrid.md lists for its context. The table holds exactly eight contexts.
- Every key that hybrid.md names is a hybrid key of the file, and every hybrid key of the file is one that hybrid.md names. Every key signs at least one signature.
- The hosts among the `to` fields are exactly the hosts table above, and every host name in backticks in a spec in `core/spec/` is in that table. A name in backticks counts as a host name when it ends in `.com`, `.dev`, `.net`, `.org` or `.io`.

These checks reach only what core's specs name. A key, signature or hop that only another contract names is added to the file by hand, and gets its check here when that contract moves into core.
