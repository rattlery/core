# manifest

| Item | Value |
| --- | --- |
| Owner | `core/manifest` |
| Imports | `canon`, `golang.org/x/mod/semver` for the order only |
| Golden files | `core/testdata/manifest/` |
| Used by | The client and the hub |

The manifest is the one thing a publisher signs about a version, so its hash must name one value and never change. This file is the whole contract: a module is built from it and the golden files, and from nothing else.

## API

```go
package manifest

type Code string

const (
    CodeManifestSize Code = "MANIFEST_SIZE"
    CodeNotCanonical Code = "NOT_CANONICAL"
    CodeNotObject    Code = "NOT_OBJECT"
    CodeFormat       Code = "FORMAT"
    CodeUnknownField Code = "UNKNOWN_FIELD"
    CodeMissingField Code = "MISSING_FIELD"
    CodeCacheKey     Code = "CACHE_KEY"
    CodeDeps         Code = "DEPS"
    CodeDescription  Code = "DESCRIPTION"
    CodeFiles        Code = "FILES"
    CodeKeywords     Code = "KEYWORDS"
    CodeLicense      Code = "LICENSE"
    CodeName         Code = "NAME"
    CodeToolchain    Code = "TOOLCHAIN"
    CodeVersion      Code = "VERSION"
)

type Dep struct{ Name, Version, Manifest string }

type File struct {
    Role, Hash string
    Size       int64
}

type Manifest struct {
    Name, Version, Description, License string
    Toolchain, CacheKey                 string
    Deps                                []Dep
    Files                               []File
    Keywords                            []string
}

const MaxManifest = 65536

func Codes() []Code
func Parse(data []byte) (Manifest, Code)
func Hash(data []byte) string
func FormatHash(sum [32]byte) string
func ParseHash(text string) ([32]byte, error)
func Device(part string) bool
func Validate(m Manifest) Code
func Encode(m Manifest) ([]byte, error)
func CacheKey(m Manifest) (string, Code)
func ValidVersion(text string) bool
func LicencesDigest() string
func Unapproved(licence string) bool
func CompareVersions(a, b string) int
func ParseName(text string) (owner, name string, err error)
func HasHost(owner string) bool
func Account(owner string) string
func ModuleName(owner, name string) string
func Skeleton(owner string) string

func (c Code) Error() string
```

- `MaxManifest` is `MAX_MANIFEST`, and `Codes` returns a fresh slice of the 15 codes of the table below, in that order.
- `Parse` passes `MAX_MANIFEST` to `canon.Parse` itself, since it takes no cap. On success the code is empty. On failure the manifest is the zero value and the code is the first failure of the order below. `Files` and `Deps` keep the order of the manifest.
- `Hash` gives `sha256:` and the 64 lower-case hex digits of the SHA-256 of the bytes. The hash of a manifest is `Hash` of its exact bytes. `FormatHash` writes a SHA-256 digest in that form, and `Hash` is `FormatHash` of the digest of the bytes.
- `ParseHash` is the one definition of the hash form for every format: `sha256:` and 64 digits of `0-9a-f`, with nothing before or after, not even a line feed. An upper-case digit is refused. It returns the 32 bytes, or an error.
- `Validate` is for a manifest built in code, such as the client's before it signs. It applies the rules of steps 4 and 5 below to the struct, in the same order, and gives the first failure. An empty `Deps` is the empty array, and any other empty value breaks the rule of its field. A manifest that `Parse` returns gives the empty code. After them it gives `MANIFEST_SIZE` when `Encode` would write more than `MAX_MANIFEST` bytes, measured with `cache_key` holding the derived key. So `Encode` and `CacheKey` never give bytes or a key for a manifest that `Parse` would refuse. A plain Go test covers this with 256 dependencies of the longest names and versions, since a vector line would be about 30 KB.
- `CacheKey` gives the key of the section below from the toolchain hash, the hash of the first file with role `source` (the source hash of the upload, as `archive.SourceHash` gives it), and the dependencies in the order of `Deps`. It ignores `m.CacheKey`. When `m` breaks a rule of step 4 other than the one on `cache_key`, or the size rule of `Validate`, it gives the empty string and the code `Validate` gives for that rule, so a key never exists for a manifest that cannot be published.
- `Encode` runs `Validate` and, on any code, returns no bytes and that code as the error. Otherwise it writes the one canonical spelling through `canon`: all fields but an empty `keywords`, which is left out, `format` 1, an empty or nil `Deps` as `[]`, keys in bytewise order. `Parse(Encode(m))` gives `m` back, with a nil `Deps` read back as empty, and `Encode(Parse(data))` gives `data` again for every manifest that `Parse` accepts. `Encode` is the only way `rtly` writes manifest bytes. `Code.Error` is the code text, and `Encode` never returns the empty code as an error.
- `Validate` and `CacheKey` give the first failing rule in the order of step 4, the same one `Parse` gives for the same field values. `CacheKey` gives the empty string and the code of the first such rule, never one for `cache_key` itself, so `Validate` and `CacheKey` may differ: a manifest with an empty `CacheKey` and unsorted `Deps` gives `CACHE_KEY` from `Validate` and `DEPS` from `CacheKey`.
- `ValidVersion` reports whether a text obeys the rule of `version`. It is the one definition of that rule for every format, so no other package copies it.
- `LicencesDigest` gives `Hash` of `licences.txt` as the package embeds it. Another checker compares it with the hash of its own list to prove both use the same one.
- `Unapproved` reports whether a licence text that obeys the rule of `license` cannot be met with OSI approved or FSF libre licences alone: for `OR`, no identifier is in `free-licences.txt`, and for `AND`, one is missing from it. Any other text gives false. It never refuses a package. A page may show the fact beside the licence.
- `CompareVersions` gives -1, 0 or 1 by the order below. It is defined for two texts that `ValidVersion` accepts. For any other text the result is not defined.
- `ParseName` is the one definition of the name grammar. It returns the two parts of `owner/name`, or an error.
- `Skeleton` is the one definition of the look-alike skeleton, which the hub calls. It gives the skeleton of any text. The passes are case-sensitive, so `RN` stays `RN` and `I1` is `Il`.
- `Code` and the list below are the one definition of why a manifest is refused. A code never changes its meaning. A new code comes only with a new field.

## Format 1

Canonical JSON (canon.md) of at most `MAX_MANIFEST` bytes. Every string in it is ASCII from 0x20 to 0x7E and needs no escape, so a string with a quote, a backslash or a control makes the rule of its field fail. An unknown field is refused. There is no tier, no package kind and no Unicode in format 1.

The example is canonical, with its hashes cut short. The golden files hold whole ones.

```json
{"cache_key":"sha256:9b1f...","deps":[{"manifest":"sha256:77c0...","name":"acme/algebra","version":"2.1.0"}],"description":"Plane geometry with proofs","files":[{"hash":"sha256:41aa...","role":"proof","size":48211004},{"hash":"sha256:c3d2...","role":"source","size":91204}],"format":1,"license":"Apache-2.0","name":"acme/geometry","toolchain":"sha256:e07b...","version":"1.4.0"}
```

The fields, in bytewise key order, which is the order of the checks:

| Field | Rule |
| --- | --- |
| `cache_key` | A hash, and equal to the key derived below |
| `deps` | An array of at most `MAX_DEPS` objects with the fields `manifest`, `name` and `version`. `manifest` is a hash, the exact manifest hash of the dependency. `name` and `version` obey the rules of those fields. Ascending by the bytes of the whole `name` text, slash included, so `acme-b/x` sorts before `acme/x`, each name once. A manifest never names itself |
| `description` | A string of 1 to `MAX_DESCRIPTION` bytes |
| `files` | An array of 1 to 3 objects with the fields `hash`, `role` and `size`. `hash` is a hash. `role` is `output`, `proof` or `source`. `size` is a whole number from 1 to `MAX_FILE`. Ascending by role bytewise, each role once. `source` is required |
| `format` | The number 1 |
| `keywords` | Optional, and absent means none. An array of 1 to `MAX_KEYWORDS` strings, each 1 to `MAX_KEYWORD` bytes of `a-z`, `0-9`, `-` and `_` that starts with a letter, none twice. The order is the author's. An empty array is refused, so none has one spelling. Not part of the cache key |
| `license` | 1 to `MAX_LICENCE_IDS` identifiers, each a line of `licences.txt` compared byte for byte, so in the exact case of the SPDX list. Joined all by ` OR ` or all by ` AND `, with a single space each side. No brackets, no `WITH`. At most `MAX_LICENCE` bytes. The same identifier twice is allowed |
| `name` | `owner/name`, cut at the last slash, by the rules of Names below |
| `toolchain` | A hash: the toolchain archive the build used. For the compiler's own package, the hash of its `antt` binary |
| `version` | `MAJOR.MINOR.PATCH`, each without a leading zero and at most `MAX_VERSION_PART`. Optionally a hyphen and dot-separated pre-release parts of `0-9a-z`, none empty. A pre-release part may hold a hyphen. A numeric pre-release part has no leading zero and is at most `MAX_VERSION_PART`. Optionally then `+` and dot-separated build parts of `0-9A-Za-z` and hyphen, none empty. At most `MAX_VERSION` bytes |

A hash is the form of `ParseHash`.

### Licences

`licences.txt` has one identifier on each line after its first. Its first line is `SPDX License List`, a space and the version of the SPDX list it was taken from. It holds the identifiers of that list that are not deprecated, sorted bytewise. Every line, the last too, ends with one line feed, and no line is empty. A later list only adds lines, and an identifier that SPDX deprecates later stays in the file. Exceptions, `LicenseRef-` texts, `NONE` and `NOASSERTION` are not in it. The one copy is `manifest/testdata/licences.txt`, which the package embeds. Every other program and test reads that file.

`free-licences.txt` has the same layout. It holds the identifiers of `licences.txt` whose entry in `licenses.json` of the SPDX list data, of the version its first line names, has `isOsiApproved` or `isFsfLibre` true. The SPDX License List is under CC-BY-3.0.

### Names

A name is at most `MAX_FULL_NAME` bytes, in lower case, and is cut at its last slash into the owner and the package.

- The package is 1 to `MAX_NAME` bytes of `a-z`, `0-9` and hyphen. It starts with a letter and has no trailing or double hyphen.
- A short owner has no slash and no dot. It is 1 to `MAX_OWNER` bytes by the GitHub login rule: `a-z`, `0-9` and hyphen, with no leading, trailing or double hyphen. Signed data from before full names holds these.
- A full owner is a host, a slash and one or more account parts. An owner whose first part holds a dot is full.
- The host is at most `MAX_HOST` bytes: two or more labels joined by dots, each 1 to `MAX_LABEL` bytes of `a-z`, `0-9` and inner hyphens. The last label is not all digits. There is no port and no trailing dot, and other alphabets appear only as `xn--`.
- An account part is 1 to `MAX_ACCOUNT_PART` bytes of `a-z`, `0-9`, `.`, `_` and `-`. It starts and ends with `a-z` or `0-9` and never holds two dots in a row. Several parts are nested groups.
- On `github.com` there is exactly one account part, by the GitHub login rule.
- No part is a Windows device name, also not before its first dot.

`HasHost` reports whether an owner is full, and `Account` gives what is behind the host, or a short owner itself.

`ModuleName` is the Bazel module name. For a short owner it is `rtly_owner_name`. For a full one it is `rtly_` and all parts of the name joined with `_`, where a `_` inside a part becomes `__`.

The move line of the log renames packages. It is canonical JSON with `from`, `kind` (`move`), `time` and `to`:

```json
{"from":"","kind":"move","time":"2026-12-23T14:00:00Z","to":"github.com"}
```

An empty `from` is every name without a host, which becomes `to`, a slash and the name. The `move` package reads and applies it.

A Windows device name is `CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9` and `LPT1` to `LPT9`, tested on the whole part without case. `Device` is this test on one string. Archive paths test the stem before the first dot with the same list (archive.md). A part such as `com10`, `console` or `com1-x` is no device name. The superscript digits that Windows also reserves are not ASCII and so never reach this rule.

### Versions

Build metadata is kept and shown as written, and has no part in the order, as in Cargo. Two versions are the same version when `CompareVersions` gives 0, which is when they differ in build metadata at most. The hub refuses the second of them as already published. Pre-release parts take no capital, since `RC1` and `rc1` would be two versions that share one folder on a disk that ignores case.

The order is semver 2.0.0 section 11: the three numbers compared as numbers, a version with a pre-release below the same version without one, pre-release parts compared from the left, a numeric part below an alphanumeric one, numeric parts as numbers and alphanumeric parts bytewise, and the shorter list below the longer when all earlier parts are equal. `x/mod/semver` gives the same order for these texts, and `order.tsv` is made by it.

## Order of the checks

`Parse` checks in this order and returns the first failure, so two implementations give the same code for an input that breaks several rules:

1. `canon.Parse` with the cap `MAX_MANIFEST`. Its first code by byte offset decides: `TOO_LARGE` gives `MANIFEST_SIZE`, and every other canon code gives `NOT_CANONICAL`. A tool that wants to say more shows the canon code and offset beside it.
2. The top-level value is an object (`NOT_OBJECT`). Then `format`: absent gives `MISSING_FIELD`, and anything but the number 1 gives `FORMAT`.
3. Unknown fields of the top-level object, in bytewise key order. The first one gives `UNKNOWN_FIELD`. Unknown fields of an item belong to step 4.
4. Each known field except `format`, in bytewise key order: present (`MISSING_FIELD`, except `keywords`, which may be absent), then its type and its rules, which all give the field's code.
   - In `deps` and `files` the count limit comes first, then the items in order. A value that is not an array, or an item that is not an object, gives the field's code.
   - For each item, unknown fields come first (`UNKNOWN_FIELD`). Then each known field of the item in bytewise key order: present (`MISSING_FIELD`), then its rules (the field's code, `DEPS` or `FILES`). Then the item against the one before it: order and repeats, and for `deps` the manifest's own name.
   - After the last file, a missing `source` gives `FILES`.
   - A `cache_key` that is not a hash gives `CACHE_KEY` at its turn.
5. `cache_key` against the derived key, last (`CACHE_KEY`).

## Codes

One closed list, one code for each field. The code says where, and the tool's message says which rule.

| Code | Owner | Refused for |
| --- | --- | --- |
| `MANIFEST_SIZE` | `manifest` | More than `MAX_MANIFEST` bytes, which is `TOO_LARGE` of `canon.Parse` with that cap |
| `NOT_CANONICAL` | `manifest` | Any other refusal by `canon.Parse` |
| `NOT_OBJECT` | `manifest` | A top-level value that is not an object |
| `FORMAT` | `manifest` | A `format` that is not the number 1 |
| `UNKNOWN_FIELD` | `manifest` | A field, at the top or in an item, that format 1 does not have |
| `MISSING_FIELD` | `manifest` | A field, at the top or in an item, that format 1 needs |
| `CACHE_KEY` | `manifest` | A `cache_key` that is no hash or is not the derived key |
| `DEPS` | `manifest` | A rule of `deps` or of one of its items |
| `DESCRIPTION` | `manifest` | A rule of `description` |
| `FILES` | `manifest` | A rule of `files` or of one of its items |
| `KEYWORDS` | `manifest` | A rule of `keywords` |
| `LICENSE` | `manifest` | A rule of `license` |
| `NAME` | `manifest` | A rule of `name` |
| `TOOLCHAIN` | `manifest` | A `toolchain` that is no hash |
| `VERSION` | `manifest` | A rule of `version` |

The code strings are the names above, in capitals, and each is exported as the constant in the API block. An error of `ParseName`, `ParseHash` or `canon` is not a `Code`.

## Cache key, version 1

```text
rattlery-cache-v1
toolchain=sha256:e07b...
source=sha256:c3d2...
dep=acme/algebra 2.1.0 sha256:77c0...
```

The key is `Hash` of those lines, each ended by a newline, with one `dep` line for each dependency in manifest order: its name, its version and its manifest hash, each after a single space. The `source` line holds the hash of the file with role `source`.

## Skeleton

Applied to an owner name, in this order, each pass over the result of the one before: drop every hyphen, read `0` as `o`, read `1` and `i` as `l`, read `rn` as `m`, read `vv` as `w`. Passes run once and left to right, and the text a pass has written is not read again by that pass, so `vvv` is `wv` and `rnn` is `mn`. `skeleton.tsv` holds the cases where the order matters, such as `r-n`, `vvv` and `1i`. Pairs such as `cl` and `d` or `nn` and `m` are left out on purpose: they would refuse honest names, and the `impersonation` label is there for what a skeleton cannot see.

## Constants

These are the same here and in `constants.tsv`.

| Name | Value |
| --- | --- |
| `MAX_MANIFEST` | 65536 |
| `MAX_DEPS` | 256 |
| `MAX_DESCRIPTION` | 200 |
| `MAX_KEYWORDS` | 5 |
| `MAX_KEYWORD` | 20 |
| `MAX_FILE` | 4294967296 |
| `MAX_LICENCE_IDS` | 4 |
| `MAX_LICENCE` | 128 |
| `MAX_OWNER` | 39 |
| `MAX_NAME` | 64 |
| `MAX_VERSION` | 64 |
| `MAX_VERSION_PART` | 2147483647 |
| `MAX_FULL_NAME` | 200 |
| `MAX_HOST` | 100 |
| `MAX_LABEL` | 63 |
| `MAX_ACCOUNT_PART` | 64 |

## Golden files

All are in `testdata/manifest/`. Each `.tsv` starts with a `# source:` line that names where the cases come from and a `# columns:` line, then one case a line with tab-separated columns. Every other file is read byte for byte, and a manifest has no final newline.

| File | Holds |
| --- | --- |
| `valid/*.json`, `valid.tsv` | Manifests `Parse` accepts, whole hashes, each with a note. `Encode` of what `Parse` reads from each gives the same bytes. The header of `valid.tsv` says how each hash and key is made |
| `refuse/*.json`, `refuse.tsv` | Inputs `Parse` refuses. Columns: file without `.json`, the code, every other code the input would give if the checks before it passed (`-` for none, commas between several), a note |
| `order.tsv` | Two versions and `CompareVersions` of them: -1, 0 or 1 |
| `cachekey.tsv` | Toolchain hash, source hash, the dependencies as `name version manifest-hash` joined by commas (`-` for none), the key. Checked on the key text, not through `CacheKey` |
| `validate.tsv` | A manifest built in code from a `valid/` file or the zero value, with edits to its fields, the key and the code `CacheKey` gives, and the code `Validate` gives (`-` for none). The vectors test checks its shape only |
| `names.tsv` | A text, `ok` or `refuse`, then the owner and the name (`-` when refused), a note |
| `skeleton.tsv` | An owner and its skeleton |
| `licence.tsv` | A `license` text, `ok` or `refuse`, a note. Checked through `Parse` of `valid/minimal.json` with the field replaced |
| `version.tsv` | A version text, `ok` or `refuse`, a note. Checked the same way |
| `hash.tsv` | `hash` lines: the input in hex (`-` for empty), the text `Hash` gives, a note. `parse` lines: a text, `ok` or `refuse` by `ParseHash`, a note |
| `constants.tsv` | The constants above |

`refuse.tsv` holds one input for each code, and at least one input that breaks two rules for each neighbouring pair of this chain, with the later rule in the third column: the size cap, canon, `FORMAT`, `UNKNOWN_FIELD`, the `cache_key` shape, `deps`, `description`, `files`, `keywords`, `license`, `name`, `toolchain`, `version`, and the derived `cache_key`. `NOT_OBJECT` has no pair, since an input that is no object has no fields to break.
