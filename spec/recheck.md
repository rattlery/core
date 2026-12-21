# recheck

| Item | Value |
| --- | --- |
| Owner | `core/recheck` |
| Imports | `canon`, `manifest`, `archive`, `claims`, the standard library |
| Golden files | `core/testdata/recheck/` |
| Used by | the checker that re-proves new versions, and anyone who reproduces its verdict |

A re-check verdict must be reproducible on any machine from public code. This file is the contract. It leaves out the queue, the network, the cache, the signing key and the sandbox.

## API

```go
package recheck

type Property struct{ Name string; Proved bool }
type Verdict struct { Kind, Name, Version, SHA256, CompilerHash, ToolchainHash, Time string; Properties []Property; Method int }

func (v *Verdict) Encode() ([]byte, error)
func ParseVerdict(line []byte) (Verdict, error)
func Unpack(data []byte, hash, dir string) error
func ParseReport(raw []byte) ([]Status, error)
func Judge(claimed []claims.Property, statuses []Status) []Property
func Compare(claimed []claims.Property, checked []Property) (Outcome, error)
func Check(claimed []claims.Property, statuses []Status) (Outcome, []Property, error)
func AllProved(props []Property) bool
```

- A verdict line is the canonical JSON of the object with the members `kind`, `name`, `version`, `sha256`, `compiler_hash`, `toolchain_hash`, `time`, `method` and `properties`. Each property has `name` and `proved`. `kind` is `recheck`. The three hashes parse with `manifest.ParseHash`.
- `ParseVerdict` takes only a line that `Encode` gives back byte for byte. It refuses unknown members, a second value, another kind and a bad hash.
- `Unpack` runs `archive.Extract` into `dir`, which must not exist and whose parent must. It then refuses an archive that ships `MODULE.bazel`, `WORKSPACE`, `WORKSPACE.bazel`, `REPO.bazel` or a `*.bazelrc` at the top, which only the checker writes.
- `ParseReport` reads the `declarations` of an antt report. A `Runner` is how a caller runs antt on a folder.
- `Judge` gives one property for each claimed one, proved when its declaration has the status `admitted` or `accepted`.
- `Compare` is an error when the checked names are not the claimed names. It is `differs` when a property claimed as `proved` was not proved, and `match` otherwise.
