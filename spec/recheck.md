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

const (
    KindVerdict = "recheck"
    Method      = 2
    MaxLine     = 5242880
    TimeLayout  = "2006-01-02T15:04:05Z"
    MaxClaims   = 10000
    MaxName     = 200
    MaxDepth    = 64
)

type Property struct{ Name string; Proved bool }
type Verdict struct { Kind, Name, Version, SHA256, CompilerHash, ToolchainHash, Time string; Properties []Property; Method int }
type Status struct{ Name, Status, Says, Scope, Covers, Statement string } // the last four are not on the wire
type Outcome string // "match" or "differs"

type Runner interface { Run(ctx context.Context, dir string) ([]Status, error) }

const BazelProgram = "bazel"

func Command(pkg string) []string
func Env(home string) []string
func UsesBazel(pkg string) bool
func BazelModule(rattle string) []byte
func BazelRC(repositoryCache string) []byte
func BazelCommand(outputRoot, verb string, args ...string) []string
func BazelVerb(plan *claims.Plan) string
func BazelTargets(plan *claims.Plan) []string
func StandardTargets(plan *claims.Plan) []string
func StandardRefused(exit int, stderr string) bool
func BazelRefused(exit int, stderr string) bool
func BazelStatuses(plan *claims.Plan) []Status
const (
    Program   = "antt"
    MaxReport = 16 << 20
)

func (v *Verdict) Encode() ([]byte, error)
func ParseVerdict(line []byte) (Verdict, error)
func Unpack(data []byte, hash, dir string) error
func UnpackFrom(src io.ReaderAt, size int64, hash, dir string) error
func ParseReport(raw []byte) ([]Status, error)
func Duplicates(claimed []claims.Property) []string
func Judge(claimed []claims.Property, statuses []Status) ([]Property, []string, error)
func InDoubt(claimed []claims.Property, statuses []Status) ([]string, error)
func Stated(claimed []claims.Property, statuses []Status) ([]claims.Property, error)
func Differing(claimed []claims.Property, checked []Property) ([]string, error)
func Compare(claimed []claims.Property, checked []Property) (Outcome, error)
func Check(claimed []claims.Property, statuses []Status) (Outcome, []Property, error)
func AllProved(props []Property) bool
```

## Verdict

- A verdict line is the canonical JSON (`spec/canon.md`) of one object with the members `kind`, `name`, `version`, `sha256`, `compiler_hash`, `toolchain_hash`, `time`, `method` and `properties`, and no others. `method` is a non-negative integer. `Method` is the one checkers use today and the lowest that counts towards a tier. It goes up when the way packages are checked changes so much that older verdicts no longer count. A verdict with a lower method still parses, so the reader has to compare it. `properties` is an array of objects with the members `name` and `proved` (a boolean), in the order of the array. An empty array is allowed.
- A line is at most `MaxLine` bytes, which is canon's input limit. `Encode` and `ParseVerdict` use the same limit and refuse a longer line. The limit always holds a verdict that is well formed: a verdict has at most `MaxClaims` properties of at most `MaxName` bytes each, and no name byte spells as more than 2 bytes, since only `"` and `\` escape and control characters are refused. So the properties take at most 10000 x (200 x 2 + 28) = 4280000 bytes, and the other members take under 1000 bytes, which is below 5242880.
- A verdict is well formed when all of these hold, and `Encode` and `ParseVerdict` refuse any other:
  - `kind` is `recheck`.
  - `name` is an owner and a name that `manifest.ParseName` accepts, and `version` is accepted by `manifest.ValidVersion`.
  - `sha256`, `compiler_hash` and `toolchain_hash` parse with `manifest.ParseHash`.
  - `time` is exactly `YYYY-MM-DDTHH:MM:SSZ`: four digits of year from 1970 to 9999, then month, day, hour, minute and second as two digits each, a real calendar date, seconds 00 to 59, and the letter `Z`. Nothing else is accepted, so `2026-02-30T03:04:05Z`, `0000-01-01T00:00:00Z` and `1969-12-31T23:59:59Z` are refused.
  - There are at most `MaxClaims` properties. Every property name is a valid name (below). A name may appear more than once.
- `ParseVerdict` accepts a line only when it is well formed and `Encode` gives the same bytes back. It refuses an unknown member, a second value, and any other spelling of the same value.

## Claims and the outcome

- `Judge`, `Compare` and `Check` refuse the claims with `ErrNoClaims` when there are none, `ErrClaim` when a claim has an empty name or a status other than `proved`, `assumed` or `failed` (matched exactly, case included). Two claims may share a name. That is accepted and discouraged: `Duplicates` gives each such name once, in claim order, and `Judge` returns the same list as a warning to show. A version that claims no property is never re-checked. More than `MaxClaims` claims is `ErrClaim`.
- `claims.Convert` claims a long name instead of refusing it. `claims.Name` leaves a name of up to `MaxName` bytes as it is.
- A longer name is cut on a character boundary, to `MaxName` bytes at most. It ends in `...#` and 16 hex digits of the SHA-256 of the whole name, which keeps long names apart.
- A valid property name is non-empty, at most `MaxName` bytes, valid UTF-8, and holds no control character: none of U+0000 to U+001F and U+007F. A name that breaks this is `ErrClaim` for a claim and refuses the verdict.
- `Judge` reads each status name through `claims.Name`. A claim of a long declaration still finds it.
- `Judge` refuses a status list that holds a name twice (`ErrDuplicate`), where a property that has a `covers` and is not proved does not count. It gives one property per claim, in claim order, and the names that several claims share. A claim is met, and so `proved`, when the declaration of its name has the status `admitted` or `accepted` and every `says`, `scope`, `covers` and `statement` that the claim gives equals that declaration's. Two scopes that differ only in the part `assumes foreign code` (`claims.WithoutForeign`) are equal, whichever side has it, so that part alone never makes a claim `differs`. An antt report gives none of the four, so a claim that holds one is not proved there. A claim that no declaration of its name meets is matched by what it covers, since a name can gain a library or module in front (`sha1::memory safe, no undefined behaviour`). It is met when exactly one declaration has a name ending in `::` and the claim's name, the same `covers` and `scope`, and the claim's `says` and `statement` where it gives them, and that one is proved. When none fits so, the declaration's own name (Properties, below) may equal the claim's name instead, under the same rules. A claim with no `covers`, or that two declarations fit, is not met. A declaration that no claim names is ignored.
- A claim that gives no `statement` may fit two properties, such as `f.2` for the second clause of `f` and for the second `f`.
- It is in doubt when the property it would be met by is proved and another that it fits is not. A claim in doubt is not proved.
- A property fits when its name, that name without the module in front or its own name is the claim's. It also has the `says`, `scope` and `covers` that the claim gives.
- Where all that fit are proved, or the claim gives its `statement`, there is no doubt.
- `InDoubt` takes and refuses what `Judge` does. For each claim, in claim order, it gives the reason for the doubt or an empty text.
- The reason names both properties and asks for the statement.
- `Stated` takes and refuses what `Judge` does, and gives the claims to show. It never changes a verdict.
- A claim that `Judge` finds proved comes back with the `says`, `scope`, `covers` and `statement` of its declaration. So one that left them out reads no wider than its proof. Every other claim comes back unchanged.
- A proved property of a whole library also gets `Plan.Uncovered` at the end of its `scope`, after a semicolon and a space. That may take the `scope` over 200 bytes.
- Claims that share a name are each judged by the same rule, as if the others were not there. A claim never passes because another claim of its name did. Claims equal in every field get the same result.
- `Compare` refuses a checked list that does not hold each name as many times as the claims do (`ErrVerdict`). The claims of a name pair with its checked properties in order. It is `differs` when the checked property of a claim with the status `proved` is not proved, and `match` otherwise. Beside a claim with the status `proved`, a claim with the status `assumed` or `failed` that the check reproduces as not proved stays `match`. When no claim has the status `proved`, as for a source that no build has proved, it is `differs` when any claim is not proved in the checked list, so `match` then means every property was proved but those whose `scope` starts with the mark `left unproved by the source`. Those stay not proved.
- The mark is a hub's own finding, so a publisher's own mark is not trusted. A hub takes every mark off with `claims.DropOpen` before it compares, whoever wrote it.
- A hub sets the mark with `claims.MarkOpen` on each claim that its own read of the source matches and finds left unproved.
- It sets no mark when it could not read the source, or when a claim has the status `proved`. It also sets none when the list leaves out a property that the source has as `proved`.
- `Differing` takes the same arguments and refuses them with the same errors as `Compare`. It gives the names of the claims that make `Compare` differ, each once and in claim order, and an empty list when there are none. `Compare` is `differs` exactly when this list is not empty. The `differs` count of a re-check log entry is the length of this list.
- `Check` is `Judge` then `Compare`. `AllProved` is true when the list is non-empty and every property is proved. Only `AllProved` of the checked properties decides the tier, never the outcome.

## Unpack

`Unpack` extracts the archive into `dir`, which must not exist (`ErrExists`) and whose parent must exist, by the rules of `spec/archive.md` (`archive.Extract`, checked against `hash`). `dir` is cleaned first, so a trailing separator is harmless. After extraction it removes every file of the root named, in any ASCII case, `MODULE.bazel`, `MODULE.bazel.lock`, `WORKSPACE`, `WORKSPACE.bazel` or `REPO.bazel`, or ending in `.bazelrc`, since only the checker writes these and an ordinary Bazel project has its own. A folder with such a name stays, since Bazel does not read it. A folder named `.bazelrc`, or whose name starts with `MODULE.bazel`, is removed too, since the checker writes a file there.

Whatever the archive holds as `MODULE.bazel.authored`, in any ASCII case, is removed. A file `MODULE.bazel` of the root is then written back under that name, so that the names under Repository names can still be read and the root still counts as a module's.

It is all or nothing: a refusal writes nothing, and a folder that appears at `dir` meanwhile is never replaced, because `archive.Extract` publishes the folder with its own no-replace rename.

`UnpackFrom` does the same with the first `size` bytes of `src`, such as a file, without holding the archive in memory. It reads them twice.

## Invocation

`Command(pkg)` is the one place that names the command which produces the report. It returns the argument vector `antt report <pkg> --no-cache`: the program `antt` (`Program`, found through `PATH`), then `report`, then `pkg` as one argument exactly as given, then `--no-cache`. Nothing goes through a shell and no other argument is added. Anyone who re-checks runs this and nothing else.

- Layout: `Unpack` extracts the archive into a folder named `pkg` inside a work directory. The command runs with the work directory as its working directory and gets `pkg` as a relative path, so `Command("pkg")` is the argv.
- Environment: `Env(home)` is exactly `PATH=/usr/local/bin:/usr/bin:/bin`, `HOME=<home>` and `LANG=C`, and nothing else is inherited. `home` is a private, writable cache folder.
- Limits: at least 1800 seconds of CPU time, 1024 open files, 256 processes and 1 GiB for each file written, and no core dumps. A re-checker may allow more, never less, since a heavy package would then fail for no reason.
- Output: standard output is the report and nothing else, at most `MaxReport` (16777216) bytes. `ParseReport` refuses a longer input with `ErrReport`. Standard error is a log and is never parsed.
- Exit status: antt reports failed properties and may exit non-zero, so the status alone decides nothing. A report was produced when standard output is non-empty and `ParseReport` accepts it, whatever the exit status. The check failed, and no verdict is made, when standard output is empty, when the process is killed by a signal or by the time limit, when it cannot start, or when standard output is not a valid report.

## Bazel

A package is proved by Bazel when `UsesBazel(pkg)` is true: the unpacked folder has no `antt-project.json`, or its own BUILD file has a `rattle_library`. A second program reproduces the verdict with these steps, and runs nothing else.

1. `claims.Library` takes the library from the first claim named "memory safe, no undefined behaviour", alone or as `<library>::memory safe, no undefined behaviour`: its `covers`.
2. `claims.Locate(pkg, library)` finds the one folder whose BUILD file has that `rattle_library`, and plans its build. `pkg` is the workspace root, so labels start there.
3. At that root, write `BazelModule(rattle)` as `MODULE.bazel` and `BazelRC(cache)` as `.bazelrc`, where `rattle` is the folder of the pinned Rattle, `MODULE.bazel` also names `rules_cc` 0.2.18, `rules_python` 1.7.0 and `rules_shell` 0.8.0, and `cache` is a repository cache folder.
4. In that root, run `BazelCommand(out, BazelVerb(&plan), BazelTargets(&plan)...)`, with a `HOME` outside the root and `out` as a private output folder. `BazelVerb` gives `build` for a plan without tests, where `bazel test` would fail, and `test` otherwise. A checker may give `build` for a plan with tests too, which builds them and runs none.
5. When it exits with status 0, `BazelStatuses(&plan)` is the result. It gives the properties the plan has as `proved` the status `accepted`. The others keep theirs. They are never proved and can only put a claim in doubt. When `BazelRefused(status, stderr)` is true, Rattle refused a proof: the result is an empty status list, so no claim is proved. Any other end makes no verdict.

`BazelRefused` needs all of: exit status 1, a Bazel line `ERROR: ...: Checking the contracts|theorem of //... failed: (Exit 1)`, and a Rattle line `error: \`name\` has goals that proofs/ doesn't answer` or `... that its tactic doesn't prove`. Every other failure, a hand proof that antt rejects included, could also be a limit or a fault of the machine, so it makes no verdict.

`compiler_hash` is the SHA-256 of the `build/rattle` binary under `rattle`.

`Locate` refuses with `claims.ErrRefused`, so the package gets no verdict, whenever a build could pass without the real Rattle rules proving the library:

- No folder has a `rattle_library` with that name, or the one to claim cannot be told or read. Of several, the one in the shallowest folder is claimed. A tie at that depth claims none, and so does a shallowest one that cannot be read: a deeper one never stands in for it.
- A BUILD file of the library, or of a library it depends on, holds anything but the statements under BUILD files below.
- A library sets any argument but these. `name`, `deps`, `visibility`, `test_deps`, `crate_edition`, `const_eval`, `proved`, `unproved`, `unproved_tests`, `axioms`, `sliced`, `proof_megabytes`, `threads` and `fuel`. `large` and `testonly` as `True` or `False`. `crate_env` as a dictionary of strings. `tags` without `local`, `no-sandbox` and any tag that starts with `requires-` or `supports-`. `cc_deps` as an empty list. `srcs` as a `glob`, or as files of the folder that end in `.rt`, `.rs` or `.antt` or sit under `src/`, `specs/`, `lemmas/` or `proofs/`. `specs` and `proofs` as the usual `glob`, or as a plain list as below, `root` as exactly `src/lib.rt` or `src/lib.rs` when that file is there, `uses_core = True`, `logic = "@rattle//compiler:front_logic"`, and `needs_type_depth` as a number of at most 128, the default `max_type_depth`. That logic is the pinned Rattle's own lemma libraries, checked with no hole and no axiom, so it adds nothing a proof has to trust. Rattle's own standard libraries, which `Standard` plans, may set fewer.
- A plain list in `specs` or `proofs` is anything but every `.antt` file in the folders of that setting and below them, each written once as its path from the library's folder, in any order. The folders are `specs` and `lemmas` for `specs`, and `proofs` for `proofs`. A list with a `glob` in it, or a `glob` with an `exclude`, is no plain list and is not taken.
- One of those libraries that does not set `proved = False` has a non-empty `axioms`, or a dependency that is not itself claimed has a non-empty `unproved` or `unproved_tests`. `Locate` claims one library and `Package` claims all of them.
- The library `Locate` plans sets `proved = False`, or one that is proved depends on one that does. Only `Package` takes such a library, beside a proved one.
- A test of the library sets any argument but `name`, `crate`, `size`, `timeout`, `large`, `flaky`, `testonly`, `tags` and an empty `cc_deps`, with the limits above, `const_eval` as `True` or `False`, `proved = False`, or one that says its library's setting again: `proved = True` when the library does not set `proved = False`, `logic` with the same value, `crate_env` with the same entries, and `axioms` with the same list when the library sets `proved = False`. A test that sets `proved = False` takes nothing from the claims, since the library is built and proved as a target of its own.
- A `lib.rt` or `lib.rs` below `src/` in a folder of its own declares a module in a file of its own.
- A dependency is neither under `@rattle//`, nor a `rattle_library` in the archive, nor a label `@rtly_<owner>_<name>//...` of a package that `rattlery.json` at the root lists in `deps`. A label `@<repo>//...` or `@<repo>` of such a package is one too, by Repository names.
- A BUILD file sits under one of their `src/`, `specs/`, `lemmas/` or `proofs/` folders, which would take files out of the proof.
- The archive has a symlink, a `PROJECT.scl`, or a root `.bazelversion`, `.bazeliskrc`, `.bazelignore`, `tools/bazel` or `tools/build_rules/prelude_bazel`.

The tests of a library are the `rattle_test` targets of its folder whose `crate` is the library. A checker builds them and may skip running them. A test result is never part of a verdict. A test whose `crate` names the library in so many words, such as `":csv"`, and that sets what could change the proofs, leaves the library unclaimed. When only an alias, brackets, an escape or `@//` lead to the library, such a test is left out of the tests with a warning.

### BUILD files

A BUILD file may hold:

- `load`. The names `rattle_library`, `rattle_test`, `rattle_binary`, `glob`, `select`, `package` and `Label` are taken from `@rattle//bazel:rules.bzl` under their own names, or not loaded.
- Variables set to strings, numbers, booleans, lists, dictionaries and tuples, joined with `+`, or for numbers `-`, `*` and `<<`. `glob`, `select` and `Label`.
- `package()` with `default_visibility`, `default_testonly`, `default_deprecation`, `default_applicable_licenses` and `default_package_metadata`.
- `rattle_library`, `rattle_test` and `rattle_binary` with keyword arguments.
- `[rattle_binary(...) for x in <list of strings>]` or `[rattle_test(...) for x in <list of strings>]` as a whole statement, with one loop and no condition. It is read as those calls written out. Any other comprehension leaves every library of the file unclaimed.
- `alias`, `config_setting`, `exports_files`, `filegroup`, `genrule`, `licenses`, `package_group`, `test_suite`, and the `cc_`, `py_` and `sh_` rules.

`crate_env` is only what `env!` and `option_env!` find in the crate: the Rattle rules pass it to the compiler as `--env <crate>/<name>=<value>` and never as the environment of the process. So no name in it can change the compiler, the logic or the machine, and any name is taken. It is part of the archive, so a re-check proves the same code. A test need not set it, since the library is built as a target of its own.

A carriage return that no line feed follows, anywhere in the file, and a `load` with more after it leave every library of the file unclaimed. So does a `name`, `out` or `outs` of a target that is a `glob`, or that holds a backslash once it is read.

In a string that is neither raw nor triple-quoted, a backslash before a quote, a backslash, a line break or the octal code of a printable ASCII character is read as Bazel reads it. A string with any other escape cannot be read.

`BazelModule` names three modules beside `rattle`. A `load` may take these public rules of theirs, each under its own name:

- `cc_binary`, `cc_import`, `cc_library` and `cc_test`, each from `@rules_cc//cc:<rule>.bzl` or `@rules_cc//cc:defs.bzl`.
- `py_binary`, `py_library` and `py_test`, each from `@rules_python//python:<rule>.bzl` or `@rules_python//python:defs.bzl`.
- `sh_binary`, `sh_library` and `sh_test`, each from `@rules_shell//shell:<rule>.bzl`.

Those targets are only neighbours of a library. A re-check builds the library and its `rattle_test` targets. A library takes no `cc_deps` and depends only on libraries. So no claim is ever proved by such a rule.

Any other `load` from outside `@rattle`, `@bazel_tools` and the workspace leaves every library of that file unclaimed. The checker's workspace does not name that repository, so Bazel could not load the file. The warning says to move the targets that need it to a BUILD file in another folder.

An output is read without what precedes its `:`, and no `name`, `out` or `outs` may be that of a file in the archive.

No target may make a file that ends in `.rt`, `.rs` or `.antt`, or sits under `src/`, `specs/`, `lemmas/` or `proofs/`. Anything else, such as a macro, another function or a string that does not end, leaves every library of that file unclaimed, since what the file declares cannot be told.

`SourceProperties` counts only what the source alone shows to be compiled: files under `src/` that `mod` declarations reach from the file `root` names, or without it from the one of `lib.rt` and `lib.rs` that is there, without comments, the byte order mark and the `#!` line of a `.rs` file that the compiler drops (`#![` opens an attribute and is kept), `#[cfg]` items (a `cfg_attr` under a `feature` is never applied, since no library may set one), `#[path]` modules or macro arguments. A `#![cfg]` leaves out the module it is in, or the file. A lemma file in a `ForTests` module is not read, since the build of a library leaves it out. Anything else is not declared, so a claim about it is not proved.

Source is split into the tokens that Rattle's own lexers give:

- In Rust, comments nest, and strings, raw strings, byte strings, characters and lifetimes are told apart. The brackets of a macro or an attribute match whatever their kind, and a function body ends by its braces.
- A clause, a `ghost` block, the arguments of `prove!` and a lemma file hold AnTT and are read by its rules. In an attribute they count only where Rust and AnTT end them at one place, and what is in an attribute declares nothing.
- In AnTT, `--` starts a comment only where a word cannot go on, and `{- -}` nests. A brace in a comment, a string, a byte literal or a name in `« »` closes nothing.
- The statement of a clause is the whole clause as written, comments included.
- The statement of a lemma leaves its comments out, and its lines are joined by a space. It goes on over lines further to the right, and over a line that starts with a closing bracket.
- The parameters of a lemma file's `module` line, or of its `mod <name> (..) where` line, stand on a line of their own before every statement of the file. It may go on over several lines.
- Such a line is left out when it only has levels, or when what it holds stands further to the right below it.
- The name of a lemma goes on to the next space, bracket or one of `. ; , @ "`, so `a:b` is one name. A `pub` line is claimed only when a colon that stands alone follows on it.
- Every `requires { .. }`, `requires* { .. }` and `ghost <name>: { .. }` of a function stands before each of its `ensures`, in the order of the source, wherever it was written. `ensures*` is not claimed.
- A statement of more than 2000 bytes is cut, and its `scope` says `the statement is longer and is cut here`.
- A function of a trait, with a body or without, has the `scope` `for every implementation of the trait`. One without a body in an `extern` block is `assumed`, with the `scope` `assumed of foreign code`.

The bound of a level, `where l >= m + 1`, takes names, numbers, sums, `max(..)` and blocks. A name in it, or after `logic`, starts no clause whatever its spelling. The reading of a file stops at any other bound.

A word such as `spec` can be a name or start a clause. Where the braces after it end at one place under both readings, the reading does not matter. Where they do not, nothing in the function around them is claimed. The reading of a file stops at brackets nested more than 1000 deep and at text that does not end. What stands before keeps its claims. Each is a warning and never a refusal.

The `says` of `#[total]` and `#[never_panics]` names what the function requires, as in `Never panics and always ends, when b ≢ 0`. Several are joined by `and`, and a `ghost` value reads `n: ℕ`. Where that passes 200 bytes it ends with `when all that it requires holds`. The `statement` holds the mark and, below it, each of these clauses as written.

`#![total]` and `#![never_panics]` are claimed only from the root file, outside every inline module. Their `scope` starts with `except` and says what the mark does not hold for, with the number of each, in this order. The word `functions` is left out where the part before has it.

- for `#![total]`: `functions marked partial`, `types marked partial` and `functions with total_if or panics_only_if`
- for `#![never_panics]`: `functions with panics_only_if`
- `functions with a separate spec`: a `spec` replaces the mark, unless it is `λ run. limited_to (..) this-clauses run`, which only adds a limit
- `functions that macros write`, when a macro holds one of those words
- `code that is not read`, when the source alone cannot show all of the library

Code is not read when a module is under a `cfg` or a `path`, or `partial` stands in a `cfg_attr`. The same holds when a macro contains `mod`, when a `macro_use` stands on anything but a module, when a `macro_rules` of the library may put a call of a macro together from its fragments, or when an item comes from a macro or a derive that the library does not define. The derives and macros of the standard library are known and do not count, unless a `use` renames `include` or another macro onto one of their names, or a glob from another crate may give a name that no prelude has. Every further name that a `use` gives to such a name, or to one from another crate, counts too. A macro behind a path from `crate`, `self` or `super` is the library's only when the library declares each module on the way.

Test functions and `#[cfg(test)]` items do not count. Without any of these the mark has no such `scope`.

Where functions have a `requires` or a `ghost` value, the mark holds only under it. The `scope` then goes on with `only under what they require for 2 functions`, or names `functions that macros write`.

A mark on a generic function takes the same of the methods of its type bounds as given. Its `scope` says `only where the methods of type bounds do the same`. The bound can stand in the function's generics, in its `where`, in an argument as `impl`, or on the `impl` or `trait` around the function. Bounds on lifetimes and constants do not count, and neither do lifetimes, `Sized`, `Send`, `Sync` and `Unpin` as bounds. A marked body that a trait gives has `only where the methods of the trait and its supertraits do the same`.

The crate's mark has the first of these when it covers a generic function with such a bound or a body that a trait gives. It also has it for a derive on a type with type parameters, and for a macro that may write a type bound.

Of an `async fn`, `#[total]` and `#![total]` prove only that each poll ends. Their `scope` then says `an async fn ends each poll, but may never be ready`.

Every claim of an `asm fn` names its processor in the `scope`, as in `only on x86-64-v3 processors`. A name that is not made of up to 64 letters, digits and `_`, `.`, `+` or `-` reads `only on the processor that it names`.

Each part of a `scope` from another rule follows after a semicolon and a space.

A module in `unproved`, written with `-` between its parts, leaves out its file and every module below it, so their properties are `assumed`. One with no file of its own marks the whole file that holds it, whether or not modules below it have files.

A module in `unproved_tests` marks only the properties of `#[test]` functions, in the same way. Rattle's `rattle_library` adds these names to the `unproved` of `NAME.tests` alone, so the library's build proves all that it ships, whatever they say. Only that build of the tests has the `#[test]` functions. A name of `unproved_tests` has a file of its own also when only the tests compile that file, and then marks no other file. Such a name is at most 200 bytes, and a longer one is refused.

A library with a non-empty `unproved` is not proved memory safe as a whole, so its memory safety and every `#![total]` or `#![never_panics]` mark are `assumed` too. `unproved_tests` only leaves out modules of the test build and does not do this.

`unproved_modules` holds the names of `unproved` alone, never those of `unproved_tests`. Claims that an older client signed may name both. They stay accepted, since a list may name more than the source does.

A property's name is that of its function or lemma, with the clause name or number, or the mark. Properties that repeat in every field are listed once.

When two would still share a name, each of them puts its module and `::` before it (`demo::hex::encode.size`), cut to 200 bytes like every name. The other names stay as they are. A name still taken after that gets `.2`, `.3` and so on, in claim order, skipping a name in use, and is cut so that the whole stays within 200 bytes.

A cut name may no longer end in the name that its library alone gives it. `Plan.OwnName` keeps that name when the module and the name together are over 200 bytes. `BazelStatuses` hands it to `Judge`.

There is no such name when `covers` was cut, since two functions may then share it. There is none either when it could mean another property of the library with the same `covers`, proved or not. A claim that only such a name could meet is not proved.

Several functions of one library can give a property that is the same in every field, as methods of two types do. It is then listed once more for each further function. The mark of the crate and a lemma are never listed again.

These repeats come after all other properties, so no other name moves. They keep the order of the libraries and of the source. Each takes the name of the property it repeats, with `.2` or the next number that is free. None of them is listed in three cases:

- another property is `assumed`
- there would be over 10000 properties
- the array `properties` would be over 4194304 bytes as the claims write it, with the final names

Claims read from a source that no build has proved give every property, memory safety included, the status `assumed`. They do not say which of them the source itself leaves unproved. A hub adds that as the mark `left unproved by the source` at the start of the `scope`, followed by a semicolon, a space and the other scope if there is one.

### Several libraries

`claims.Package(root)` plans every `rattle_library` of the workspace, each as `Locate` does, and joins their properties in the order of the library names. Libraries in a folder below the root that has its own `MODULE.bazel` are never claimed, and those under a folder named `example`, `examples`, `test`, `tests`, `testdata`, `research`, `notes` or `bench` only when there is no other. Each of these that sets `proved = False` gets a warning. One that a claimed library depends on is still checked and proved as a dependency. `Locate` looks among the same libraries. A name that two of them share gets the module before it, so each memory safety claim reads `<library>::memory safe, no undefined behaviour`. With one library the claims are the same as `Bazel(root)` gives.

The shallowest library of a name is claimed. A BUILD file may declare a library under a name that cannot be read. Every library in the folders below it is then left unclaimed, with one warning. At the root that is every other library. Libraries in other folders keep their claims, since two folders may hold the same name and each target is proved at its own label.

A name is read from a string, from strings joined with `+`, and in a plain call from a variable that no other statement changes. It cannot be read from any other expression, or from `rattle_library` or `alias` under another name or passed around. A macro that may declare a library hides its name whatever `name` it is given. That is a macro of:

- a `.bzl` file that holds the word `rattle_library`, `alias`, `getattr` or `CrateInfo`, or a `load` that cannot be read
- a `.bzl` file that is missing or sits in a nested module
- another repository, except `@rules_cc`, `@rules_python`, `@rules_shell`, `@bazel_skylib`, `@platforms`, `@bazel_tools` and `@rattle//bazel:rules.bzl`
- a `.bzl` file that loads one of these

An `alias` nearer to the root than a library, with its name and another `actual`, leaves it unclaimed too. BUILD files in the sample folders block nothing outside them.

A library that cannot be claimed is left out and the others keep their claims. `Bundle.Warnings` says why, with the file and line: a BUILD file that cannot be read, a setting that is not taken, a dependency that cannot be planned, a name that two folders share at one depth, or a deeper copy of a name. It also names each source file that could not be read to its end, with the line. Of two libraries in one folder one is claimed, a proved one before an unproved one. A `.bzl` file that names `rattle_library` is a warning, and none that it declares is claimed. `Package` refuses the workspace only when no library is left.

A warning shows a text of the package between double quotes, as it is written. A double quote in it, curly ones included, reads `'`, a character that cannot be printed reads U+FFFD, and a long text is cut.

`Plan.Uncovered` says what a claim about the whole library leaves out. It is empty when nothing is, and otherwise reads as `does not cover "b" or any library that "c/BUILD" may declare by a macro or an unread name, as on line 3`.

- It stands on properties whose `covers` is the library's name, or that name cut to 200 bytes.
- It names each library that is left out, a deeper copy of a name, and each BUILD file that may hold one unseen. After ten it reads `or 4 more`.
- A plan of `Locate` also names the other libraries that are claimed.
- A library in a sample folder or a nested module, and one that only a `.bzl` file no BUILD file uses could declare, is not named.
- A plan of `Bazel` reads one BUILD file, so it never says anything.

`Package` first claims no library with a plain list in `specs` or `proofs`, and none that depends on one. When it would refuse the workspace, it starts again and takes such lists. Every other rule stays the same. So a workspace keeps its claims when a library with a list stands beside one that is claimed without it. `Locate` and `Bazel`, which plan one library, always take the lists.

A library's proofs take the contracts of the libraries below it as given. When one of those, directly or through others, has a non-empty `unproved`, every property of the library above has the `scope` `assumes the unproved modules of <library>, <library>`, in the order of the names, after a `scope` it already has and a semicolon and a space, cut to 200 bytes. The package then lists those modules in `unproved_modules` and the memory safety of their library as `assumed`, so `AllProved` is false for it.

A label in `deps` or `test_deps` that names an `alias` of the archive stands for the library that its `actual` leads to. Up to 8 aliases are followed one after another. An alias is not followed when its `actual` is not a plain string, or when it sets anything besides `name`, `actual`, `visibility`, `testonly`, `tags` and `deprecation`. A proved library also follows no alias to a library that sets `proved = False`, or that depends on one, so it is left unclaimed and the rest of the package is not refused.

#### Dependencies on other packages

A label of a package in `deps` is followed no further. That package's libraries are never claimed here. A library of the archive may use such a label itself or through other libraries of the archive. Every property of that library names the package in its `scope`.

The note reads `rests on <owner>/<name> <version>`. Several are in the order of the names, separated by commas. A `scope` the property already has comes first, then a semicolon and a space. The whole is cut to 200 bytes. A listed package that no library uses is not named.

#### Foreign code

A block that imports foreign functions is trusted and never proved. The memory safety of a proved library keeps its status and ends its `scope` with `assumes foreign code` when such a block is in a `.rt` or `.rs` file that its `srcs` name (without `srcs`, those under its `src`), in one of a library of the archive below it, or in a dependency. It does the same when a rule in a BUILD file of a dependency sets `cc_deps` or `rust_deps` to other than an empty list. A library of the archive that sets either is not taken. The part is never cut, so the `scope` may be over 200 bytes. `extern crate`, an exported `extern fn`, an empty block, a comment and a string import nothing, as the compiler's lexer reads them. In a macro the word `extern` is enough. No module is followed. `include!` and a `path` attribute must name one of those files by a plain literal, and a `path` attribute must stand outside every block. Any other leaves the source unchecked.

`claims.Options{Sources}` gives the unpacked folder of each dependency, and of theirs, by manifest name. In such a folder the files under `src` and those that `srcs` name are read for every Bazel package, used or not. `Plan.Unchecked` and `Bundle.Unchecked` name each source of the archive that brings in code outside `srcs`, by its path, and as `name version` each dependency that was not given, could not be read, has no BUILD file, brings in such code, has a call other than `rattle_test` that cannot be read, or has in the `srcs` of such a call an entry that may name a target. In a plain list that is one with `*`, `:` or `@`, one that begins with `/`, or one that does not end in `.rt` or `.rs` and names no file of the folder. A `glob` alone has none. A `filegroup` or `select` there is not followed. While the list has any, a `scope` without the part is not the whole answer. The list is empty when the part is there, and is not in the claims. `Standard` adds no part.

A re-check must also give Bazel each listed package as the module `rtly_<owner>_<name>`, with `repo_name` when it has one under Repository names.

#### Repository names

A package may use a dependency under the name that its own root `MODULE.bazel` states for it (`claims.RepoNames`). The file is read as text and never evaluated. A `bazel_dep` states the name `repo_name`, or its `name` without one. With `claims.Options{RepoRules: true}`, a call of `git_repository` or `http_archive`, bound by `use_repo_rule` from `@bazel_tools`, with a GitHub or GitLab address counts as a `bazel_dep` of its `name` with that address, unless a `bazel_dep` already states that name or a name for that deps entry.

- It states it for the `deps` entry at the GitHub or GitLab address that a `git_override` or `archive_override` of its module names. Without such a match, it states it for the entry whose Bazel module name or package name its `name` is, with `-` or `_`.
- The name starts with an ASCII letter, holds only ASCII letters, digits, `_`, `-` and `.`, and is at most 100 bytes.
- It is not `rattle`, `recheck`, `checker_cc`, `bazel_tools`, `bazel_skylib`, `platforms`, `rules_cc`, `rules_python`, `rules_shell` or the file's own `module` name, and does not start with `rtly_`.
- Exactly one `bazel_dep` states the name, it matches exactly one entry, and no other `bazel_dep` with another name matches that entry.
- A string in a `BUILD`, `BUILD.bazel` or `.bzl` file of the package names it as a repository, and none names the dependency's module name.

A name that breaks one of these is not used, and the module name stays the only one.

`Package`, `Locate` and `Published` take these names only with `claims.Options{StatedNames: true}`, so that an entry from before them keeps its judgement. A checker or hub writes each name on the one module that its dependency resolves to, never on two.

#### Partly proved packages

`Package` takes a library that sets `proved = False`, when at least one other claimed library is proved. Every property of such a library, memory safety and lemmas included, is `assumed` with the `scope` `not proved: <library> sets proved = False`, and `unproved_modules` holds `<library>::*`. So its claims never count as proved, `AllProved` is false for the package and it never reaches the re-checked tier. A dependency of such a library may set `proved = False` too. A proved library may not depend on one, since Rattle cannot build that. A package whose libraries all set `proved = False` is refused.

`claims.Library` passes over a memory safety claim whose `scope` starts with `not proved:`.

With several libraries, `unproved_modules` are written `<library>::<module>`. Each plan of `Package` holds its own library's properties under their joined names.

To re-check such a package, plan it with `Package` in place of steps 1 and 2, write the files of step 3 once, and run steps 4 and 5 for each plan, a library after those it depends on and with the same `out`. The statuses of all plans, joined, are the result. A refused proof gives an empty list for that library alone. Any other failure makes no verdict for the package.

### Reproducing a verdict

1. Read the version from `https://api.rattlery.dev/v0/packages/{owner}/{name}/{version}`, which holds the claims, and its verdict from the same address with `/recheck` added. Fetch the archive from `https://api.rattlery.dev/v0/archive/{sha256}`.
2. Use x86-64 Linux (the checker runs Debian 13) with `ca-certificates`, `git`, `curl`, `zstd`, `util-linux` and `iproute2`, and [Bazel 9.3.1](https://github.com/bazelbuild/bazel/releases/tag/9.3.1).
3. Unpack the [Rattle release](https://github.com/apenugon/maraca/releases/tag/v0.1.0) (`rattle-0.1.0-x86_64-linux.tar.zst`) into the `rattle` folder and add an empty `user.bazelrc` there. Its `build/rattle` must hash to the verdict's `compiler_hash`.
4. `Unpack` the archive, so a shipped lockfile is gone, then follow the steps above. The first run needs the network and `--lockfile_mode=update`, to fill the repository cache and write the lockfile. The checker builds with the network off and `--lockfile_mode=error`, as an unprivileged user, with the environment of `Env` and at most 32 GiB of memory, 65536 open files and 4096 processes.
5. Read a claim shown as `unchecked` as `assumed`: an import shows that until a re-check matches. `Judge` the claims with `BazelStatuses` and compare `properties` and `compiler_hash` with the verdict. `time` differs on every run, and `toolchain_hash` names the antt bundle, which a Bazel build does not use.

## Report

`ParseReport` reads an antt report: one JSON object with a `declarations` array, whose items are objects with a string `name` and a string `status`. Other members are ignored. These are errors (`ErrReport`):

- input that is not valid UTF-8, more than one value, or a value that is not an object
- a string anywhere in the input, in a member that is ignored too, with a `\u` escape in D800 to DFFF that is not a high surrogate (D800 to DBFF) followed at once by a `\u` escape of a low surrogate (DC00 to DFFF)
- objects and arrays nested deeper than `MaxDepth`, counting the top-level object as depth 1
- `declarations` missing, null, repeated or not an array
- a member whose key equals `declarations` (at the top), or `name` or `status` (in an item), when only the ASCII letters A to Z are folded to a to z, and that is not the same text, or a repeated `name` or `status` in one item. A key that matches only through other Unicode folding, such as `ſtatus`, is another key and is ignored
- a missing, null, non-string or empty `name` or `status`, or one that holds U+FFFD
- a name that two declarations share

Keys are compared exactly, after JSON escapes are decoded. An empty `declarations` array is valid. The result keeps the order of the report.

## Moved paths

`claims.Moved` tells a client and the hub which `covers` paths only moved between two versions, from the `covers` of all claims of each and the functions the new version declares, which `claims.Functions` reads from its source. Without that list nothing has moved. The list is not read where a source cannot be read to its end, has a function inside a macro call or definition, or uses `include!`. A named `pub use` counts as declaring its name. A glob re-export does not. A path moves to another when both have the same crate, only module names (lower case) were added or only taken away, and everything from the first other segment on, the last name included, is the same: `hex::encode` and `hex::all::encode`, either way round, but not `hex::new` and `hex::Fnv::new`. The new path must be claimed in the new version and not in the old one, and the old path must be gone from the claims and the declared functions of the new one. A path that more than one other fits, on either side, is not moved, and a declared function without a claim counts as one of them. No move is found for a name with more than 1024 pairs to compare, and none at all above 65536 pairs in total. It says nothing about statements and statuses, which are compared as before.
