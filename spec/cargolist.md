# cargolist

| Item | Value |
| --- | --- |
| Owner | `core/cargolist`, command `core/cmd/cargolist` |
| Imports | the standard library, `archive`, `manifest` |
| Golden files | `core/testdata/cargolist/` |
| Used by | The command, and later the hub |

The list that `cargo rattle` reads, made from the signed archives of the log.

## Files

| Path | What |
| --- | --- |
| `packages/<2>/<short>.json` | One JSON line each: the owners first, then versions, yanks and unyanks. Lines are only ever added. |
| `archives/<account>/<short>-<version>.zip` | The zip of one version. Never replaced. |
| `search.json` | One entry per short name, on one line. |
| `index.html` | The page of the list. |
| `config.json`, `hosts.txt`, `reserved.txt` | Fixed words of the list. |

A short name is `<account>__<last part of the address>`, of 3 to 64 characters of `[a-z0-9_-]`, starting with a letter, and not reserved. A name starting with `rattlery__` is only for an address under `github.com/rattlery/`: any other address with such a name is held. A short name belongs to the address that the log names first. Names that differ only in `-` and `_`, `0` and `o`, `1` and `l`, or `rn` and `m` look alike and count as the same.

A version line has these keys in this order: `t`, `vers`, `url`, `sha256`, `size`, `crates`, `requires`, `description`, `license`, `repository` (left out when not known), `imported` (`true`, and only for a package outside `github.com/rattlery/`). The description is at most 280 characters and ends with `(<full address>)`.

A yank line is `t`, `vers`, `reason`. The reason is the owner's, cleaned, or `yanked on Rattlery`. A quarantine adds a yank line with `quarantined on Rattlery`, and no version of a quarantined package is listed. An unyank line is `t`, `vers`.

The newest version that is not yanked is listed when it is newer than every listed good one, or when no listed one is good. A yanked version does not count: the newest version that is not yanked is the newest. When it is held, the package is held and no older version is listed in its place. A version already listed stays.

## Zip, rule 1

For a manifest without dependencies and a `BUILD.bazel` that is one plain library on `std`, with at most one small test. The zip adds `Rattle.json` and `NOTICE`, leaves `BUILD.bazel` out, and stores every other file unchanged under `<short>-<version>/`, in byte order, without compression, times or extra fields. Every other package goes to rule 2.

## Zip, rule 2

For every other manifest without dependencies. The zip adds `Rattle.json` and `RATTLERY-NOTICE`, leaves out every file that Bazel reads (`BUILD`, `BUILD.bazel`, `MODULE.bazel`, `REPO.bazel`, `WORKSPACE`, `WORKSPACE.bazel`, `*.bzl`) and stores every other file unchanged, as in rule 1. An author's `NOTICE` and licence stay. `RATTLERY-NOTICE` names each file added, changed and left out. A package that already has a file of that name is held.

### Rattle.json

An author's own `Rattle.json` keeps its crates. Its name becomes the short name and its version the signed version. It may have the keys `name`, `version` and `crates` only, and a crate `path`, `deps` and the settings below. At least one crate is a library.

Without one, each `rattle_library` of the build files is a crate: its name is the target's, its path the folder.

### Build files

Every `BUILD` and `BUILD.bazel` of the archive is read. A file is read only when every statement is a `load`, `package`, `exports_files`, `licenses` or a rule call whose values are literals: texts, whole numbers, `True`, `False`, `None`, lists and dictionaries. A variable, `select`, a loop, a call or a sum in a value, a text that stands alone, or two build files for one folder hold the package. A folder named in `.bazelignore`, or below one, has no library and no build file of it is read. A `REPO.bazel` with `ignore_directories` holds. A build file that never names `rattle_library` has no library: when it cannot be read in this way, it is left out and holds nothing itself. `package` may set `default_visibility`, `default_applicable_licenses` and `licenses`.

`rattle_library` must be loaded from `@rattle//bazel:rules.bzl` under that name. In `MODULE.bazel`, `@rattle` must be the module `rattle`, with no override, no other repository of that name and no `include`. Brackets in it nest at most 32 deep. A `MODULE.bazel` without `bazel_dep(name = "rattle")` holds. No `MODULE.bazel` is accepted.

Rules that no library depends on are left out.

| Attribute | Taken as |
| --- | --- |
| `axioms`, `unproved`, `unproved_tests` | Carried: a list of texts |
| `const_eval`, `large`, `sliced` | Carried: true or false |
| `proof_megabytes`, `threads` | Carried: 1 to 1048576 |
| `deps`, `test_deps` | `@rattle//library/<name>` for a library of the release, or a label of a `rattle_library` in the archive |
| `root`, `srcs`, `specs`, `proofs` | Only the macro's default, written out |
| `visibility`, `tags` | Dropped |
| `cc_deps`, `rust_deps` | Held unless `None` |
| any other | Held |

The libraries of the release are `access`, `alloc`, `arena`, `bump`, `core`, `global`, `gpu`, `heap`, `os` and `std`.

### Crates and sources

A crate name matches `[a-z][a-z0-9_]*`, has at most 64 characters, is not a Windows device or a std crate, and is used once. `___` only follows the package's own crate name. One folder holds one crate. A library of the build files has exactly one of `src/lib.rt` and `src/lib.rs`. Where a library's folder has `src/main` too, no crate is named `<name>_main`.

In a crate's `src`, `specs`, `lemmas` and `proofs` there is no Bazel file, and no `.rs` or `.rt` outside `src`. Every `include`, `include_str`, `include_bytes` and `path` attribute under `src` names, as a text, an `.rt`, `.rs` or `.antt` file that is in those folders of the crate. Comments and texts do not count.

## Names in a zip

A name with its top folder is at most 200 bytes, a part at most 64, and at most 16 folders deep. A proof's name under `specs`, `lemmas` or `proofs` has no later part that starts with `-` or `@`. The archive format already refuses other characters, device names and names that differ only in case.

## Licence

A version line needs an SPDX licence. The manifest of a signed archive always has one, so no package is held for it. A missing licence text holds nothing.

## Held

`Rules()` is the table: each row, its text for the page, and whether it holds. `TableVersion` goes up when a row changes.

Limits: a line 4 KiB, a package file 1 MiB, a zip 32 MiB, 10,000 files, and 256 KiB for `BUILD`, `BUILD.bazel`, `MODULE.bazel`, `Rattle.json`, `.bazelignore` and `REPO.bazel` together, counted before any of them is read. A test holds what listing one hostile version allocates, the archive included, under 200 MiB.

## Before every write

A check that shares no code with the builder reads what is about to be written. For rule 2 it reads the build files by itself: every `rattle_library` is loaded from `@rattle//bazel:rules.bzl` and is a crate with its settings, its `root`, `srcs`, `specs` and `proofs` are what the signed files give, `MODULE.bazel` leaves `@rattle` as it is, no other crate is there, an author's crates are unchanged, and the only files left out are the ones Bazel reads. It refuses a zip that is not the signed archive but for the named files, a line whose hash, size, address or version does not match the zip and the log entry, another set or order of keys, a lost line or name, a name that looks like another, and a file taken as not there while `search.json` holds its name.

Only a clear "not found" counts as absent. The order of writes is zip, package file, `search.json`, `index.html`.

## Command

`cargolist build -out DIR` reads the public log and the served list, and writes what differs into `DIR`. `cargolist compare` builds every served version again and compares lines, zips, `search.json` and `index.html` byte for byte. `build -hold NAMES` takes full package names, comma separated, and never adds them. Neither command checks the log's signatures.
