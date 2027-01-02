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

A short name is `<account>__<last part of the address>`, of 3 to 64 characters of `[a-z0-9_-]`, starting with a letter, and not reserved. It belongs to the address that the log names first. Names that differ only in `-` and `_`, `0` and `o`, `1` and `l`, or `rn` and `m` look alike and count as the same.

A version line has these keys in this order: `t`, `vers`, `url`, `sha256`, `size`, `crates`, `requires`, `description`, `license`, `repository` (left out when not known), `imported` (`true`, and only for a package outside `github.com/rattlery/`). The description is at most 280 characters and ends with `(<full address>)`.

A yank line is `t`, `vers`, `reason`. The reason is the owner's, cleaned, or `yanked on Rattlery`. A quarantine adds a yank line with `quarantined on Rattlery`, and no version of a quarantined package is listed. An unyank line is `t`, `vers`.

The newest version that is not yanked is listed when it is newer than every listed good one, or when no listed one is good.

## Zip, rule 1

For a manifest without dependencies and a `BUILD.bazel` that is one plain library on `std`, with at most one small test. The zip adds `Rattle.json` and `NOTICE`, leaves `BUILD.bazel` out, and stores every other file unchanged under `<short>-<version>/`, in byte order, without compression, times or extra fields. Every other package is held until the general build reader exists.

## Held

`Rules()` is the table: each row, its text for the page, and whether it holds. A missing licence text holds nothing.

Limits: a line 4 KiB, a package file 1 MiB, a zip 32 MiB, a name 200 bytes with parts of 64 and 16 folders, 10,000 files.

## Before every write

A check that shares no code with the builder reads what is about to be written. It refuses a zip that is not the signed archive but for the named files, a line whose hash, size, address or version does not match the zip and the log entry, another set or order of keys, a lost line or name, a name that looks like another, and a file taken as not there while `search.json` holds its name.

Only a clear "not found" counts as absent. The order of writes is zip, package file, `search.json`, `index.html`.

## Command

`cargolist build -out DIR` reads the public log and the served list, and writes what differs into `DIR`. `cargolist compare` builds every served version again and compares lines, zips, `search.json` and `index.html` byte for byte. Neither checks the log's signatures.
