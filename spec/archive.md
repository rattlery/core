# archive

| Item | Value |
| --- | --- |
| Owner | `core/archive` |
| Imports | `manifest` for the hash form, the standard library. Not `archive/tar`: the reader is our own and closed |
| Golden files | `core/testdata/archive/` |
| Used by | the client and any other reader of a published archive |

A file that was logged under a hash must unpack safely on every platform, and the same reader must judge it wherever it runs. This file is the whole contract: a module is built from it and the golden files, and from nothing else.

## API

```go
package archive

type Code string

const (
    CodeBadHeader    Code = "BAD_HEADER"
    CodeBadType      Code = "BAD_TYPE"
    CodeBadPath      Code = "BAD_PATH"
    CodeBadOrder     Code = "BAD_ORDER"
    CodeClash        Code = "CLASH"
    CodeTooMany      Code = "TOO_MANY"
    CodeBadSize      Code = "BAD_SIZE"
    CodeTrailing     Code = "TRAILING"
    CodeHashMismatch Code = "HASH_MISMATCH"
)

type Stats struct{ Entries, Bytes int64 }

func Write(w io.Writer, files fs.FS) error
func Validate(r io.Reader, size int64) (hash string, s Stats, err error)
func Extract(r io.Reader, size int64, hash string, into string) (Stats, error)
type Source struct {
    Hash string
    Size int64
}

func SourceHash(tar []byte) (Source, error)
func SourceHashFrom(r io.Reader, size int64) (Source, error)

func (c Code) Error() string
```

- `Code` and the list below are the one definition of why an archive is refused. A refusal is an error that is a `Code`, so `errors.Is(err, CodeBadSize)` holds for it. Every code of the list is one constant, named as above. An error of the reader, the writer or the disk is no `Code` and is returned as it came. `Code.Error` is the code text.
- Sizes, offsets and counts are 64-bit. An 11-digit octal size reaches 8 GiB, which a 32-bit integer cannot hold.
- `Validate` reads `r` once, in order, and stops at the first failure. It reads at most `size` plus 1 bytes, so a stream that is longer than stated, such as one that a decompressor inflates, is cut off at once. `size` is the size that the manifest states for the file. A read that returns `io.EOF` or `io.ErrUnexpectedEOF` before the stated size is `BAD_SIZE`. Any other error of `r` is returned as it is.
- On success `Validate` gives the hash, which is the SHA-256 of the bytes read, written by `manifest.FormatHash` from the digest it computes as it reads (the text `manifest.Hash` gives for the same bytes), and `Stats`: `Entries` counts every entry, files and directories, and `Bytes` adds up the sizes of the files. On any error the hash is empty and the stats are zero.
- Memory is bounded. A reader keeps the path of the entry before, and one folded copy of each distinct path with its kind. The number of distinct paths is at most `MAX_ARCHIVE_ENTRIES` (step 4.10), each of at most `MAX_PATH` bytes, which is 24 MB of text for the caps in force, plus the reader's index. Nothing else grows with the archive, and data is hashed and dropped block by block.
- `Write` writes the one archive for the tree `files`. It takes the type of each entry from its directory entry and never follows a link, so a symbolic link is `BAD_TYPE` even when it points at a file. It collects every entry, sorts them bytewise by the whole path (a directory walk is not in this order: `a.txt` sorts before `a/b`), and writes the format below. A regular file has the executable mode when its permission bits have the owner execute bit. A directory gets an entry only when it holds nothing. When a tree breaks several rules, `Write` gives the first failure in this order. First `BAD_TYPE`, if any entry found while collecting is not a regular file or a directory, and also if a file, once opened, is not a regular file by `Stat` on the open handle. Then the checks of step 4 on the whole sorted list, before the first byte is written, entry by entry: the count (4.1), the path (4.6, with a path that has no split being `BAD_PATH`), the clash (4.9) and the number of distinct paths (4.10). `BAD_SIZE` is last, for an archive of more than `MAX_FILE` bytes and for a file whose size is not the size it had when it was collected: `Write` reads at most that size plus 1 byte of a file, and a file that gives more or fewer bytes is `BAD_SIZE`. `Write` writes to `w` as it goes, so on an error the bytes already written are not an archive and must not be used. A caller that needs a file writes to a temporary one and renames it on success.
- `Extract` unpacks one archive into the path `into`, which must not exist. It runs every check of `Validate` on the way, and on success gives the same stats. The hash given must parse with `manifest.ParseHash` and be equal to the one that `manifest.Hash` gives for the bytes read, else `HASH_MISMATCH`. On any error the stats are zero. The rules of the section Extraction apply.

- `SourceHash` runs every check of `Validate` on `tar` and gives the hash and size of the source: the archive with the file entry `rattlery.json` left out, whole entries removed and the end blocks kept, so it is the archive `Write` makes for the same tree without that file, except that every file has the mode `0000644`. The hash then does not depend on the executable bit, which a file system may not keep. A manifest states these as the hash and size of its file with role `source`. On any error of `Validate` the result is the zero `Source`.
- `SourceHashFrom` gives what `SourceHash` gives, for an archive that `r` streams and whose stated size is `size`. It reads `r` as `Validate` does, once and in bounded memory, and returns an error of `r` as it came.

## Format

Uncompressed ustar, restricted to one value for every field. The hash is over those bytes. Compression happens in transport only, and `Validate` never sees a compressed stream. For one tree there is one archive and one hash: the bytes that a reader accepts are exactly the bytes `Write` writes for the tree they unpack to. That is why a directory has an entry only when it is empty, and why every field has one value.

An archive is a run of entries, then two blocks of 512 NUL bytes. An entry is a header block, then for a file its data and NULs up to the next multiple of 512. A file of size 0 has no data block. A directory has none.

### Header

The block has these fields, in this order, at these offsets:

| Offset | Length | Field | Value |
| --- | --- | --- | --- |
| 0 | 100 | `name` | The path or its last part, then NULs |
| 100 | 8 | `mode` | `0000644` and a NUL for a file, `0000755` and a NUL for a file with the owner execute bit and for a directory |
| 108 | 8 | `uid` | `0000000` and a NUL |
| 116 | 8 | `gid` | `0000000` and a NUL |
| 124 | 12 | `size` | 11 octal digits and a NUL. Zero for a directory |
| 136 | 12 | `mtime` | `00000000000` and a NUL |
| 148 | 8 | `chksum` | 6 octal digits, a NUL and a space |
| 156 | 1 | `typeflag` | `0` for a file, `5` for a directory |
| 157 | 100 | `linkname` | NULs |
| 257 | 6 | `magic` | `ustar` and a NUL |
| 263 | 2 | `version` | `00` |
| 265 | 32 | `uname` | NULs |
| 297 | 32 | `gname` | NULs |
| 329 | 8 | `devmajor` | NULs |
| 337 | 8 | `devminor` | NULs |
| 345 | 155 | `prefix` | The first part of a split path, then NULs. NULs for any other |
| 500 | 12 | the rest | NULs |

- The checksum is the sum of the 512 bytes as unsigned numbers, with the eight bytes of `chksum` counted as spaces, written as 6 octal digits with leading zeros, a NUL and a space.
- A path of at most 100 bytes goes whole into `name`, and `prefix` is empty. A longer path is split at its last slash that leaves at most 155 bytes before it and at most 100 bytes after it. The text before that slash is `prefix` and the text after is `name`. The slash is in neither, and `name` may hold slashes of its own. A path that has no such slash has no split and is refused. The path of an entry is `prefix`, a slash and `name` when `prefix` is not empty, else `name`.
- `name` and `prefix` are text followed only by NULs. A byte after the first NUL is a fault.
- The name of a directory has no trailing slash, since a trailing slash would be an empty part. Tools that write a directory with a slash write an archive this contract refuses.
- No other typeflag, mode, owner, time or magic is read. In particular a GNU header (`ustar` and a space), a base-256 size and an old tar header with no magic are all refused.

### Paths

- Relative: no leading slash, no drive.
- At most `MAX_PATH` bytes and `MAX_PATH_DEPTH` parts, parts being the text between slashes.
- Only ASCII letters, digits, `.`, `_`, `-`, `+` and the slash.
- No part is empty, `.` or `..`. No part ends in a dot or in a space (a space is not a path character anyway). No part is longer than 100 bytes. That last rule is stated here because the split rule alone does not give it: a `prefix` may hold a long first part.
- A path of more than 100 bytes has a split (see Header). `Validate` never sees a path without one, since a header cannot hold it. `Write` refuses it with `BAD_PATH`. A pre-check of a path uses this rule too.
- No part is a Windows device name. The test takes the stem of the part, which is the text before its first dot, and compares it without case with `CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9` and `LPT1` to `LPT9`. The test is `manifest.Device` on the stem, the one list of manifest.md in the section Names. `CON.txt` and `a/aux.tar.gz` are refused. `com10`, `console` and `com1-x` are not.

### Entries

- Sorted bytewise by path, each path once. The comparison is of the whole path as bytes, so `a.txt` comes before `a/b` and `B` before `a`.
- No two paths are equal without case. Case is ASCII folding. The paths considered are every entry and every parent directory of every entry. A path is never both a file and a directory, so `x` beside `x/y` is refused, and so is `A` beside `a/x`. A parent that two entries share is one path, so `a/x` beside `a/y` is fine and `A/x` beside `a/y` is not. A parent is shared when the entry before it has that parent in the same case.
- A file's parent directories have no entry of their own. A directory entry is for an empty directory only, so a directory entry for a path that a later entry has as a parent is refused, and `Write` never writes one.
- At most `MAX_ARCHIVE_ENTRIES` entries, files and directories together, and at most `MAX_ARCHIVE_ENTRIES` distinct paths, parents of entries counted. 100000 files in one folder are 100001 paths, so they are refused. The second cap bounds what a reader holds in memory, since an archive of 3125 files that are 32 parts deep, each with parts of its own, names 100000 paths. With the first cap the headers and padding of an archive are at most 1023 bytes for each entry.
- The data of an entry is exactly its size, and the NULs after it up to the block are all NUL.
- The stated size is the size the manifest gives for the file, so the unpacked bytes are bounded by `MAX_FILE`. The stated size is a multiple of 512, at least 1024 and at most `MAX_FILE`.
- Two zero blocks end the archive, at the stated size, and nothing follows them.

## Order of the checks

`Validate` reads in stream order and gives the first failure it meets, so two implementations give the same code for an input that breaks several rules.

1. Before any read: a stated `size` below 1024, not a multiple of 512, or above `MAX_FILE` gives `BAD_SIZE`.
2. Then block by block from offset 0, `o` being the start of the block and `S` the stated size. `o` equal to `S` before the end blocks have come gives `TRAILING`. A block that the stream cannot give in full gives `BAD_SIZE`.
3. A block of 512 NUL bytes is an end block.
   - If `o` plus 512 is `S`, the second end block is missing: `TRAILING`.
   - Otherwise, if the stream cannot give a second block in full, `BAD_SIZE`, and if the second block is not all NUL, `TRAILING`.
   - After two end blocks, which end at `e`: when `e` is `S`, the archive is whole, unless the stream goes on past `S`, which is `BAD_SIZE`. When `e` is below `S`, the stream that stops at `e` or earlier gives `BAD_SIZE`, since it is shorter than stated, and one that goes on gives `TRAILING`, even when it also runs past `S`.
4. Any other block is a header. For each header, in this order:
   1. The count of entries already read is `MAX_ARCHIVE_ENTRIES`: `TOO_MANY`.
   2. The checksum field is not in its form, or its value is not the sum: `BAD_HEADER`.
   3. `typeflag` is not `0` or `5`: `BAD_TYPE`. This covers a hard link, a symbolic link, a device, a fifo, a contiguous file, a pax header (`x` and `g`), a GNU long name or link (`L` and `K`), a sparse entry and a NUL typeflag.
   4. The fixed fields, in the order of the table: `mode` (for a directory only `0000755`), `uid`, `gid`, `size` (zero for a directory), `mtime`, `magic`, `version`, `linkname`, `uname`, `gname`, `devmajor`, `devminor` and the rest: `BAD_HEADER`.
   5. The shape of `name` and `prefix`: `BAD_HEADER`.
   6. The path rules, in the order of the section Paths: `BAD_PATH`.
   7. The split is not the one that the format gives for the path: `BAD_HEADER`.
   8. The path is not bytewise greater than the one before it, which includes an equal path: `BAD_ORDER`.
   9. The path, or a parent of it, clashes with one seen before, by case or by kind, or a parent of it is a directory entry: `CLASH`.
   10. The distinct paths seen, this entry and its parents included, are more than `MAX_ARCHIVE_ENTRIES`: `TOO_MANY`.
   11. The data and its NULs run past the stated size, or the stream ends inside them: `BAD_SIZE`.
   12. A byte of the padding after the data is not NUL: `BAD_HEADER`. When step 11 refuses an entry that runs past `S`, this step cannot be reached for it: `S` is a multiple of 512, so the last block of data of such an entry lies wholly beyond `S`, and the padding is in that block, which a reader bounded to `S` plus 1 bytes never reads.
5. A hash that is not the one asked for is checked only by `Extract`, and only after every check above has passed: `HASH_MISMATCH`.

## Extraction

`Extract` makes the directory `into` with the entries of the archive in it.

- `into` is cleaned with `filepath.Clean` first. Its last element must then be a name: `.`, `..`, an empty path or a root is an error of the disk. What lies above `into` is the caller's business: the parent is followed as the system resolves it, and a link in it is not refused.
- The checks before any read, in this order, each an error of the disk that comes before any code, even when the archive is bad or the hash is wrong. `into` must not exist, checked with `Lstat`, so a file, a directory, a symbolic link, a junction or any other reparse point at that path, whatever it points to, is refused. The parent of `into`, checked with `Stat`, must be an existing directory, so a missing parent and a parent that is a file are refused. Then the stated size is checked as in step 1 of the section Order of the checks.
- `Extract` then makes a new directory next to `into`, in the same parent so that the last step is a rename. Its name is a dot, the last element of `into`, `.rtly-` and 16 random hex digits in lower case, and it is made with mode 0700 and fails if the name exists. It is made before the first block is read, since a stream cannot be read twice. So a rule or a hash failure after that point removes it again, and a failure before that point never touches the disk. `Extract` opens an `os.Root` on it and makes every entry through that root. A link inside it is not possible, because the directory is new, mode 0700 and ours, and an archive holds no link, so no path in it can be a link and no check of each parent is needed.
- A file is created new, with `O_EXCL`, and then gets mode 0644 or 0755 by an explicit `chmod`, so the umask changes nothing, and the new directory itself gets 0700 the same way. A directory is made and gets mode 0755 by `chmod`, and so is a parent that no entry names, which is made when its first entry needs it. A parent that this call made is accepted by a later entry, which is a shared parent. Any other path that exists is an error of the disk, not a `Code`.
- The hash is checked on the whole archive after the last end block. Then the root is closed, the new directory gets mode 0755, and it is renamed to `into` with a rename that does not replace anything and fails when `into` exists now, which is an error of the disk and removes the new directory. Linux on amd64 and arm64 uses `renameat2` with `RENAME_NOREPLACE`, and Windows uses `MoveFile`, which never replaces. Where the system cannot do that (any other system, or a file system that refuses the flag), `Extract` checks that `into` is absent and then renames, and because the source is a directory, that rename can only ever replace an empty directory made in that gap, never a file or a non-empty tree. Files in the new directory are unverified until the rename, so nothing reads them before `Extract` returns.
- The error that `Extract` returns is the first one, in this order. The disk errors of the checks above. Then, in stream order as the data reaches them, an error of `r`, an error of the disk and a rule (a `Code` of step 4), whichever comes first in the stream. Last, the hash and the rename. An error of the disk on an entry comes before a rule that a later entry breaks, since the later entry is never read.
- On any error, `Extract` removes the new directory with everything in it. A removal that fails is returned as an error of the disk joined to the first with `errors.Join`, and the first stays the one that `errors.Is` finds. After a crash or a kill nothing is promised: the new directory may remain, and it is the caller's to remove, found by the name above. `into` itself never holds a partial archive.
- A caller that adds up `Stats.Entries` over several trees against a cap of its own gets the count from `Stats`. A caller also checks the free bytes and free inodes before it calls `Extract`, since `Stats` comes only after the read.
- `MAX_PATH` is a cap on the path inside the archive. A caller that unpacks on Windows must keep the whole path of `into` and the entry within the limits of the system, since that limit is the caller's own path and this contract cannot know it.

## Codes

One closed list. The code says which step refused, and the tool's message says which rule.

| Code | Owner | Refused for |
| --- | --- | --- |
| `BAD_HEADER` | `archive` | A header field with another value than the format gives, a wrong checksum, a split that is not the canonical one, text after a NUL in a name, or padding that is not NUL |
| `BAD_TYPE` | `archive` | Anything but a regular file or a directory: a link, a device, a fifo, an extended header, a GNU long name, a sparse entry |
| `BAD_PATH` | `archive` | A path that breaks a rule of the section Paths |
| `BAD_ORDER` | `archive` | Entries not in bytewise order, or one path twice |
| `CLASH` | `archive` | Two paths equal without case, a path that is a file and a directory, or a directory entry with an entry below it |
| `TOO_MANY` | `archive` | One entry over `MAX_ARCHIVE_ENTRIES`, or more distinct paths than that, parents included |
| `BAD_SIZE` | `archive` | A stated size that is out of range, an entry that overruns, a stream shorter or longer than stated |
| `TRAILING` | `archive` | Bytes after end blocks that end before the stated size, or no two end blocks |
| `HASH_MISMATCH` | `archive` | A valid archive whose hash is not the one asked for, or a hash that is not in hash form |

The code strings are the names above, in capitals. A new code means a new format.

## Constants

These are the same here and in `constants.tsv`. `MAX_FILE` is the one of manifest.md.

| Name | Value |
| --- | --- |
| `MAX_ARCHIVE_ENTRIES` | 100000 |
| `MAX_PATH` | 240 |
| `MAX_PATH_DEPTH` | 32 |
| `MAX_FILE` | 4294967296 |

## Golden files

All are in `testdata/archive/`. Each `.tsv` starts with a `# source:` line that names where the cases come from and a `# columns:` line, then one case a line with tab-separated columns. Every `.tar` is read byte for byte. A `.tar` file is the stream, so its length is the stated size unless a table gives another.

| File | Holds |
| --- | --- |
| `valid/*.tar`, `valid.tsv` | Archives that `Validate` accepts. Columns: file without `.tar`, `tar` when the bytes are the output of GNU tar 1.35 and `hand` when they were built from the format and read back by GNU tar and Python `tarfile`, the hash, the entries, the bytes, a note |
| `write.tsv` | The tree that `Write` is given for each archive of `valid/`, as one row for each entry. The archive it must write is that file, byte for byte |
| `write-refuse.tsv` | Trees that `Write` refuses, and the code, among them trees with several faults. An entry `dirs:N` stands for N empty directories named `d` and six digits from `d000000`, `chains:N` for N files named as in `generated.tsv`, and `KIND:PATH@N` for a file that is N bytes long |
| `refuse/*.tar`, `refuse.tsv` | Inputs that `Validate` refuses. Columns: file without `.tar`, the stated size (`=` for the length of the file), the code, the code of a later step that the input also breaks (`-` for none), a note |
| `generated.tsv` | Inputs too large to keep, as a recipe and the hash of the bytes it gives. Columns: name, recipe, stated size, code (`ok` for none), later code, hash, note |
| `extract.tsv` | Cases of `Extract`: the archive, the stated size, the hash given, the target before, the result and the target after |
| `fuzz/*.tar`, `fuzz.tsv` | Mutations of two small archives and the code each gives, for a fuzzer to start from |
| `constants.tsv` | The constants above |

`refuse.tsv` holds, together with `generated.tsv`, at least one input for each code but `HASH_MISMATCH`, which `extract.tsv` holds, and for each neighbouring pair of this chain at least one input that breaks both, with the later fault in the fourth column: the stated size, `TOO_MANY`, the checksum, the type, the other fields, the path rules, the split, the order, a clash, an overrun, and the end blocks. The chain is the order of the section Order of the checks, without step 4.10, which only `generated.tsv` holds. The recipes of `generated.tsv` are `dirs:N`, which is N directory headers of the format with the path `d` and six digits from `d000000`, then the two end blocks, with `dirs:N+junk` having one block of 0x01 bytes before the end blocks, and and `chains:N`, which is N headers of empty files with the path `c`, five digits from `c00000`, thirty times `/p` and then `/f`, then the two end blocks. `chains:N+over` gives the size 8192 to the last header.

A reader error from `r` in `Extract`, the precedence of a disk error before a rule error, and a file whose size changes while `Write` reads it cannot be a file here, and each needs a test in Go.
