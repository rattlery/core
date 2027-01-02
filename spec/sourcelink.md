# Source link

The address a publisher states for the code of a package. It is the publisher's word. Nothing verifies it, and no part of the system uses it as proof of anything. It is not signed and not in the log.

## Address

- `https://`, then the host, then a path, at most 200 bytes.
- The host is ASCII letters, digits, `.` and `-`, with two or more labels. No label is empty, starts or ends with `-` or starts with `xn--`. The last label is not a number, so no IP address passes, and it has no `-`. No port.
- The path is ASCII letters, digits, `.`, `_`, `~`, `-` and `/`, with no empty, `.` or `..` part.
- No user, token, query or fragment.
- A trailing `/` or `.git` is cut, and the scheme and host are lower-cased.

## From a git remote

`https://`, `ssh://`, `git://` and `user@host:path` remotes give an address made from the host and the path alone, so a user name or token never stays. The ssh port is dropped. Any other remote gives none.

A forge may take ssh on a second name, and a person may give it an alias in their ssh settings. An ssh remote then gives the web address:

| ssh remote | Web address |
| --- | --- |
| `git@ssh.github.com:o/r` | `https://github.com/o/r` |
| `git@altssh.gitlab.com:o/r` | `https://gitlab.com/o/r` |
| `git@github.com-work:o/r` | `https://github.com/o/r` |
| `git@gitlab.com_work:o/r` | `https://gitlab.com/o/r` |
| `git@bitbucket.org-work:o/r` | `https://bitbucket.org/o/r` |
| `git@codeberg.org-work:o/r` | `https://codeberg.org/o/r` |

The last four rows hold for any text after the `-` or `_`. Any other ssh host that contains the host of one of these four forges, without being it, gives none.

## Folder

A relative path inside the repository, at most 200 bytes, with `/` between parts, no empty, `.` or `..` part, no backslash and no control or format character. Empty means the top of the repository and is valid.
