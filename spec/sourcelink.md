# Source link

The address a publisher states for the code of a package. It is the publisher's word. Nothing verifies it, and no part of the system uses it as proof of anything. It is not signed and not in the log.

## Address

- `https://`, then the host, then a path, at most 200 bytes.
- The host is ASCII letters, digits, `.` and `-`, with two or more labels. No label is empty, starts or ends with `-` or starts with `xn--`. The last label is not a number, so no IP address passes, and it has no `-`. No port.
- The path is ASCII letters, digits, `.`, `_`, `~`, `-` and `/`, with no empty, `.` or `..` part.
- No user, token, query or fragment.
- A trailing `/` or `.git` is cut, and the scheme and host are lower-cased.

## From a git remote

`https://`, `ssh://`, `git://` and `user@host:path` remotes give an address made from the host and the path alone, so a user name or token never stays. The ssh port is dropped. `ssh.github.com` gives `github.com` and `altssh.gitlab.com` gives `gitlab.com`. An ssh host that starts with `github.com`, `gitlab.com`, `bitbucket.org` or `codeberg.org` and goes on with `-` or `_` is an alias for that host. Any other ssh host that contains one of those names, without being it, gives none. Any other remote gives none.

## Folder

A relative path inside the repository, at most 200 bytes, with `/` between parts, no empty, `.` or `..` part, no backslash and no control or format character. Empty means the top of the repository and is valid.
