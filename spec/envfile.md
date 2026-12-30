# envfile and envrun

| Item | Value |
| --- | --- |
| Owner | `core/envfile` reads the file, `core/envrun` runs it |
| Imports | `envrun` uses `envfile`. Both use the standard library only |
| Golden files | `core/testdata/envfile/` |
| Used by | rtly and the hub's tests servers, so both read a package the same way |

## The file

`.devcontainer/rtly/devcontainer.json` at the root of the package under test, never a dependency's. JSON with comments and trailing commas, at most 64 KiB. A `//` comment ends at a CR or a newline.

| Member | Meaning |
| --- | --- |
| `image` | Required. Short names resolve as Docker does |
| `containerEnv` | Strings set on the container |
| `overrideCommand` | Default true: the container is kept idle with `sh`. False starts the image's own program |
| `onCreateCommand`, `updateContentCommand`, `postCreateCommand`, `postStartCommand` | Run in this order. A string runs through `/bin/sh -c`, a list as it is, an object's members one after another in name order |

`build`, `dockerFile`, `dockerComposeFile`, `features` and any `${` in `image` or `containerEnv` give `unsupported`. Every other member is ignored and named to the user. A name of the file that does not print as it is comes quoted. A file that does not parse, or holds a value of another kind, gives `file_unreadable`. An image that is no reference gives `image_unavailable`.

## The run

1. Pull the image, check that it is x86-64 and under the size limit, start the container on a network made for this run.
2. Copy the package's files to `/workspaces/package` and run the setup commands there.
3. Check for `bash`, `od`, `sed`, `timeout`, `mktemp` and `realpath`.
4. Disconnect the network from outside. No test runs unless the engine shows no network and the container has no route but its own: `our_fault`.
5. Copy each test's runfiles to `/rtly/tests/<n>` and run it in `_main`, with `TEST_SRCDIR`, `TEST_WORKSPACE=_main`, `TEST_TMPDIR` and `TMPDIR`.

The container and the network are removed at the end of every run. A shell in the container waits on a pipe the runner holds, so a runner that dies ends the container. The names carry the host and process of their run, and the next run removes what a dead one left. Nothing of the host is mounted, and the container gets no privileges. Proxy variables are set empty in the container, unless the file sets them. The caller may give proxy settings, which the setup commands alone get. The checker gives none.

Every line the engine or the container prints starts with `|` and a space, without control or direction characters and with `##[` broken. `disk_full` comes only from the engine's own pull, create, start and copy, never from what a setup command or test prints. A pull that fails is `image_unavailable` only when the registry says the image is not there or not public, else `our_fault`.

Links in runfiles are followed only while they stay in the package, in Bazel's output (the output tree, its install and repository caches, and the workspace the tree was built for) or in the pinned Rattle the caller names. Links in the package stay in the package. A link that leaves gives `unsupported`. Nothing is opened outside the folder it was checked against, also when a path is swapped during the copy. A link to nothing is left out. A test without a runfiles folder fails, and the others run. What several links lead to is copied once, and the others become links to it.

## Status and reasons

The status is `queued`, `running`, `passed` or `unevaluated`. With `unevaluated` comes one of `no_file`, `file_unreadable`, `unsupported`, `image_unavailable`, `not_amd64`, `image_too_big`, `too_long`, `setup_failed`, `no_shell`, `disk_full`, `tests_failed`, `no_build` or `our_fault`. A reader takes an unknown reason as `unevaluated`.

A pass says only that the package's own environment ran its tests to a success. The package can make them pass. Tests are not proofs.
