<!-- markdownlint-disable MD033 -- centred header needs inline HTML -->
<h1 align="center">
  <img src=".github/logo.svg" width="72" alt="Rattlery"><br>
  core
</h1>

<p align="center">The shared core of rtly, the Rattle package manager, and the Rattlery registry: package manifest, cache key, signatures and trust rules, with golden test vectors.</p>

<p align="center">
  <a href="https://github.com/rattlery/core/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/rattlery/core/ci.yml?branch=main&style=flat&label=CI"></a>
  <a href="https://github.com/rattlery/core/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://img.shields.io/github/actions/workflow/status/rattlery/core/codeql.yml?branch=main&style=flat&label=CodeQL"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/rattlery/core"><img alt="OpenSSF Scorecard" src="https://img.shields.io/ossf-scorecard/github.com/rattlery/core?style=flat&label=OpenSSF%20Scorecard"></a>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/rattlery/core?style=flat&logo=go&logoColor=white"></a>
  <a href="LICENSE"><img alt="Licence" src="https://img.shields.io/badge/licence-Apache--2.0-blue?style=flat"></a>
</p>

[rtly](https://github.com/rattlery/rtly) is the package manager for [Rattle](https://github.com/anthropics/rattle), like pip, uv or cargo, and [Rattlery](https://rattlery.dev) is its registry. core holds every format and rule that rtly and the registry must agree on. Each one has a written contract in `spec/`, golden vectors in `testdata/` and a Go package that passes them. The contract wins over the code.

It covers canonical JSON, hybrid ML-DSA-65 and Ed25519 signatures, the package manifest and cache key, the archive format, log checkpoints and proofs, witness policy, the root file, release checksums and the tier rule. [rtly](https://github.com/rattlery/rtly) and the hub both import it, so a client and the hub cannot read a package two ways.

```sh
go get github.com/rattlery/core
```

```go
import "github.com/rattlery/core/manifest"
```

To install packages rather than build on the formats, [install rtly](https://rattlery.dev/install) and run `rtly add github.com/rattlery/semver`.

[Docs](https://rattlery.dev/install) · [Why Rattlery](https://rattlery.dev/why) · [Security policy](.github/SECURITY.md)

Licensed under Apache-2.0.
