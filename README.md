<!-- markdownlint-disable MD033 -- centred header needs inline HTML -->
<h1 align="center">
  <img src=".github/logo.svg" width="72" alt="Rattlery"><br>
  core
</h1>

<p align="center">Shared formats, signatures and trust rules for Rattlery, in Go.</p>

<p align="center">
  <a href="https://github.com/rattlery/core/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/rattlery/core/ci.yml?branch=main&style=flat&label=CI"></a>
  <a href="LICENSE"><img alt="Licence" src="https://img.shields.io/badge/licence-Apache--2.0-blue?style=flat"></a>
  <a href="https://rattlery.dev"><img alt="rattlery.dev" src="https://img.shields.io/badge/rattlery.dev-open-15231D?style=flat"></a>
</p>

core holds every format and rule that more than one Rattlery program must agree on. Each one has a written contract in `spec/`, golden vectors in `testdata/` and a Go package that passes them. The contract wins over the code.

It covers canonical JSON, hybrid ML-DSA-65 and Ed25519 signatures, the package manifest and cache key, the archive format, log checkpoints and proofs, witness policy, the root file, release checksums and the tier rule. [rtly](https://github.com/rattlery/rtly) and the hub both import it, so a client and the hub cannot read a package two ways.

```sh
go get github.com/rattlery/core
make gate
```

[Docs](https://rattlery.dev/install) · [Why Rattlery](https://rattlery.dev/why) · [Security policy](.github/SECURITY.md)

Licensed under Apache-2.0.
