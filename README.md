# core

The accept core of Rattlery. Given an upload's manifest, it decides accept or reject.

Two independent checkers are built to one spec and one shared test set. An upload is accepted only when both say yes. The Go checker lives in `accept/`. The spec is `spec/accept.md` and the shared cases are in `testdata/cases`. The canonical JSON contract is `spec/canon.md`, with vectors in `testdata/canon`.

```go
result := accept.Accept(manifestBytes, accept.TierSigned)
```

Run the checks with `make gate`. Report security problems as described in `.github/SECURITY.md`.

Licensed under Apache-2.0.
