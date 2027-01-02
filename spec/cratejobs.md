# Rust crate jobs

Says which Rattle packages do a job that a Rust crate does. The hub's search and `rtly from-rust` must answer alike.

- The table in `cratejobs` maps crate names to jobs. A crate may be known with no job.
- A crate name is read in lower case, with `_` as `-`.
- For TLS, keys and password hashing only packages named in the table are offered.
- A package whose description says it is research code or not for real use is never offered.
- A deprecated package is never offered.
- At most three are offered: named ones first, then by downloads, then the oldest, then by address.
- A note goes with a package that lacks something its job suggests, such as HTTPS.
