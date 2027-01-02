# Rust crate jobs

Says which Rattle packages do a job that a Rust crate does. The hub's search and `rtly from-rust` must answer alike.

- The table in `cratejobs` maps crate names to jobs. A crate may be known with no job.
- A crate name is read in lower case, with `_` as `-`.
- For TLS, keys and password hashing only packages named in the table are offered.
- A package that calls itself experimental, unaudited, research or not for production is offered after the others, with that warning as its note. The table holds the warning where only the README says it.
- A name that is also an everyday word, format or algorithm is marked as such, so a search for it stays a search.
- A deprecated package is never offered.
- At most three are offered: named ones first, then by downloads, then the oldest, then by address.
- A note goes with a package that lacks something its job suggests, such as HTTPS. A lack and a warning share one note.
