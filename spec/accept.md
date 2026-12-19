# Accept spec

Version 1. This is the contract for both accept checkers, the Rattle one and the Go twin. An upload is accepted only when both say yes. The shared test set in `testdata/cases` is part of the contract.

## Scope

The checker is a pure function: manifest bytes and the policy tier in, accept or one reject code out. It reads no files, no clock and no network.

It does not verify signatures. The hub does that first, and every signature Rattlery controls is hybrid Ed25519 plus ML-DSA-65, valid only when both halves verify. The manifest names no signature algorithm, so it has no classical-only path to express. Hashes are SHA-256.

## Manifest

The manifest is one JSON object in canonical form. Anything else is rejected.

| Field | Type | Rule |
| --- | --- | --- |
| `cache_key` | string | 64 lowercase hex characters. Must equal the derived cache key. |
| `deps` | array | At most 256 entries, each an object with `hash`, `name` and `version`. Strictly ascending by byte order of `name`, so a name appears once. |
| `format` | integer | Exactly `1`. |
| `name` | string | 1 to 64 bytes of `a-z`, `0-9` and `-`. Starts with a letter. No trailing hyphen, no `--`. |
| `proof` | string | 64 lowercase hex characters: SHA-256 of the proof artefact. |
| `size` | integer | Artefact size in bytes, 1 to 4294967296. |
| `source` | string | 64 lowercase hex characters: SHA-256 of the source archive. |
| `tier` | string | `signed`, `ci-built`, `re-checked` or `pinned`. |
| `toolchain` | string | 64 lowercase hex characters: SHA-256 of the toolchain build. |
| `version` | string | `MAJOR.MINOR.PATCH`. Each part is decimal with no leading zero and at most 9 digits. No prerelease or build suffix. |

A dependency entry holds `hash` (64 lowercase hex), `name` (as above) and `version` (as above).

The `tier` field is the tier the hub has already decided from its own evidence. The checker only confirms it is a known tier that meets the policy.

## Canonical form

The accepted bytes are exactly the manifest re-encoded as follows. No other byte sequence is accepted.

- UTF-8 with no byte order mark, no whitespace and no trailing newline.
- Object keys in ascending byte order. The top-level order is `cache_key`, `deps`, `format`, `name`, `proof`, `size`, `source`, `tier`, `toolchain`, `version`. A dependency's order is `hash`, `name`, `version`.
- Integers in plain decimal with no sign, leading zero, fraction or exponent.
- Strings with no escapes. Every accepted string is plain ASCII with no backslash.

## Parsing

The parser accepts the JSON grammar of RFC 8259 with these limits: input is valid UTF-8, nesting is at most 8 deep, and a string is compared by its raw bytes between the quotes, so an escape never equals the character it spells. Whitespace is allowed by the parser so that a non-canonical form gets `NOT_CANONICAL` and not `SYNTAX`.

## Cache key

The cache key is the lowercase hex SHA-256 of these bytes, in order:

1. `rattlery-cache-v1` and a line feed.
2. `toolchain=`, the toolchain hash and a line feed.
3. `source=`, the source hash and a line feed.
4. For each dependency in manifest order: `dep=`, name, a space, version, a space, hash and a line feed.

The package's own name, version, proof and size are not part of the key.

## Tiers and policy

Tiers rise in this order: `signed`, `ci-built`, `re-checked`, `pinned`. The policy is the user's lowest accepted tier. A manifest passes when its tier is at or above the policy tier.

## Decision order

The first failing step decides. A policy tier that is not one of the four is `POLICY` and is checked before anything else.

1. Size: 1 to 65536 bytes, else `MANIFEST_SIZE`.
2. Syntax over the whole input, else `SYNTAX`.
3. Top level is an object, else `NOT_OBJECT`.
4. A repeated key in any object, else `DUPLICATE_KEY`.
5. Top-level keys: an unknown key is `UNKNOWN_FIELD`, then a missing key is `MISSING_FIELD`, then a wrong JSON type is `FIELD_TYPE`. Expected types are string, array, integer-as-number and string as the table shows.
6. Each `deps` entry must be an object (`FIELD_TYPE`), then each entry gets the same unknown, missing and type checks.
7. Values in this field order: `cache_key` (`HASH`), `deps` (more than 256 entries is `DEPS_LIMIT`, then per entry in order `hash` as `HASH`, `name` as `NAME`, `version` as `VERSION`, then names not strictly ascending is `DEPS_ORDER`), `format` (`FORMAT`), `name` (`NAME`), `proof` (`HASH`), `size` (`ARTIFACT_SIZE`), `source` (`HASH`), `tier` (`TIER`), `toolchain` (`HASH`), `version` (`VERSION`).
8. Input bytes equal the canonical form, else `NOT_CANONICAL`.
9. `cache_key` equals the derived key, else `CACHE_KEY`.
10. Manifest tier below the policy tier, else `TIER_TOO_LOW`.

## Reject codes

These codes are stable. A new one needs a new spec version.

| Code | Meaning |
| --- | --- |
| `POLICY` | The policy tier is not a known tier. |
| `MANIFEST_SIZE` | Empty, or over 65536 bytes. |
| `SYNTAX` | Not valid UTF-8 or JSON, nested too deep, or trailing bytes. |
| `NOT_OBJECT` | The top-level value is not an object. |
| `DUPLICATE_KEY` | An object repeats a key. |
| `UNKNOWN_FIELD` | A key outside the field set. |
| `MISSING_FIELD` | A key of the field set is absent. |
| `FIELD_TYPE` | A value has the wrong JSON type. |
| `FORMAT` | `format` is not 1. |
| `NAME` | A package or dependency name breaks the name rule. |
| `VERSION` | A version breaks the version rule. |
| `HASH` | A hash is not 64 lowercase hex characters. |
| `ARTIFACT_SIZE` | `size` is not an integer from 1 to 4294967296. |
| `TIER` | `tier` is not a known tier. |
| `DEPS_LIMIT` | More than 256 dependencies. |
| `DEPS_ORDER` | Dependencies are unsorted or share a name. |
| `NOT_CANONICAL` | Valid, but not the canonical bytes. |
| `CACHE_KEY` | `cache_key` differs from the derived key. |
| `TIER_TOO_LOW` | The manifest tier is below the policy tier. |

## Test set

Each case in `testdata/cases` is two files with the same stem.

- `<case>.manifest` holds the raw input bytes, exactly as given to the checker.
- `<case>.want` is one line: the policy tier, a space, then `accept` or `reject` and a space and a code.

Both checkers must give the expected result on every case. Every reject code has at least one case.
