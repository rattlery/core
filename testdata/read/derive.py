"""Checks and writes the read vectors of testdata/read from the rules of spec/read.md.

python -I derive.py          check every file against an independent evaluation
python -I derive.py --write  write every file first
"""

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

RELEASE_DELAY = 86400
V1_OVERLAP = 31536000
MAX_TREE_PACKAGES = 2048
MAX_TREE_DEPTH = 64
MAX_TREE_BYTES = 8589934592
MAX_TREE_ENTRIES = 1000000
CACHE_CHANGING = 60
CACHE_MISS = 10
CACHE_BLOB = 86400
MAX_CACHE_LINES = 32
MAX_SEARCH_SHARD = 262144
MAX_CHECKSUMS = 65536
ROLE_LIFE = 8 * 86400
STALE_GRACE = 30 * 86400
WITNESS_SKEW = 600

CONSTANTS = [
    ("RELEASE_DELAY", RELEASE_DELAY),
    ("V1_OVERLAP", V1_OVERLAP),
    ("MAX_TREE_PACKAGES", MAX_TREE_PACKAGES),
    ("MAX_TREE_DEPTH", MAX_TREE_DEPTH),
    ("MAX_TREE_BYTES", MAX_TREE_BYTES),
    ("MAX_TREE_ENTRIES", MAX_TREE_ENTRIES),
    ("CACHE_CHANGING", CACHE_CHANGING),
    ("CACHE_MISS", CACHE_MISS),
    ("CACHE_BLOB", CACHE_BLOB),
    ("MAX_CACHE_LINES", MAX_CACHE_LINES),
    ("MAX_SEARCH_SHARD", MAX_SEARCH_SHARD),
    ("MAX_CHECKSUMS", MAX_CHECKSUMS),
]

CODES = [
    "bad_evidence", "lock_mismatch", "dep_mismatch", "tree_limit", "bad_file", "gone",
    "bad_tombstone", "unseen_stop", "bad_checksums", "release_refused", "release_wait",
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def table(source, columns, rows):
    lines = ["# source: " + source, "# columns: " + ", ".join(columns)]
    for row in rows:
        cells = [str(cell) for cell in row]
        assert len(cells) == len(columns), row
        lines.append("\t".join(cells))
    return ("\n".join(lines) + "\n").encode()


def fresh_result(now, newest, cosigned, size, saved, locked, max_age):
    if newest - now > WITNESS_SKEW:
        return "clock_skew"
    age = now - newest
    if max_age and age > max_age:
        return "trust_expired"
    if size < saved:
        return "rollback"
    if size < cosigned:
        return "older"
    if age <= ROLE_LIFE:
        return "ok"
    if locked and age <= ROLE_LIFE + STALE_GRACE:
        return "stale"
    return "trust_expired"


def tree_result(packages, depth, size, entries, mismatch):
    if mismatch:
        return "dep_mismatch"
    if packages > MAX_TREE_PACKAGES or depth > MAX_TREE_DEPTH or size > MAX_TREE_BYTES or entries > MAX_TREE_ENTRIES:
        return "tree_limit"
    return "ok"


NAME_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def sums_result(text, source):
    raw = text.encode()
    if len(raw) > MAX_CHECKSUMS or not raw or not raw.endswith(b"\n") or b"\r" in raw or b"\t" in raw:
        return "bad_checksums"
    lines = text[:-1].split("\n")
    if source:
        first = lines[0]
        digits = first[len("source sha256:"):]
        if not first.startswith("source sha256:") or len(digits) != 64 or set(digits) - set("0123456789abcdef"):
            return "bad_checksums"
        lines = lines[1:]
    if not lines:
        return "bad_checksums"
    names = []
    for line in lines:
        digest, gap, name = line[:64], line[64:66], line[66:]
        if len(digest) != 64 or set(digest) - set("0123456789abcdef") or gap != "  ":
            return "bad_checksums"
        if not 1 <= len(name) <= 100 or set(name) - NAME_OK:
            return "bad_checksums"
        names.append(name.encode())
    if names != sorted(set(names)):
        return "bad_checksums"
    return "ok"


def release_result(product, mode, key, bundle, advisory, highest, matches, jobs, builders, delay_passed):
    if not key:
        return "release_refused"
    if product in ("rtly", "rattleryd") and not bundle:
        return "release_refused"
    if advisory:
        return "release_refused"
    if mode != "install" and not highest:
        return "release_refused"
    need = 1 if product in ("rtly", "rattleryd") else 2
    if matches < need or (need == 2 and (jobs < 2 or builders < 2)):
        return "release_wait"
    if mode == "upgrade" and not delay_passed:
        return "release_wait"
    return "ok"


def source_result(first, second):
    bad = ("404", "429", "503", "hash")
    if first == "ok" or second == "ok":
        return "ok"
    if first == "404" and second == "404":
        return "tombstone"
    if first in bad and second in bad:
        return "unavailable"
    return "ok"


def cache_result(own, trusted, setting, proved, tier):
    if not proved:
        return "skip"
    if own or trusted:
        return "use"
    if setting and tier == "rechecked":
        return "use"
    return "skip"


def keep_lines(candidates):
    ordered = sorted(candidates, key=lambda c: (not c[1], c[0]))
    return sorted(ordered[:MAX_CACHE_LINES])


def build():
    files = {}
    files["constants.tsv"] = table(
        "spec/read.md constants table", ["name", "value"], CONSTANTS
    )

    owner_key = "sha256:" + sha(b"manifest acme/geometry 1.4.0")
    blob = b"theorem square : 2 + 2 = 4\n"
    blob_hash = sha(blob)
    other = b"-- old proof\n"
    other_hash = sha(other)
    tomb = canon({
        "entry": "sha256:" + sha(b"entry that ended the file"),
        "format": 1,
        "reason": "withdrawn",
        "tombstone": "rattlery.dev/tombstone/v1",
    })
    heads = ("owner/acme 3 sha256:" + sha(b"head of owner acme") + "\n").encode()
    cache_key = sha(b"cache key of acme/geometry")
    tree = {
        "notices.json": canon({
            "format": 1,
            "notices": [{"at": 1766188800, "id": "n1", "text": "Planned pause of uploads.", "url": "https://rattlery.dev/notices"}],
        }),
        "package/acme/geometry.json": canon({
            "format": 1,
            "more": False,
            "name": "acme/geometry",
            "publishers": ["key:acme"],
            "versions": [{
                "by": "key",
                "labels": [],
                "manifest": owner_key,
                "publish": 4,
                "rechecks": 1,
                "roles": ["proof", "source"],
                "state": "available",
                "version": "1.4.0",
            }],
        }),
        "owner/acme.json": canon({
            "format": 1,
            "keys": [
                {"id": "sha256:" + sha(b"key one"), "index": 1, "login": False},
                {"id": "sha256:" + sha(b"key two"), "index": 7, "login": True},
            ],
            "labels": [],
            "owner": "acme",
            "packages": ["geometry"],
            "rule": "key",
            "waiting": [],
        }),
        "search/ac.json": canon({
            "format": 1,
            "packages": [{"description": "Plane geometry with proofs", "name": "acme/geometry", "version": "1.4.0"}],
            "prefix": "ac",
        }),
        "cache/sha256/" + cache_key: canon({
            "format": 1,
            "key": "sha256:" + cache_key,
            "lines": [{"index": 4, "manifest": owner_key, "owner": "acme", "rechecks": 1}],
        }),
        "heads/sha256/" + sha(heads): heads,
        "log/seal": b"8",
        "blob/sha256/" + blob_hash: blob,
        "blob/sha256/" + other_hash: other,
        "blob/tombstone/sha256/" + other_hash: tomb,
    }
    for name, data in tree.items():
        files["tree/" + name] = data

    serve = []
    cases = [
        ("log/checkpoint", 200, "changing"),
        ("log/tile/0/000", 200, "changing"),
        ("chain/owner/acme/0", 200, "changing"),
        ("package/acme/geometry.json", 200, "changing"),
        ("heads/sha256/" + sha(heads), 200, "hash"),
        ("evidence/sha256/" + sha(b"x"), 200, "hash"),
        ("blob/sha256/" + blob_hash, 200, "blob"),
        ("blob/tombstone/sha256/" + other_hash, 200, "hash"),
        ("blob/sha256/" + sha(b"none"), 404, "hash"),
        ("log/tile/0/001", 404, "changing"),
        ("chain/owner/new/0", 404, "changing"),
        ("package/acme/new.json", 404, "changing"),
    ]
    for path, status, klass in cases:
        if status == 200:
            cache = "public, max-age=%d" % (CACHE_CHANGING if klass == "changing" else CACHE_BLOB)
        elif klass == "hash":
            cache = "public, max-age=%d" % CACHE_MISS
        else:
            cache = "no-store"
        kind = "application/octet-stream" if klass == "blob" and status == 200 else "-"
        disposition = "attachment" if kind != "-" else "-"
        serve.append((path, status, cache, kind, disposition))
    files["serve.tsv"] = table(
        "spec/read.md Serving", ["path", "status", "cache_control", "content_type", "disposition"], serve
    )

    day = 86400
    now = 1_800_000_000
    fresh = []
    for case, newest_off, cosigned, size, saved, locked, max_age in [
        ("new", 0, 0, 100, 100, 0, 0),
        ("exactly-life", ROLE_LIFE, 0, 100, 100, 0, 0),
        ("over-life", ROLE_LIFE + 1, 0, 100, 100, 0, 0),
        ("over-life-locked", ROLE_LIFE + 1, 0, 100, 100, 1, 0),
        ("exactly-grace", ROLE_LIFE + STALE_GRACE, 0, 100, 100, 1, 0),
        ("over-grace", ROLE_LIFE + STALE_GRACE + 1, 0, 100, 100, 1, 0),
        ("over-max-age", 2 * day, 0, 100, 100, 0, day),
        ("max-age-no-grace", ROLE_LIFE + 1, 0, 100, 100, 1, 2 * day),
        ("exactly-max-age", day, 0, 100, 100, 0, day),
        ("ahead-exactly", -WITNESS_SKEW, 0, 100, 100, 0, 0),
        ("ahead-over", -WITNESS_SKEW - 1, 0, 100, 100, 0, 0),
        ("below-timestamp", 0, 120, 100, 100, 0, 0),
        ("below-saved", 0, 0, 90, 100, 0, 0),
        ("equal-saved", 0, 100, 100, 100, 0, 0),
    ]:
        newest = now - newest_off
        fresh.append((case, now, newest, cosigned, size, saved, locked, max_age,
                      fresh_result(now, newest, cosigned, size, saved, locked, max_age)))
    files["fresh.tsv"] = table(
        "spec/read.md Freshness",
        ["case", "now", "newest", "cosigned", "size", "saved", "locked", "max_age", "want"],
        fresh,
    )

    rows = []
    for case, packages, depth, size, entries, mismatch in [
        ("small", 3, 2, 1000, 50, 0),
        ("packages-at", MAX_TREE_PACKAGES, 5, 1000, 50, 0),
        ("packages-over", MAX_TREE_PACKAGES + 1, 5, 1000, 50, 0),
        ("depth-at", 100, MAX_TREE_DEPTH, 1000, 50, 0),
        ("depth-over", 100, MAX_TREE_DEPTH + 1, 1000, 50, 0),
        ("bytes-at", 100, 5, MAX_TREE_BYTES, 50, 0),
        ("bytes-over", 100, 5, MAX_TREE_BYTES + 1, 50, 0),
        ("entries-at", 100, 5, 1000, MAX_TREE_ENTRIES, 0),
        ("entries-over", 100, 5, 1000, MAX_TREE_ENTRIES + 1, 0),
        ("mismatch", 3, 2, 1000, 50, 1),
        ("mismatch-over-limit", MAX_TREE_PACKAGES + 1, 2, 1000, 50, 1),
        ("one-name-two-versions", 2, 2, 1000, 50, 0),
    ]:
        rows.append((case, packages, depth, size, entries, mismatch, tree_result(packages, depth, size, entries, mismatch)))
    files["tree.tsv"] = table(
        "spec/read.md Dependency trees",
        ["case", "packages", "depth", "bytes", "entries", "mismatch", "want"],
        rows,
    )

    h1 = sha(b"archive one")
    h2 = sha(b"archive two")
    src = "sha256:" + sha(b"source tree")
    sums = []
    for case, text, source in [
        ("rtly-good", h1 + "  rtly_linux_amd64.tar\n" + h2 + "  rtly_linux_arm64.tar\n", 0),
        ("toolchain-good", "source " + src + "\n" + h1 + "  toolchain.tar\n", 1),
        ("toolchain-no-source", h1 + "  toolchain.tar\n", 1),
        ("rtly-with-source", "source " + src + "\n" + h1 + "  rtly.tar\n", 0),
        ("no-final-lf", h1 + "  rtly.tar", 0),
        ("blank-line", h1 + "  a\n\n" + h2 + "  b\n", 0),
        ("duplicate", h1 + "  a\n" + h2 + "  a\n", 0),
        ("out-of-order", h1 + "  b\n" + h2 + "  a\n", 0),
        ("carriage-return", h1 + "  a\r\n", 0),
        ("one-space", h1 + " a\n", 0),
        ("upper-hex", h1.upper() + "  a\n", 0),
        ("slash-name", h1 + "  dir/a\n", 0),
        ("tab", h1 + "\ta\n", 0),
        ("source-only", "source " + src + "\n", 1),
        ("empty", "", 0),
        ("name-100", h1 + "  " + "a" * 100 + "\n", 0),
        ("name-101", h1 + "  " + "a" * 101 + "\n", 0),
        ("upper-source", "source sha256:" + src[7:].upper() + "\n" + h1 + "  a\n", 1),
    ]:
        sums.append((case, int(source), text.replace("\r", "\\r").replace("\t", "\\t").replace("\n", "\\n"), sums_result(text, source)))
    files["sums.tsv"] = table(
        "spec/read.md checksums.txt; text has escapes for CR, TAB and LF",
        ["case", "source", "text", "want"],
        sums,
    )

    rel = []
    for case, product, mode, key, bundle, advisory, highest, matches, jobs, builders, delay in [
        ("rtly-good", "rtly", "upgrade", 1, 1, 0, 1, 1, 1, 1, 1),
        ("rtly-no-bundle", "rtly", "upgrade", 1, 0, 0, 1, 1, 1, 1, 1),
        ("rtly-no-match", "rtly", "upgrade", 1, 1, 0, 1, 0, 0, 0, 1),
        ("rtly-bad-key", "rtly", "upgrade", 0, 1, 0, 1, 1, 1, 1, 1),
        ("rtly-advisory", "rtly", "upgrade", 1, 1, 1, 1, 1, 1, 1, 1),
        ("rtly-not-highest", "rtly", "upgrade", 1, 1, 0, 0, 1, 1, 1, 1),
        ("rtly-inside-delay", "rtly", "upgrade", 1, 1, 0, 1, 1, 1, 1, 0),
        ("rtly-urgent", "rtly", "urgent", 1, 1, 0, 1, 1, 1, 1, 0),
        ("rtly-urgent-no-bundle", "rtly", "urgent", 1, 0, 0, 1, 1, 1, 1, 0),
        ("rtly-urgent-advisory", "rtly", "urgent", 1, 1, 1, 1, 1, 1, 1, 0),
        ("rattleryd-good", "rattleryd", "upgrade", 1, 1, 0, 1, 1, 1, 1, 1),
        ("toolchain-good", "toolchain", "install", 1, 0, 0, 0, 2, 2, 2, 0),
        ("toolchain-one-match", "toolchain", "install", 1, 0, 0, 0, 1, 1, 1, 0),
        ("toolchain-one-builder", "toolchain", "install", 1, 0, 0, 0, 2, 2, 1, 0),
        ("toolchain-one-job", "toolchain", "install", 1, 0, 0, 0, 2, 1, 2, 0),
        ("toolchain-bad-key", "toolchain", "install", 0, 0, 0, 0, 2, 2, 2, 0),
        ("toolchain-advisory", "toolchain", "install", 1, 0, 1, 0, 2, 2, 2, 0),
        ("checker-good", "checker", "install", 1, 0, 0, 0, 3, 3, 2, 0),
    ]:
        rel.append((case, product, mode, key, bundle, advisory, highest, matches, jobs, builders, delay,
                    release_result(product, mode, key, bundle, advisory, highest, matches, jobs, builders, delay)))
    files["release.tsv"] = table(
        "spec/read.md Releases",
        ["case", "product", "mode", "key", "bundle", "advisory", "highest", "matches", "jobs", "builders", "delay", "want"],
        rel,
    )

    inst = []
    for case, named, release, want in [
        ("named-and-good", 1, "ok", "ok"),
        ("not-named", 0, "ok", "release_refused"),
        ("named-waiting", 1, "release_wait", "release_wait"),
        ("named-refused", 1, "release_refused", "release_refused"),
        ("named-hash-differs", 1, "bad_file", "bad_file"),
    ]:
        inst.append((case, named, release, want))
    files["install.tsv"] = table(
        "spec/read.md Toolchain install; release is the result of Release, bad_file is a fetched archive of another hash",
        ["case", "named", "release", "want"],
        inst,
    )

    src_rows = []
    states = ["ok", "404", "429", "503", "hash"]
    for first in states:
        for second in states:
            src_rows.append(("%s-%s" % (first, second), first, second, source_result(first, second)))
    files["source.tsv"] = table(
        "spec/read.md Sources; the path is a blob that a verified manifest names",
        ["case", "first", "second", "want"],
        src_rows,
    )

    cache_rows = []
    for case, own, trusted, setting, proved, tier in [
        ("own", 1, 0, 0, 1, "published"),
        ("trusted", 0, 1, 0, 1, "published"),
        ("stranger-off", 0, 0, 0, 1, "published"),
        ("stranger-rechecked-off", 0, 0, 0, 1, "rechecked"),
        ("stranger-rechecked-on", 0, 0, 1, 1, "rechecked"),
        ("stranger-published-on", 0, 0, 1, 1, "published"),
        ("own-unproved", 1, 0, 1, 0, "rechecked"),
        ("trusted-unproved", 0, 1, 1, 0, "published"),
    ]:
        cache_rows.append((case, own, trusted, setting, proved, tier, cache_result(own, trusted, setting, proved, tier)))
    files["cache.tsv"] = table(
        "spec/read.md Cache hits",
        ["case", "own", "trusted", "setting", "proved", "tier", "want"],
        cache_rows,
    )

    lists = []
    for case, cands in [
        ("few", [(5, 0), (2, 1), (9, 0)]),
        ("at-cap", [(i, i % 2) for i in range(1, MAX_CACHE_LINES + 1)]),
        ("over-cap-matches-first", [(i, 1 if i > 20 else 0) for i in range(1, MAX_CACHE_LINES + 9)]),
        ("over-cap-no-match", [(i, 0) for i in range(1, MAX_CACHE_LINES + 4)]),
    ]:
        want = keep_lines(cands)
        lists.append((case, ",".join("%d:%d" % c for c in cands), ",".join(str(i) for i, _ in want)))
    files["cachelist.tsv"] = table(
        "spec/read.md Paths; candidates are index:match, want is the kept indexes ascending",
        ["case", "candidates", "want"],
        lists,
    )

    scen = [
        ("evidence-late-entry", "publish entry whose time is after the statement's life", "bad_evidence"),
        ("evidence-wrong-by", "publish evidence signed by a key the entry's by does not name", "bad_evidence"),
        ("lock-other-manifest", "lock names a manifest hash that differs from the entry's", "lock_mismatch"),
        ("file-wrong-hash", "a file whose bytes hash to another value than the manifest states", "bad_file"),
        ("tombstone-backed", "no source has the file and an entry stands behind the tombstone", "gone"),
        ("tombstone-unbacked", "no source has the file and no entry stands behind the tombstone", "bad_tombstone"),
        ("stop-above-size", "a stop entry above the cosigned size ends the key that signed the version", "unseen_stop"),
        ("blocked-not-operator", "a blocked tombstone whose entry is not by an operator key", "bad_tombstone"),
    ]
    files["scenarios.tsv"] = table(
        "spec/read.md Must be refused; a signed log is built by the module's test",
        ["case", "given", "want"],
        scen,
    )

    where = {
        "bad_evidence": ("Evidence", "scenarios.tsv", "evidence-late-entry"),
        "lock_mismatch": ("Package", "scenarios.tsv", "lock-other-manifest"),
        "dep_mismatch": ("Tree", "tree.tsv", "mismatch"),
        "tree_limit": ("Tree", "tree.tsv", "packages-over"),
        "bad_file": ("Package", "scenarios.tsv", "file-wrong-hash"),
        "gone": ("Package", "scenarios.tsv", "tombstone-backed"),
        "bad_tombstone": ("Package", "scenarios.tsv", "tombstone-unbacked"),
        "unseen_stop": ("Package", "scenarios.tsv", "stop-above-size"),
        "bad_checksums": ("ParseChecksums", "sums.tsv", "no-final-lf"),
        "release_refused": ("Release", "release.tsv", "rtly-no-bundle"),
        "release_wait": ("Release", "release.tsv", "toolchain-one-match"),
    }
    files["errors.tsv"] = table(
        "spec/read.md Errors",
        ["code", "function", "table", "case"],
        [(code,) + where[code] for code in CODES],
    )
    return files


def main():
    files = build()
    write = "--write" in sys.argv[1:]
    bad = 0
    for name, data in sorted(files.items()):
        path = HERE / name
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        elif not path.exists() or path.read_bytes() != data:
            print("differs: " + name)
            bad += 1
    known = {str(p.relative_to(HERE)).replace("\\", "/") for p in HERE.rglob("*") if p.is_file()}
    extra = known - set(files) - {"derive.py"}
    for name in sorted(extra):
        print("not derived: " + name)
        bad += 1
    sys.exit(1 if bad else 0)


main()
