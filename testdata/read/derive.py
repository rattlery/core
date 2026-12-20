"""Checks and writes the read vectors of testdata/read from the rules of spec/read.md.

python -I derive.py          check every file against an independent evaluation
python -I derive.py --write  write every file first
"""

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

HERE = Path(__file__).resolve().parent

RELEASE_DELAY = 86400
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
MAX_RELEASE_WALK = 64
ROLE_LIFE = 8 * 86400
STALE_GRACE = 30 * 86400
WITNESS_SKEW = 600

CONSTANTS = [
    ("RELEASE_DELAY", RELEASE_DELAY),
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
    ("MAX_RELEASE_WALK", MAX_RELEASE_WALK),
]

CODES = [
    "bad_evidence", "lock_mismatch", "dep_mismatch", "tree_limit", "bad_file", "gone",
    "bad_tombstone", "unseen_stop", "bad_checksums", "bad_format", "release_refused", "release_wait",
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


def test_key(name):
    seed = hashlib.sha512(b"rattlery hybrid test vector key " + name.encode()).digest()
    mldsa = MLDSA65PrivateKey.from_seed_bytes(seed[:32])
    ed = Ed25519PrivateKey.from_private_bytes(seed[32:])
    pub = mldsa.public_key().public_bytes_raw() + ed.public_key().public_bytes_raw()
    assert len(pub) == 1984
    return sha(b"mldsa65-ed25519\n" + pub), pub


def fresh_result(now, cosigntime, expires, locked, max_age):
    if cosigntime - now > WITNESS_SKEW:
        return "time_ahead"
    if max_age and now - cosigntime > max_age:
        return "trust_expired"
    limit = min(expires - 1, cosigntime + ROLE_LIFE)
    if now <= limit:
        return "ok"
    if locked and now <= limit + STALE_GRACE:
        return "stale"
    return "trust_expired"


def graph_shape(edges):
    nodes = {"r"}
    out = {}
    for edge in edges.split(","):
        a, b = edge.split(">")
        nodes |= {a, b}
        out.setdefault(a, []).append(b)
    state = {}
    visiting = set()

    def walk(node):
        if node in visiting:
            raise ValueError
        if node in state:
            return state[node]
        visiting.add(node)
        best = 1 + max([walk(n) for n in out.get(node, [])] or [0])
        visiting.discard(node)
        state[node] = best
        return best

    try:
        return len(nodes), walk("r")
    except ValueError:
        return len(nodes), MAX_TREE_DEPTH + 1


def graph_edges(spec):
    if spec == "-" or ">" in spec:
        return spec
    count = int(spec.split("+")[0])
    names = ["r"] + ["n%d" % i for i in range(1, count)]
    edges = [names[i] + ">" + names[i + 1] for i in range(count - 1)]
    edges.append("r>" + names[-1])
    return ",".join(edges)


def tree_result(packages, depth, size, entries, mismatch):
    if mismatch:
        return "dep_mismatch"
    if packages > MAX_TREE_PACKAGES or depth > MAX_TREE_DEPTH or size > MAX_TREE_BYTES or entries > MAX_TREE_ENTRIES:
        return "tree_limit"
    return "ok"


NAME_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
HEX = set("0123456789abcdef")


def sums_result(text, source):
    raw = text.encode()
    if len(raw) > MAX_CHECKSUMS or not raw or not raw.endswith(b"\n") or b"\r" in raw or b"\t" in raw:
        return "bad_checksums"
    lines = text[:-1].split("\n")
    if source:
        first = lines[0]
        digits = first[len("source sha256:"):]
        if not first.startswith("source sha256:") or len(digits) != 64 or set(digits) - HEX:
            return "bad_checksums"
        lines = lines[1:]
    if not lines:
        return "bad_checksums"
    names = []
    for line in lines:
        digest, gap, name = line[:64], line[64:66], line[66:]
        if len(digest) != 64 or set(digest) - HEX or gap != "  ":
            return "bad_checksums"
        if not 1 <= len(name) <= 100 or set(name) - NAME_OK:
            return "bad_checksums"
        names.append(name.encode())
    if names != sorted(set(names)):
        return "bad_checksums"
    return "ok"


def release_result(product, mode, key, bundle, advisory, reused, highest, keys, builders, age):
    if (product == "rtly") != (mode in ("upgrade", "urgent")):
        return "release_refused"
    if not key:
        return "release_refused"
    if product == "rtly" and not bundle:
        return "release_refused"
    if advisory or reused:
        return "release_refused"
    if mode != "install" and not highest:
        return "release_refused"
    need = 1 if product == "rtly" else 2
    if keys < need or (need == 2 and builders < 2):
        return "release_wait"
    if mode == "upgrade" and age < RELEASE_DELAY:
        return "release_wait"
    return "ok"


def install_result(releases):
    first_error = ""
    for outcome in releases[:MAX_RELEASE_WALK]:
        if outcome in ("unnamed", "missing"):
            continue
        if outcome == "ok":
            return "ok"
        first_error = first_error or outcome
    return first_error or "release_refused"


def source_result(first, second):
    if first == "ok" or second == "ok":
        return "ok"
    if first == "404" and second == "404":
        return "tombstone"
    return "unavailable"


def tomb_result(kind):
    return {"none": "unavailable", "garbage": "unavailable", "backed": "gone", "unbacked": "bad_tombstone"}[kind]


def cache_result(owner, proved, keymatch):
    if owner not in ("own", "trusted") or not proved or not keymatch:
        return "skip"
    return "use"


def keep_lines(indexes):
    return sorted(indexes)[:MAX_CACHE_LINES]


def serve_row(path, status):
    never = ("sha256/" in path and not path.startswith("cache/")) or path.startswith("key/")
    if status in (429, 503):
        cache = "no-store"
    elif status == 404:
        cache = "public, max-age=%d" % CACHE_MISS if never else "no-store"
    else:
        cache = "public, max-age=%d" % (CACHE_BLOB if never else CACHE_CHANGING)
    if path.startswith("blob/"):
        kind, disposition = "application/octet-stream", "attachment"
    else:
        disposition = "-"
        if path.endswith(".json"):
            kind = "application/json"
        elif path in ("log/checkpoint", "log/seal"):
            kind = "text/plain; charset=utf-8"
        else:
            kind = "application/octet-stream"
    if status != 200:
        kind = "-"
        disposition = "-"
    return (path, status, cache, kind, disposition)


def build():
    files = {}
    files["constants.tsv"] = table("spec/read.md constants table", ["name", "value"], CONSTANTS)

    id_one, pub_one = test_key("acme-one")
    id_two, pub_two = test_key("acme-two")
    manifest = "sha256:" + sha(b"manifest acme/geometry 1.4.0")
    blob = b"theorem square : 2 + 2 = 4\n"
    blob_hash = sha(blob)
    other = b"-- old proof\n"
    other_hash = sha(other)
    tomb = canon({
        "entry": "sha256:" + sha(b"entry that ended the file"),
        "format": 1,
        "reason": "withdrawn",
    })
    bucket = ("owner/acme 3 sha256:" + sha(b"head of owner acme") + "\n").encode()
    empty0 = "sha256:" + sha(b"")
    empty1 = "sha256:" + sha((empty0 + "\n").encode() * 256)
    name_hash = hashlib.sha256(b"owner/acme").digest()
    level1 = [empty0] * 256
    level1[name_hash[1]] = "sha256:" + sha(bucket)
    node = ("\n".join(level1) + "\n").encode()
    root_lines = [empty1] * 256
    root_lines[name_hash[0]] = "sha256:" + sha(node)
    root = ("\n".join(root_lines) + "\n").encode()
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
            "publishers": [{"bound": 1766188000, "publisher": "key:" + id_one, "since": 1766188000}],
            "rule": "key",
            "versions": [{
                "by": "key:" + id_one,
                "index": 4,
                "labels": [],
                "manifest": manifest,
                "publish": "sha256:" + sha(b"publish entry acme/geometry 1.4.0"),
                "state": "available",
                "version": "1.4.0",
                "withdrawn": False,
            }],
        }),
        "owner/acme.json": canon({
            "chain": "owner/acme",
            "format": 1,
            "keys": sorted([
                {"added": 1, "ends": 0, "id": id_one, "origin": "own", "since": 1766188000, "state": "in_force", "via": ""},
                {"added": 7, "ends": 0, "id": id_two, "origin": "login", "since": 1766188500, "state": "in_force", "via": ""},
            ], key=lambda k: k["id"]),
            "packages": [{"name": "acme/geometry", "rule": "key"}],
            "released": False,
            "reserved": False,
            "tag": "sha256:" + sha(b"login tag of acme"),
            "waiting": [],
        }),
        "search/ac.json": canon({
            "format": 1,
            "packages": [{"description": "Plane geometry with proofs", "name": "acme/geometry", "version": "1.4.0"}],
            "prefix": "ac",
        }),
        "cache/acme/sha256/" + cache_key: canon({
            "format": 1,
            "key": "sha256:" + cache_key,
            "lines": [{"index": 4, "manifest": manifest}],
            "owner": "acme",
        }),
        "key/" + id_one: pub_one,
        "key/" + id_two: pub_two,
        "heads/sha256/" + sha(bucket): bucket,
        "heads/sha256/" + sha(node): node,
        "heads/sha256/" + sha(root): root,
        "log/seal": b"8",
        "blob/sha256/" + blob_hash: blob,
        "blob/sha256/" + other_hash: other,
        "blob/tombstone/sha256/" + other_hash: tomb,
    }
    for name, data in tree.items():
        files["tree/" + name] = data

    serve = []
    for path, status in [
        ("log/checkpoint", 200),
        ("log/seal", 200),
        ("log/tile/0/0", 200),
        ("log/tile/0/1.p/3", 200),
        ("chain/owner/acme/0", 200),
        ("package/acme/geometry.json", 200),
        ("cache/acme/sha256/" + cache_key, 200),
        ("heads/sha256/" + sha(root), 200),
        ("evidence/sha256/" + sha(b"x"), 200),
        ("receipt/sha256/" + sha(b"y"), 200),
        ("key/" + id_one, 200),
        ("blob/sha256/" + blob_hash, 200),
        ("blob/tombstone/sha256/" + other_hash, 200),
        ("blob/sha256/" + sha(b"none"), 404),
        ("key/" + sha(b"none"), 404),
        ("log/tile/0/2", 404),
        ("chain/owner/new/0", 404),
        ("package/acme/new.json", 404),
        ("cache/acme/sha256/" + sha(b"none"), 404),
        ("package/acme/geometry.json", 429),
        ("blob/sha256/" + blob_hash, 503),
    ]:
        serve.append(serve_row(path, status))
    files["serve.tsv"] = table(
        "spec/read.md Serving", ["path", "status", "cache_control", "content_type", "disposition"], serve
    )

    day = 86400
    now = 1_800_000_000
    far = now + 100 * day
    fresh = []
    for case, cosign_off, expires, locked, max_age in [
        ("new", 0, far, 0, 0),
        ("exactly-life", ROLE_LIFE, far, 0, 0),
        ("over-life", ROLE_LIFE + 1, far, 0, 0),
        ("over-life-locked", ROLE_LIFE + 1, far, 1, 0),
        ("exactly-grace", ROLE_LIFE + STALE_GRACE, far, 1, 0),
        ("over-grace", ROLE_LIFE + STALE_GRACE + 1, far, 1, 0),
        ("expires-at-now", 0, now, 0, 0),
        ("expires-next-second", 0, now + 1, 0, 0),
        ("expires-early-locked", 0, now - 100, 1, 0),
        ("max-age-over", 2 * day, far, 0, day),
        ("max-age-exact", day, far, 0, day),
        ("max-age-no-grace", ROLE_LIFE + 1, far, 1, 2 * day),
        ("max-age-above-life", ROLE_LIFE + 1, far, 0, 20 * day),
        ("ahead-exactly", -WITNESS_SKEW, far, 0, 0),
        ("ahead-over", -WITNESS_SKEW - 1, far, 0, 0),
        ("ahead-and-old-max-age", -WITNESS_SKEW - 1, far, 0, 1),
    ]:
        cosign = now - cosign_off
        fresh.append((case, now, cosign, expires, locked, max_age,
                      fresh_result(now, cosign, expires, locked, max_age)))
    files["fresh.tsv"] = table(
        "spec/read.md Freshness",
        ["case", "now", "cosigntime", "expires", "locked", "max_age", "want"],
        fresh,
    )

    rows = []
    for case, edges, packages, depth, size, entries, mismatch in [
        ("root-only", "-", 1, 1, 1000, 50, 0),
        ("small", "-", 3, 2, 1000, 50, 0),
        ("packages-at", "-", MAX_TREE_PACKAGES, 5, 1000, 50, 0),
        ("packages-over", "-", MAX_TREE_PACKAGES + 1, 5, 1000, 50, 0),
        ("depth-at", "-", 100, MAX_TREE_DEPTH, 1000, 50, 0),
        ("depth-over", "-", 100, MAX_TREE_DEPTH + 1, 1000, 50, 0),
        ("bytes-at", "-", 100, 5, MAX_TREE_BYTES, 50, 0),
        ("bytes-over", "-", 100, 5, MAX_TREE_BYTES + 1, 50, 0),
        ("entries-at", "-", 100, 5, 1000, MAX_TREE_ENTRIES, 0),
        ("entries-over", "-", 100, 5, 1000, MAX_TREE_ENTRIES + 1, 0),
        ("mismatch", "-", 3, 2, 1000, 50, 1),
        ("mismatch-over-limit", "-", MAX_TREE_PACKAGES + 1, 2, 1000, 50, 1),
        ("one-name-two-versions", "-", 2, 2, 1000, 50, 0),
        ("dag-short-and-long", "r>a,a>b,b>c,r>c", 0, 0, 1000, 50, 0),
        ("dag-long-path-at-limit", "%d+short" % MAX_TREE_DEPTH, 0, 0, 1000, 50, 0),
        ("dag-long-path-over-limit", "%d+short" % (MAX_TREE_DEPTH + 1), 0, 0, 1000, 50, 0),
        ("cycle", "r>a,a>b,b>a", 0, 0, 1000, 50, 0),
    ]:
        edges = graph_edges(edges)
        if edges != "-":
            packages, depth = graph_shape(edges)
        rows.append((case, edges, packages, depth, size, entries, mismatch, tree_result(packages, depth, size, entries, mismatch)))
    files["tree.tsv"] = table(
        "spec/read.md Dependency trees",
        ["case", "edges", "packages", "depth", "bytes", "entries", "mismatch", "want"],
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
    for case, product, mode, key, bundle, advisory, reused, highest, keys, builders, age in [
        ("rtly-good", "rtly", "upgrade", 1, 1, 0, 0, 1, 1, 1, RELEASE_DELAY),
        ("rtly-delay-minus-one", "rtly", "upgrade", 1, 1, 0, 0, 1, 1, 1, RELEASE_DELAY - 1),
        ("rtly-no-bundle", "rtly", "upgrade", 1, 0, 0, 0, 1, 1, 1, RELEASE_DELAY),
        ("rtly-no-match", "rtly", "upgrade", 1, 1, 0, 0, 1, 0, 0, RELEASE_DELAY),
        ("rtly-bad-key", "rtly", "upgrade", 0, 1, 0, 0, 1, 1, 1, RELEASE_DELAY),
        ("rtly-advisory", "rtly", "upgrade", 1, 1, 1, 0, 1, 1, 1, RELEASE_DELAY),
        ("rtly-hash-reused", "rtly", "upgrade", 1, 1, 0, 1, 1, 1, 1, RELEASE_DELAY),
        ("rtly-not-highest", "rtly", "upgrade", 1, 1, 0, 0, 0, 1, 1, RELEASE_DELAY),
        ("rtly-urgent", "rtly", "urgent", 1, 1, 0, 0, 1, 1, 1, 0),
        ("rtly-urgent-no-bundle", "rtly", "urgent", 1, 0, 0, 0, 1, 1, 1, 0),
        ("rtly-urgent-advisory", "rtly", "urgent", 1, 1, 1, 0, 1, 1, 1, 0),
        ("rtly-install", "rtly", "install", 1, 1, 0, 0, 1, 1, 1, RELEASE_DELAY),
        ("toolchain-upgrade", "toolchain", "upgrade", 1, 0, 0, 0, 1, 2, 2, RELEASE_DELAY),
        ("toolchain-good", "toolchain", "install", 1, 0, 0, 0, 0, 2, 2, 0),
        ("toolchain-one-match", "toolchain", "install", 1, 0, 0, 0, 0, 1, 1, 0),
        ("toolchain-one-builder", "toolchain", "install", 1, 0, 0, 0, 0, 2, 1, 0),
        ("toolchain-one-key", "toolchain", "install", 1, 0, 0, 0, 0, 1, 2, 0),
        ("toolchain-bad-key", "toolchain", "install", 0, 0, 0, 0, 0, 2, 2, 0),
        ("toolchain-advisory", "toolchain", "install", 1, 0, 1, 0, 0, 2, 2, 0),
        ("toolchain-hash-reused", "toolchain", "install", 1, 0, 0, 1, 0, 2, 2, 0),
        ("checker-good", "checker", "install", 1, 0, 0, 0, 0, 3, 2, 0),
    ]:
        rel.append((case, product, mode, key, bundle, advisory, reused, highest, keys, builders, age,
                    release_result(product, mode, key, bundle, advisory, reused, highest, keys, builders, age)))
    files["release.tsv"] = table(
        "spec/read.md Releases; keys and builders count the re-checks that count (job key, match, same hash, product and version)",
        ["case", "product", "mode", "key", "bundle", "advisory", "reused", "highest", "keys", "builders", "age", "want"],
        rel,
    )

    inst = []
    for case, releases in [
        ("named-and-good", ["ok"]),
        ("none-names-it", ["unnamed", "unnamed"]),
        ("empty-chain", []),
        ("newest-waiting", ["release_wait"]),
        ("newest-refused", ["release_refused"]),
        ("newest-refused-older-good", ["release_refused", "ok"]),
        ("newest-unnamed-older-good", ["unnamed", "ok"]),
        ("checksums-missing-older-good", ["missing", "ok"]),
        ("wait-then-refused", ["release_wait", "release_refused"]),
        ("refused-then-wait", ["release_refused", "release_wait"]),
        ("walk-cap", ["unnamed"] * MAX_RELEASE_WALK + ["ok"]),
        ("last-in-walk", ["unnamed"] * (MAX_RELEASE_WALK - 1) + ["ok"]),
    ]:
        inst.append((case, ",".join(releases) or "-", install_result(releases)))
    files["install.tsv"] = table(
        "spec/read.md Toolchain install; releases newest first, each the result of Release or unnamed or missing",
        ["case", "releases", "want"],
        inst,
    )

    src_rows = []
    states = ["ok", "404", "429", "503", "hash"]
    for first in states:
        for second in states:
            src_rows.append(("%s-%s" % (first, second), first, second, source_result(first, second)))
    files["source.tsv"] = table(
        "spec/read.md Sources; the final answers of two sources for a blob that a verified manifest names",
        ["case", "first", "second", "want"],
        src_rows,
    )

    files["tomb.tsv"] = table(
        "spec/read.md Sources; every source answered 404 for the blob",
        ["case", "tombstone", "want"],
        [(kind, kind, tomb_result(kind)) for kind in ["none", "garbage", "backed", "unbacked"]],
    )

    cache_rows = []
    for owner in ["own", "trusted", "stranger"]:
        for proved in (1, 0):
            for keymatch in (1, 0):
                cache_rows.append(("%s-%s-%s" % (owner, "proved" if proved else "unproved", "key" if keymatch else "wrongkey"),
                                   owner, proved, keymatch, cache_result(owner, proved, keymatch)))
    files["cache.tsv"] = table(
        "spec/read.md Cache hits",
        ["case", "owner", "proved", "keymatch", "want"],
        cache_rows,
    )

    lists = []
    for case, cands in [
        ("few", [5, 2, 9]),
        ("at-cap", list(range(1, MAX_CACHE_LINES + 1))),
        ("over-cap", list(range(MAX_CACHE_LINES + 8, 0, -1))),
    ]:
        lists.append((case, ",".join(str(i) for i in cands), ",".join(str(i) for i in keep_lines(cands))))
    files["cachelist.tsv"] = table(
        "spec/read.md Paths; candidates are the log indexes of one owner, want is the kept indexes ascending",
        ["case", "candidates", "want"],
        lists,
    )

    scen = [
        ("evidence-late-entry", "publish entry whose time is after the statement's life", "bad_evidence"),
        ("evidence-wrong-by", "publish evidence signed by a key the entry's by does not name", "bad_evidence"),
        ("lock-other-manifest", "lock names a manifest hash that differs from the entry's", "lock_mismatch"),
        ("file-wrong-size", "a file whose bytes hash to the manifest's value and whose size differs", "bad_file"),
        ("stop-above-size", "a stop entry above the cosigned size ends the key that signed the version", "unseen_stop"),
        ("blocked-not-operator", "a blocked tombstone whose entry is not by an operator key", "bad_tombstone"),
        ("display-unknown-format", "a package file whose format member is 2", "bad_format"),
        ("delayed-no-seal", "a delayed entry with no proved seal, treated as in force", "refused"),
        ("wrong-map-file", "a heads file that is not the one the status role names", "refused"),
        ("cache-line-not-in-chain", "a cache line whose manifest the owner's chain does not hold", "refused"),
        ("tombstone-while-served", "a file refused for a tombstone while a source serves it with its hash", "refused"),
        ("recheck-by-release-key", "a recheck asked by the release key counted for a toolchain release", "refused"),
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
        "bad_file": ("Package", "scenarios.tsv", "file-wrong-size"),
        "gone": ("Package", "tomb.tsv", "backed"),
        "bad_tombstone": ("Package", "tomb.tsv", "unbacked"),
        "unseen_stop": ("Package", "scenarios.tsv", "stop-above-size"),
        "bad_checksums": ("ParseChecksums", "sums.tsv", "no-final-lf"),
        "bad_format": ("Display", "scenarios.tsv", "display-unknown-format"),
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
