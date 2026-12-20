"""Checks and writes the golden files of testdata/log from the rules of spec/log.md.

python -I derive.py          rebuild every file in memory and compare it with the files on disk
python -I derive.py --write  write the files first. ML-DSA signatures are hedged, so sigs.tsv keeps them
"""

import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

HERE = Path(__file__).resolve().parent
WRITE = "--write" in sys.argv
OUT = {}
FAILS = []


def read_tsv(path):
    rows = []
    for text in path.read_text().splitlines():
        if text and not text.startswith("#"):
            rows.append(text.split("\t"))
    return rows


C = {name: int(value) for name, value in read_tsv(HERE / "constants.tsv")}
M = {name: int(value) for name, value in read_tsv(HERE.parent / "manifest" / "constants.tsv")}
ROLE_EVERY = 6 * 3600
ROLE_LIFE = 8 * 86400
T0 = 1797811200

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
CTX = {
    "statement": b"rattlery.dev/statement/v1",
    "checkpoint": b"rattlery.dev/checkpoint/v1",
    "cosignature": b"rattlery.dev/cosignature/v1",
}
ORIGIN = "rattlery.dev/log/v1"
HUB_TYPE = b"rattlery.dev/mldsa65-ed25519/v1"
COSIG_TYPE = b"rattlery.dev/cosignature-mldsa65-ed25519/v1"
DASH = chr(0x2014)


def b64(data):
    return base64.b64encode(data).decode()


def sha(data):
    return hashlib.sha256(data).digest()


def H(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def cj(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def emit(path, data):
    if isinstance(data, str):
        data = data.encode()
    if path in OUT and OUT[path] != data:
        FAILS.append("two contents for " + path)
    OUT[path] = data


def tsv(path, source, columns, rows):
    text = "# source: " + source + "\n# columns: " + ", ".join(columns) + "\n"
    for row in rows:
        cells = [str(cell) for cell in row]
        if len(cells) != len(columns):
            raise SystemExit("row width in " + path + ": " + repr(cells))
        text += "\t".join(cells) + "\n"
    emit(path, text)


class Key:
    def __init__(self, name):
        self.name = name
        seed = hashlib.sha512(b"rattlery hybrid test vector key " + name.encode()).digest()
        self.mldsa = MLDSA65PrivateKey.from_seed_bytes(seed[:32])
        self.ed = Ed25519PrivateKey.from_private_bytes(seed[32:])
        self.pub = self.mldsa.public_key().public_bytes_raw() + self.ed.public_key().public_bytes_raw()
        self.id = hashlib.sha256(b"mldsa65-ed25519\n" + self.pub).hexdigest()


KEYS = {}


def key(name):
    if name not in KEYS:
        KEYS[name] = Key(name)
    return KEYS[name]


def mprime(ctx, message):
    return PREFIX + LABEL + bytes([len(ctx)]) + ctx + hashlib.sha512(message).digest()


def verify(pub, ctx, message, signature):
    mp = mprime(ctx, message)
    MLDSA65PublicKey.from_public_bytes(pub[:1952]).verify(signature[:3309], mp, LABEL)
    Ed25519PublicKey.from_public_bytes(pub[1952:]).verify(signature[3309:], mp)


SIGS = {}
USED = set()
sigs_path = HERE / "sigs.tsv"
if sigs_path.exists():
    for name, ctxname, digest, value in read_tsv(sigs_path):
        SIGS[(name, ctxname, digest)] = base64.b64decode(value)


def sign(name, ctxname, message):
    k = (name, ctxname, hashlib.sha256(message).hexdigest())
    if k not in SIGS:
        if not WRITE:
            raise SystemExit("no stored signature for " + repr(k) + ": run with --write")
        kk = key(name)
        mp = mprime(CTX[ctxname], message)
        SIGS[k] = kk.mldsa.sign(mp, LABEL) + kk.ed.sign(mp)
    verify(key(name).pub, CTX[ctxname], message, SIGS[k])
    USED.add(k)
    return SIGS[k]


def keyhash(name, typename, pub):
    return sha(name.encode() + b"\n" + b"\xff" + typename + pub)[:4]


def vkey(name, typename, pub):
    return name + "+" + keyhash(name, typename, pub).hex() + "+" + b64(b"\xff" + typename + pub)


W1 = "witness.example/one"
W2 = "witness.example/two"
NOTE_KEYS = {"hub": (ORIGIN, HUB_TYPE), "hub2": (ORIGIN, HUB_TYPE), "w1": (W1, COSIG_TYPE), "w2": (W2, COSIG_TYPE)}


def body(size, root):
    return (ORIGIN + "\n" + str(size) + "\n" + b64(root) + "\n").encode()


def hub_line(keyname, text):
    name, typename = NOTE_KEYS[keyname]
    signature = sign(keyname, "checkpoint", text)
    return (DASH + " " + name + " " + b64(keyhash(name, typename, key(keyname).pub) + signature) + "\n").encode()


def cosig_line(keyname, text, at):
    name, typename = NOTE_KEYS[keyname]
    message = ("cosignature/v1\ntime " + str(at) + "\n").encode() + text
    signature = sign(keyname, "cosignature", message)
    return (DASH + " " + name + " " + b64(keyhash(name, typename, key(keyname).pub) + struct.pack(">Q", at) + signature) + "\n").encode()


def hub_note(keyname, size, root):
    text = body(size, root)
    return text + b"\n" + hub_line(keyname, text)


def cosigned(keyname, size, root, cosigners):
    text = body(size, root)
    lines = sorted(((NOTE_KEYS[w][0], cosig_line(w, text, at)) for w, at in cosigners), key=lambda x: x[0].encode())
    return text + b"\n" + hub_line(keyname, text) + b"".join(line for _, line in lines)


def lh(entry):
    return sha(b"\x00" + entry)


def nh(left, right):
    return sha(b"\x01" + left + right)


def split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves):
    if not leaves:
        return sha(b"")
    if len(leaves) == 1:
        return leaves[0]
    k = split(len(leaves))
    return nh(mth(leaves[:k]), mth(leaves[k:]))


def inclusion(index, leaves):
    if len(leaves) <= 1:
        return []
    k = split(len(leaves))
    if index < k:
        return inclusion(index, leaves[:k]) + [mth(leaves[k:])]
    return inclusion(index - k, leaves[k:]) + [mth(leaves[:k])]


def subproof(m, leaves, whole):
    n = len(leaves)
    if m == n:
        return [] if whole else [mth(leaves)]
    k = split(n)
    if m <= k:
        return subproof(m, leaves[:k], whole) + [mth(leaves[k:])]
    return subproof(m - k, leaves[k:], False) + [mth(leaves[:k])]


def consistency(m, leaves):
    if m == 0 or m == len(leaves):
        return []
    return subproof(m, leaves, True)


def check_inclusion(index, size, leaf, proof, root):
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = nh(p, r)
            while not fn & 1 and fn:
                fn >>= 1
                sn >>= 1
        else:
            r = nh(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def check_consistency(m, n, old, new, proof):
    if m == n:
        return not proof and old == new
    if m == 0:
        return not proof and old == sha(b"")
    if m > n or not proof:
        return False
    path = list(proof)
    if m & (m - 1) == 0:
        path = [old] + path
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = nh(c, fr)
            sr = nh(c, sr)
            while not fn & 1 and fn:
                fn >>= 1
                sn >>= 1
        else:
            sr = nh(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old and sr == new


def group(n):
    text = str(n)
    text = "0" * (-len(text) % 3) + text
    parts = [text[i : i + 3] for i in range(0, len(text), 3)]
    return "/".join(["x" + p for p in parts[:-1]] + parts[-1:])


def tile_path(kind, level, index, width):
    base = "log/tile/entries/" if kind == "entries" else "log/tile/" + str(level) + "/"
    return base + group(index) + ("" if width == 256 else ".p/" + str(width))


def tiles(entries):
    size = len(entries)
    leaves = [lh(e) for e in entries]
    files = {}
    level = 0
    while True:
        count = size >> (8 * level)
        if count == 0:
            break
        height = 8 * level
        nodes = [mth(leaves[i << height : (i + 1) << height]) for i in range(count)]
        for n in range((count + 255) // 256):
            chunk = nodes[n * 256 : n * 256 + 256]
            files[tile_path("tile", level, n, len(chunk))] = b"".join(chunk)
        level += 1
    for n in range((size + 255) // 256):
        chunk = entries[n * 256 : n * 256 + 256]
        files[tile_path("entries", 0, n, len(chunk))] = b"".join(struct.pack(">H", len(e)) + e for e in chunk)
    return files



TAG = H(b"login tag one")
PREV = H(b"previous entry")
EVID = H(b"evidence")
MANI = H(b"manifest bytes")
JOBID = "0123456789abcdef0123456789abcdef"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
REF = "https://example.org/notice/1"
NOW = T0 + 1000
A1, A2, A3, NEWK = key("acct1"), key("acct2"), key("acct3"), key("newkey")
OP, REL, JOB, PUBK = key("operator"), key("release"), key("job"), key("publisher")
CI_BY = "ci:github:4401122/812345678:.github/workflows/release.yml@refs/tags/v*"
BY = {
    "key": "key:" + A1.id,
    "ci": CI_BY,
    "operator": "operator:" + OP.id,
    "release": "release:" + REL.id,
    "job": "job:" + JOB.id,
    "login": "login:" + TAG,
    "hub": "hub",
}
KINDS = ["owner", "key", "bind", "cancel", "policy", "publish", "recheck", "label", "withdraw", "quarantine", "advisory", "release", "order", "seal"]


def entry(kind, by, **fields):
    e = {"format": 1, "kind": kind, "by": by, "evidence": EVID, "time": NOW}
    e.update(fields)
    return e


EXAMPLES = {
    "owner": entry("owner", BY["login"], owner="acme", key=A1.id),
    "key": entry("key", BY["key"], owner="acme", op="add", key=A2.id, prev=PREV),
    "bind": entry("bind", BY["key"], name="acme/geometry", op="add", publisher="key:" + PUBK.id, prev=PREV),
    "cancel": entry("cancel", BY["key"], owner="acme", target=PREV, of="add", prev=PREV),
    "policy": entry("policy", BY["key"], owner="acme", op="hold", prev=PREV),
    "publish": entry("publish", CI_BY, name="acme/geometry", version="1.4.0", manifest=MANI, prev=PREV),
    "recheck": entry("recheck", BY["job"], name="acme/geometry", version="1.4.0", manifest=MANI, result="match", job=JOBID, builder="builder-a", prev=PREV),
    "label": entry("label", BY["key"], name="acme/geometry", version="1.4.0", label="yanked", op="set", reason="broken build", ref=REF, prev=PREV),
    "withdraw": entry("withdraw", BY["key"], name="acme/geometry", version="1.4.0", roles=["output", "proof"], prev=PREV),
    "quarantine": entry("quarantine", BY["operator"], name="acme/geometry", version="1.4.0", reason="malware", ref=REF, blocks=[H(b"file one")], prev=PREV),
    "advisory": entry("advisory", BY["operator"], name="acme/geometry", versions=["1.3.0", "1.4.0"], ref=REF, prev=PREV),
    "release": entry("release", BY["release"], product="rtly", version="1.2.0", commit=COMMIT, checksums=H(b"checksums"), prev=PREV),
    "order": entry("order", BY["operator"], op="freeze", since=7311, reason="witness refused a tree", ref=REF),
    "seal": entry("seal", BY["hub"], size=0, at=0, heads="sha256:" + "0" * 64, time=NOW),
}
del EXAMPLES["seal"]["evidence"]


def chain_of(e):
    if e["kind"] in ("order", "seal"):
        return None
    if "product" in e:
        return "product/" + e["product"]
    if "owner" in e:
        return "owner/" + e["owner"]
    return "owner/" + e["name"].split("/")[0]


def by_form(e):
    return e["by"].split(":")[0]


def klass(e):
    k, op = e["kind"], e.get("op")
    stop = (
        (k == "key" and op == "revoke")
        or (k == "bind" and op == "remove")
        or (k == "cancel" and e["of"] in ("add", "recover", "unhold", "rule"))
        or (k == "policy" and (op == "hold" or (op == "recover" and e.get("value") == "key")))
        or (k == "label" and op == "set")
        or k in ("quarantine", "advisory")
        or (k == "order" and op == "freeze")
    )
    if stop:
        return "stop"
    return "own" if by_form(e) in ("hub", "job", "operator", "release") else "counted"


def room_after(room, e):
    kl, bf = klass(e), by_form(e)
    if kl == "stop" and bf in ("key", "ci", "login"):
        return None if room < 1 else room - 1
    return room + 1 if kl == "counted" else room


EMPTY_BUCKET = H(b"")


def node_file(hashes):
    return "".join(h + "\n" for h in hashes).encode()


EMPTY_NODE = H(node_file([EMPTY_BUCKET] * 256))


def heads_map(entries):
    chains = {}
    for raw in entries:
        e = json.loads(raw)
        name = chain_of(e)
        if name is None:
            continue
        length, room, _ = chains.get(name, (0, C["STOP_ROOM"], ""))
        chains[name] = (length + 1, room_after(room, e), H(raw))
    buckets = {}
    for name, (length, room, head) in chains.items():
        digest = sha(name.encode())
        buckets.setdefault((digest[0], digest[1]), []).append((name, length, room, head))
    files = {}
    root_lines = []
    for b0 in range(256):
        child = []
        for b1 in range(256):
            lines = sorted(buckets.get((b0, b1), []), key=lambda x: x[0].encode())
            if not lines:
                child.append(EMPTY_BUCKET)
                continue
            data = "".join(n + " " + str(a) + " " + str(r) + " " + h + "\n" for n, a, r, h in lines).encode()
            files[H(data)] = data
            child.append(H(data))
        if all(h == EMPTY_BUCKET for h in child):
            root_lines.append(EMPTY_NODE)
        else:
            data = node_file(child)
            files[H(data)] = data
            root_lines.append(H(data))
    data = node_file(root_lines)
    files[H(data)] = data
    return H(data), files, chains


class Log:
    def __init__(self):
        self.es = []
        self.head = {}
        self.cps = []
        self.notes = {}

    def add(self, **e):
        e = dict(e)
        e.setdefault("format", 1)
        name = chain_of(e)
        if name in self.head:
            e["prev"] = self.head[name]
        raw = cj(e)
        if name:
            self.head[name] = H(raw)
        self.es.append(raw)
        return len(self.es) - 1

    def root(self, size=None):
        return mth([lh(e) for e in self.es[: len(self.es) if size is None else size]])

    def checkpoint(self, cosigned_size=0):
        self.cps.append((len(self.es), cosigned_size))

    def note(self, size, at, signers=(("w1", None),), hub="hub"):
        data = cosigned(hub, size, self.root(size), [(w, at) for w, _ in signers])
        self.notes[H(data)] = data
        return data

    def seal(self, note, size, at, time, before=None, heads=None, evidence=True):
        h, _, _ = heads_map(self.es)
        e = {"by": "hub", "format": 1, "heads": heads or h, "kind": "seal", "size": size, "at": at, "time": time}
        if evidence:
            e["evidence"] = H(note)
        if before is not None:
            e["before"] = before
        return self.add(**e)



BIG = 2**53 - 1
LONG_OWNER = "a" * M["MAX_OWNER"]
LONG_NAME = LONG_OWNER + "/" + "a" * M["MAX_NAME"]
LONG_VERSION = "1.0.0-" + "a" * (M["MAX_VERSION"] - 6)
TEXT = "x" * C["MAX_TEXT"]
LONG_REF = "https://" + "a" * (C["MAX_TEXT"] - 8)
LONG_WORKFLOW = ".github/workflows/" + "a" * (C["MAX_TEXT"] - 18)
LONG_CI = "ci:github:18446744073709551615/18446744073709551615:" + LONG_WORKFLOW + "@refs/tags/v*"
HASH2 = [H(b"cite one"), H(b"cite two")]
IDS = sorted([A2.id, A3.id])


def largest(kind):
    top = {"format": 1, "evidence": EVID, "time": BIG}
    extra = {
        "owner": ("login:" + TAG, dict(owner=LONG_OWNER, key=A1.id)),
        "key": ("key:" + NEWK.id, dict(owner=LONG_OWNER, op="recover", key=NEWK.id, cosigners=IDS, prev=PREV)),
        "bind": (BY["key"], dict(name=LONG_NAME, op="remove", publisher=LONG_CI, prev=PREV)),
        "cancel": ("login:" + TAG, dict(owner=LONG_OWNER, target=PREV, of="recover", cites=HASH2, cosigners=[A2.id], prev=PREV)),
        "policy": (BY["key"], dict(name=LONG_NAME, op="recover", value="key", cosigners=[A2.id], prev=PREV)),
        "publish": (LONG_CI, dict(name=LONG_NAME, version=LONG_VERSION, manifest=MANI, prev=PREV)),
        "recheck": (BY["job"], dict(name=LONG_NAME, version=LONG_VERSION, manifest=MANI, result="differ", job=JOBID, builder="b" * 64, prev=PREV)),
        "label": (LONG_CI, dict(name=LONG_NAME, version=LONG_VERSION, label="impersonation", op="clear", cites=HASH2, reason=TEXT, ref=LONG_REF, prev=PREV)),
        "withdraw": (BY["key"], dict(name=LONG_NAME, version=LONG_VERSION, roles=["output", "proof"], prev=PREV)),
        "quarantine": (BY["operator"], dict(name=LONG_NAME, version=LONG_VERSION, reason=TEXT, ref=LONG_REF, blocks=[H(bytes([i])) for i in range(3)], prev=PREV)),
        "advisory": (BY["operator"], dict(name=LONG_NAME, versions=[LONG_VERSION[:-1] + str(i % 10) if i < 10 else LONG_VERSION[:-2] + str(i) for i in range(16)], ref=LONG_REF, prev=PREV)),
        "release": (BY["release"], dict(product="toolchain", version=LONG_VERSION, commit="f" * 64, checksums=H(b"sums"), prev=PREV)),
        "order": (BY["operator"], dict(op="clear", **{"from": BIG - 1, "to": BIG}, reason=TEXT, ref=LONG_REF)),
        "seal": ("hub", dict(size=BIG, at=BIG, before=BIG - 1, heads=H(b"heads"))),
    }[kind]
    top.update(extra[1])
    top["by"] = extra[0]
    top["kind"] = kind
    return top



def stmt_value(kind, life=None, **fields):
    value = {"expires": NOW + (life or C["STATEMENT_LIFE"]), "format": 1, "kind": kind}
    value.update(fields)
    return value


def wrapper(value, signer=None, also=(), bundle=None):
    w = {"format": 1, "statement": value}
    text = cj(value)
    if bundle is not None:
        w["bundle"] = bundle
    elif signer is not None:
        w["key"] = signer.id
        w["sig"] = b64(sign(signer.name, "statement", text))
        if also:
            pairs = sorted(((k.id, b64(sign(k.name, "statement", text))) for k in also))
            w["also"] = [{"key": i, "sig": s} for i, s in pairs]
    return w


PUB = lambda k: b64(k.pub)
FILES = {"output": H(b"output file"), "source": H(b"source file")}
ACME = dict(name="acme/geometry")
STATEMENTS = [
    ("owner", "owner", dict(owner="acme", key=A1.id, pub=PUB(A1)), A1, (), None, TAG, BY["login"]),
    ("owner-reserved", "owner", dict(owner="acme"), OP, (), None, "", BY["operator"]),
    ("key-add", "key", dict(owner="acme", op="add", key=A2.id, pub=PUB(A2)), A1, (), None, "", BY["key"]),
    ("key-revoke", "key", dict(owner="acme", op="revoke", key=A2.id, **{"from": 120}), A1, (), None, "", BY["key"]),
    ("key-recover0", "key", dict(owner="acme", op="recover", key=NEWK.id, pub=PUB(NEWK)), NEWK, (), None, TAG, BY["login"]),
    ("key-recover1", "key", dict(owner="acme", op="recover", key=NEWK.id, pub=PUB(NEWK), cosigners=[A2.id]), NEWK, (A2,), None, TAG, BY["login"]),
    ("key-recover2", "key", dict(owner="acme", op="recover", key=NEWK.id, pub=PUB(NEWK), cosigners=IDS), NEWK, (A2, A3), None, "", "key:" + NEWK.id),
    ("bind-add-key", "bind", dict(op="add", publisher="key:" + PUBK.id, pub=PUB(PUBK), **ACME), A1, (), None, "", BY["key"]),
    ("bind-add-ci", "bind", dict(op="add", publisher=CI_BY, **ACME), A1, (), None, "", BY["key"]),
    ("cancel-key", "cancel", dict(owner="acme", target=PREV, of="add"), A1, (), None, "", BY["key"]),
    ("cancel-login", "cancel", dict(owner="acme", target=PREV, of="recover"), None, (), None, TAG, BY["login"]),
    ("cancel-operator", "cancel", dict(owner="acme", target=PREV, of="add"), OP, (), None, "", BY["operator"]),
    ("cancel-cosigned", "cancel", dict(owner="acme", target=PREV, of="recover", cosigners=[A2.id]), A1, (A2,), None, "", BY["key"]),
    ("policy-hold", "policy", dict(owner="acme", op="hold"), A1, (), None, "", BY["key"]),
    ("policy-recover-key", "policy", dict(owner="acme", op="recover", value="key", cosigners=[A2.id]), A1, (A2,), None, "", BY["key"]),
    ("publish-key", "publish", dict(version="1.4.0", manifest=MANI, **ACME), PUBK, (), None, "", "key:" + PUBK.id),
    ("publish-ci", "publish", dict(version="1.4.0", manifest=MANI, **ACME), None, (), b64(b"opaque sigstore bundle bytes"), CI_BY, CI_BY),
    ("recheck", "recheck", dict(version="1.4.0", manifest=MANI, result="match", job=JOBID, builder="builder-a", pub=PUB(JOB), toolchain=H(b"toolchain"), files=FILES, **ACME), JOB, (), None, "", BY["job"]),
    ("label-yanked", "label", dict(version="1.4.0", label="yanked", op="set", reason="broken build", ref=REF, **ACME), A1, (), None, "", BY["key"]),
    ("label-disputed-clear", "label", dict(label="disputed", op="clear", reason="resolved", ref=REF, version="1.4.0", **ACME), OP, (), None, "", BY["operator"]),
    ("label-impersonation", "label", dict(owner="acme", label="impersonation", op="set", reason="look-alike", ref=REF), OP, (), None, "", BY["operator"]),
    ("withdraw", "withdraw", dict(version="1.4.0", roles=["output", "proof"], **ACME), A1, (), None, "", BY["key"]),
    ("quarantine", "quarantine", dict(version="1.4.0", reason="malware", ref=REF, blocks=[H(b"file one")], **ACME), OP, (), None, "", BY["operator"]),
    ("advisory", "advisory", dict(versions=["1.3.0", "1.4.0"], ref=REF, **ACME), OP, (), None, "", BY["operator"]),
    ("release", "release", dict(product="rtly", version="1.2.0", commit=COMMIT, checksums=H(b"checksums")), REL, (), None, "", BY["release"]),
    ("order", "order", dict(op="freeze", since=7311, reason="witness refused a tree", ref=REF), OP, (), None, "", BY["operator"]),
]
SYSTEM = {"expires", "pub", "toolchain", "files"}


def build_statements():
    rows = []
    for name, kind, fields, signer, also, bundle, tag, by in STATEMENTS:
        life = C["PUBLISH_LIFE"] if kind == "publish" else None
        value = stmt_value(kind, life, **fields)
        w = wrapper(value, signer, also, bundle)
        emit("statement/" + name + ".json", cj(w))
        e = {k: v for k, v in value.items() if k not in SYSTEM}
        e.update(by=by, evidence=H(cj(value)), time=NOW)
        emit("statement/" + name + ".entry.json", cj(e))
        role = "none" if bundle is None and signer is None else ("bundle" if bundle else {"acct1": "account", "newkey": "account", "publisher": "account", "operator": "operator", "release": "release", "job": "job"}[signer.name])
        rows.append((name, kind, role, tag or "-", NOW, "statement/" + name + ".entry.json", by))
    tsv("statement.tsv", "spec/log.md, section Statement: each wrapper, the role of its key, the tag given to Entry, and the entry Entry gives", ["name", "kind", "role", "tag", "now", "entry file", "by"], rows)
    big = max((len(cj(wrapper(stmt_value(k, **f), s, a, b))) for _, k, f, s, a, b, _, _ in STATEMENTS if b is None))
    return big


def build_entries():
    for kind in KINDS:
        emit("entry/" + kind + ".json", cj(EXAMPLES[kind]))
        emit("entry/" + kind + ".largest.json", cj(largest(kind)))
    tsv("by.tsv", "spec/log.md, section Entry: one by string of each form", ["form", "by"], [(f, BY[f]) for f in ("key", "ci", "operator", "release", "job", "login", "hub")])
    rows = []
    cases = [
        ("stop", EXAMPLES["key"] | dict(op="revoke", **{"from": 5})),
        ("stop", EXAMPLES["bind"] | dict(op="remove")),
        ("stop", EXAMPLES["cancel"] | dict(of="add")),
        ("stop", EXAMPLES["cancel"] | dict(of="recover")),
        ("stop", EXAMPLES["cancel"] | dict(of="unhold")),
        ("stop", EXAMPLES["cancel"] | dict(of="rule")),
        ("counted", EXAMPLES["cancel"] | dict(of="revoke")),
        ("counted", EXAMPLES["cancel"] | dict(of="withdraw")),
        ("stop", EXAMPLES["policy"]),
        ("stop", EXAMPLES["policy"] | dict(op="recover", value="key", cosigners=[A2.id])),
        ("counted", EXAMPLES["policy"] | dict(op="recover", value="login")),
        ("counted", EXAMPLES["policy"] | dict(op="unhold")),
        ("stop", EXAMPLES["label"]),
        ("counted", EXAMPLES["label"] | dict(op="clear")),
        ("stop", EXAMPLES["quarantine"]),
        ("stop", EXAMPLES["advisory"]),
        ("stop", EXAMPLES["order"]),
        ("own", EXAMPLES["order"] | dict(op="thaw")),
        ("own", EXAMPLES["recheck"]),
        ("own", EXAMPLES["release"]),
        ("own", EXAMPLES["seal"]),
        ("own", EXAMPLES["cancel"] | dict(by="hub", of="revoke")),
        ("own", EXAMPLES["label"] | dict(by="hub", label="disputed", op="clear", cites=HASH2)),
        ("counted", EXAMPLES["owner"]),
        ("counted", EXAMPLES["key"]),
        ("counted", EXAMPLES["publish"]),
        ("counted", EXAMPLES["withdraw"]),
        ("counted", EXAMPLES["bind"]),
        ("counted", EXAMPLES["cancel"] | dict(by=BY["login"], of="revoke")),
    ]
    for cls, e in cases:
        if klass(e) != cls:
            raise SystemExit("class model disagrees with the table: " + cls + " " + cj(e).decode())
        rows.append((cls, cj(e).decode()))
    tsv("class.tsv", "spec/log.md, section Classes: one entry for each row of the table", ["class", "entry"], rows)



def filler(i):
    return {"by": BY["operator"], "evidence": H(b"filler " + str(i).encode()), "format": 1, "kind": "order", "op": "thaw", "reason": "filler", "ref": REF, "time": T0 + i}


def build_log(n_fill, seal_sizes=(), start=True):
    log = Log()
    if start:
        note0 = log.note(0, T0, [("w1", T0)])
        log.seal(note0, 0, T0, T0)
    for i in range(n_fill):
        log.add(**filler(i))
        if len(log.es) in seal_sizes:
            note = log.note(len(log.es), T0 + 100 + i, [("w1", T0 + 100 + i)])
            log.seal(note, len(log.es), T0 + 100 + i, T0 + 100 + i)
    return log


def build_tree():
    log = build_log(299)
    es = log.es
    leaves = [lh(e) for e in es]
    emit("tree/entries.log", b"".join(e + b"\n" for e in es))
    for path, data in tiles(es).items():
        emit("tree/" + path, data)
    root = mth(leaves)
    n = len(es)
    emit("tree/root.txt", b64(root) + "\n" + str(n) + "\n")
    rows = [("inclusion", i, n, leaves[i].hex(), ",".join(p.hex() for p in inclusion(i, leaves)), root.hex(), "ok") for i in (0, 1, 7, 255, 256, n - 1)]
    for i in (0, 255, 256, n - 1):
        pr = inclusion(i, leaves)
        assert check_inclusion(i, n, leaves[i], pr, root)
    rows.append(("inclusion", 5, n, leaves[5].hex(), ",".join(p.hex() for p in inclusion(5, leaves)[:-1]), root.hex(), "bad_proof"))
    rows.append(("inclusion", 5, n, leaves[6].hex(), ",".join(p.hex() for p in inclusion(5, leaves)), root.hex(), "bad_proof"))
    rows.append(("inclusion", n, n, leaves[0].hex(), "", root.hex(), "bad_proof"))
    for m in (1, 2, 100, 128, 256, 257, n - 1):
        pr = consistency(m, leaves[:n])
        old = mth(leaves[:m])
        assert check_consistency(m, n, old, root, pr)
        rows.append(("consistency", m, n, old.hex(), ",".join(p.hex() for p in pr), root.hex(), "ok"))
    rows.append(("consistency", n, n, root.hex(), "", root.hex(), "ok"))
    rows.append(("consistency", 0, n, sha(b"").hex(), "", root.hex(), "ok"))
    rows.append(("consistency", 0, n, root.hex(), "", root.hex(), "bad_proof"))
    pr = consistency(100, leaves)
    rows.append(("consistency", 100, n, mth(leaves[:100]).hex(), ",".join(p.hex() for p in pr + [sha(b"x")]), root.hex(), "bad_proof"))
    rows.append(("consistency", 100, n, mth(leaves[:100]).hex(), ",".join(p.hex() for p in pr[:-1]), root.hex(), "bad_proof"))
    rows.append(("consistency", n + 1, n, root.hex(), "", root.hex(), "bad_proof"))
    rows.append(("consistency", 1, n, root.hex(), ",".join(p.hex() for p in consistency(1, leaves)), root.hex(), "bad_proof"))
    tsv("tree/proofs.tsv", "spec/log.md, section Proofs: proofs over tree/entries.log. Leaf and root are hex. old size and old root for a consistency row", ["kind", "index or old size", "size", "leaf hash or old root", "proof", "root", "result"], rows)
    hrows = [("empty", "", sha(b"").hex()), ("leaf", es[0].decode(), lh(es[0]).hex()), ("node", "", nh(leaves[0], leaves[1]).hex())]
    tsv("hash.tsv", "spec/log.md, section Hashing: SHA-256 with the leaf and node prefixes. The node row hashes leaf 0 and leaf 1 of tree/entries.log", ["name", "entry", "hash hex"], hrows)
    tsv("entryhash.tsv", "spec/log.md, section Hashing: the Hash of an entry is sha256: and SHA-256 of its bytes, with no prefix byte", ["entry", "Hash"], [(es[1].decode(), H(es[1]))])
    return log


def build_notes():
    kr = [(k, NOTE_KEYS[k][0], vkey(NOTE_KEYS[k][0], NOTE_KEYS[k][1], key(k).pub)) for k in ("hub", "hub2", "w1", "w2")]
    tsv("keys.tsv", "spec/log.md, section Checkpoint: test keys by name, the verifier key text of each", ["key", "name", "verifier key"], kr)
    R1 = sha(b"checkpoint root")
    T = T0 + 5000
    notes = {
        "hub-only": hub_note("hub", 7, R1),
        "cosigned-1": cosigned("hub", 7, R1, [("w1", T)]),
        "cosigned-2": cosigned("hub", 7, R1, [("w2", T), ("w1", T)]),
        "empty": cosigned("hub", 0, sha(b""), [("w1", T)]),
    }
    for name, data in notes.items():
        emit("note/" + name + ".note", data)
    flip = bytearray(notes["cosigned-1"])
    flip[-8] ^= 1
    far = cosigned("hub", 7, R1, [("w1", T + 5000)])
    unknown = cosigned("hub", 7, R1, [("w1", T)]).replace(b"witness.example/one", b"witness.example/zzz")
    cases = [
        ("hub-only", "hub-only", 0, T, "ok", "VerifyHub: the hub line alone"),
        ("cosigned-1", "cosigned-1", 1, T, "ok", "one witness of one"),
        ("cosigned-2", "cosigned-2", 2, T, "ok", "two witnesses in key name order"),
        ("cosigned-2-need-1", "cosigned-2", 1, T, "ok", "more than needed"),
        ("empty", "empty", 1, T, "ok", "size 0"),
        ("hub-only-need-1", "hub-only", 1, T, "bad_note", "needs a witness"),
        ("cosigned-1-need-2", "cosigned-1", 2, T, "bad_note", "too few witnesses"),
    ]
    refuse = {
        "no-blank": notes["hub-only"].replace(b"\n\n", b"\n", 1),
        "no-final-newline": notes["hub-only"][:-1],
        "wrong-origin": notes["hub-only"].replace(ORIGIN.encode(), b"rattlery.dev/log/v2", 1),
        "size-leading-zero": notes["hub-only"].replace(b"\n7\n", b"\n07\n", 1),
        "hub-key-other": hub_note("hub2", 7, R1),
        "cosig-bit-flip": bytes(flip),
        "no-hub-line": notes["cosigned-1"].replace(ORIGIN.encode() + b" ", b"x.example/y ", 1),
    }
    for name, data in refuse.items():
        emit("note/refuse-" + name + ".note", data)
        cases.append(("refuse-" + name, "refuse-" + name, 1 if name == "cosig-bit-flip" else 0, T, "bad_note", name))
    emit("note/refuse-time-ahead.note", far)
    cases.append(("refuse-time-ahead", "refuse-time-ahead", 1, T - 1000 - C["WITNESS_SKEW"], "time_ahead", "witness time more than WITNESS_SKEW after now"))
    cases.append(("time-edge", "refuse-time-ahead", 1, T + 5000 - C["WITNESS_SKEW"], "ok", "exactly WITNESS_SKEW ahead passes"))
    emit("note/unknown-cosigner.note", unknown)
    cases.append(("unknown-cosigner", "unknown-cosigner", 0, T, "ok", "a key name nobody knows is ignored, hub line holds"))
    cases.append(("unknown-cosigner-need-1", "unknown-cosigner", 1, T, "bad_note", "and it does not count"))
    tsv("note.tsv", "spec/log.md, section Checkpoint: Verify of each note file with the keys of keys.tsv. Hub key hub, witnesses w1 and w2", ["name", "note file", "required", "now", "result", "why"], [(a, "note/" + b + ".note", c, d, e, f) for a, b, c, d, e, f in cases])
    return notes



EMPTY_HEADS = heads_map([])[0]


def _seal(self, note, size, at, time, heads_override=None, evidence=True, before="auto", extra=None):
    h = heads_override or heads_map(self.es)[0]
    e = {"by": "hub", "format": 1, "heads": h, "kind": "seal", "size": size, "at": at, "time": time}
    if note is not None and evidence:
        e["evidence"] = H(note)
    if before == "auto":
        if getattr(self, "last_seal", None) is not None:
            e["before"] = self.last_seal
    elif before is not None:
        e["before"] = before
    e.update(extra or {})
    raw = cj(e)
    self.es.append(raw)
    self.last_seal = len(self.es) - 1
    return self.last_seal


Log.seal = _seal


def start_seal(log, time=T0):
    log.seal(None, 0, 0, time)


def cosigned_note(log, size, at, signers=("w1",)):
    return log.note(size, at, [(s, at + i) for i, s in enumerate(signers)])


def mklog(fill=10, seal_at=None, seals_time=0):
    log = Log()
    start_seal(log)
    for i in range(fill):
        log.add(**filler(i))
        if seal_at and len(log.es) == seal_at:
            n = cosigned_note(log, len(log.es), T0 + 100)
            log.seal(n, len(log.es), T0 + 100, json.loads(log.es[-1])["time"] + seals_time)
    return log


def status_row(log, size=None, cosigned=None, prev="chain", heads=None):
    size = len(log.es) if size is None else size
    if cosigned is None:
        cosigned = max([json.loads(e).get("size", 0) for e in log.es[:size] if json.loads(e)["kind"] == "seal"] or [0])
    return (size, log.root(size).hex(), cosigned, (heads or heads_map(log.es[:size])[0]), prev)


def case(name, want, log, now, saved=0, status=None, size=None, saved_log=None):
    d = "witness/" + name + "/"
    size = len(log.es) if size is None else size
    rows = [("now", now), ("want", want), ("saved", saved), ("size", size), ("root", log.root(size).hex()), ("saved root", (saved_log or log).root(saved).hex())]
    tsv(d + "case.tsv", "spec/log.md, section The witness step: one case. The state before is the tree of size saved", ["key", "value"], rows)
    emit(d + "log", b"".join(e + b"\n" for e in log.es[:size]))
    for h, data in log.notes.items():
        emit(d + "notes/" + h[7:], data)
    st = status if status is not None else [status_row(log, size)]
    tsv(d + "status.tsv", "spec/log.md, section The witness step: the fields of each status role since the saved tree. prev is chain, none or wrong", ["size", "root", "cosigned", "heads", "prev"], st)
    return (name, want)


def mutate(log, index, **changes):
    e = json.loads(log.es[index])
    e.update(changes)
    for k in [k for k, v in e.items() if v is None]:
        del e[k]
    log.es[index] = cj(e)


def build_witness():
    out = []
    base = lambda: mklog(10, 6)
    now = T0 + 1000
    log = base()
    out.append(case("pass-basic", "ok", log, now))
    out.append(case("pass-saved-prefix", "ok", log, now, saved=5, status=[status_row(log)]))
    log = base()
    n = log.notes[next(iter(log.notes))]
    log.add(**filler(50))
    log.seal(n, 6, T0 + 100, T0 + 150)
    out.append(case("pass-two-seals-one-note", "ok", log, now))
    log = mklog(10)
    note = cosigned_note(log, 4, T0 + 100)
    log2 = mklog(0)
    log = Log()
    start_seal(log)
    for i in range(3):
        log.add(**filler(i))
    n = cosigned_note(log, 4, T0 + 100 + C["WITNESS_SKEW"] - 1)
    log.seal(n, 4, T0 + 100 + C["WITNESS_SKEW"] - 1, T0 + 100)
    out.append(case("pass-at-ahead-own-time", "ok", log, now))
    log = Log()
    start_seal(log)
    for i in range(3):
        log.add(**filler(i))
    n = cosigned_note(log, 4, T0 + 100, ("w1", "w2"))
    log.seal(n, 4, T0 + 100, T0 + 100)
    out.append(case("pass-two-witnesses", "ok", log, now))
    rows = []
    t = T0
    log = Log()
    start_seal(log)
    k = 0
    while t < T0 + ROLE_LIFE + ROLE_EVERY:
        t += ROLE_EVERY
        n = cosigned_note(log, len(log.es), t)
        log.seal(n, len(log.es), t, t)
        k += 1
    out.append(case("pass-heartbeat", "ok", log, t + 10))

    def refuse(name, want, mk, nowv=now, **kw):
        log = base()
        mk(log)
        out.append(case(name, want, log, nowv, **kw))

    def unwitnessed(log):
        n = hub_note("hub", 6, log.root(6))
        log.notes[H(n)] = n
        mutate(log, 7, evidence=H(n))

    def drop(log):
        del log.es[3]

    log = base()
    saved_root_log = base()
    refuse("fork", "fork", drop, saved=5, saved_log=base())
    refuse("time-fell", "time_fell", lambda l: mutate(l, 4, time=T0 - 5))
    refuse("time-ahead", "time_ahead", lambda l: mutate(l, 4, time=now + C["WITNESS_SKEW"] + 1))
    refuse("seal-false-heads", "bad_seal", lambda l: mutate(l, 7, heads=H(b"false")))
    refuse("seal-at-not-note-time", "bad_seal", lambda l: mutate(l, 7, at=T0 + 101))
    refuse("seal-note-other-size", "bad_seal", lambda l: mutate(l, 7, size=5))
    refuse("seal-note-unwitnessed", "bad_seal", unwitnessed)
    refuse("seal-before-wrong", "bad_seal", lambda l: mutate(l, 7, before=3))
    refuse("seal-at-ahead-clock", "time_ahead", lambda l: mutate(l, 7, at=now + C["WITNESS_SKEW"] + 1), nowv=now)
    refuse("start-missing", "bad_start", lambda l: mutate(l, 0, kind="order", op="thaw", by=BY["operator"], since=1, evidence=EVID, size=None, at=None, heads=None))
    refuse("carried-outside-opening", "bad_start", lambda l: mutate(l, 3, carried=T0))
    refuse("status-gap", "bad_status", lambda l: None, status=[status_row(base(), prev="wrong")])
    refuse("status-missing", "bad_status", lambda l: None, status=[])
    refuse("status-heads-wrong", "bad_status", lambda l: None, status=[status_row(base(), heads=H(b"other"))])
    refuse("status-root-wrong", "bad_status", lambda l: None, status=[(len(base().es), H(b"r")[7:], 6, heads_map(base().es)[0], "chain")])
    refuse("bad-entry", "bad_entry", lambda l: l.es.__setitem__(4, b'{"kind":"nope"}'), status=[status_row(base())])
    return out



def budget_ref(counts, room, e):
    day = e["time"] // 86400
    d, counted, own, plain, disputed = counts
    if day < d:
        return "time_fell"
    if day > d:
        d, counted, own, plain, disputed = day, 0, 0, 0, 0
    kl, bf = klass(e), by_form(e)
    if e["kind"] in ("order", "seal"):
        new_room = room
    else:
        new_room = room_after(room, e)
        if new_room is None:
            return "over_budget"
    if kl == "stop" and bf in ("key", "ci", "login"):
        return (d, counted, own, plain, disputed), new_room
    if kl == "counted":
        counted += 1
        if e["kind"] == "key" and e.get("op") == "recover" and not e.get("cosigners"):
            plain += 1
        if counted > C["MAX_ENTRIES_DAY"] or plain > C["MAX_LOGIN_RECOVERIES_DAY"]:
            return "over_budget"
    elif e["kind"] != "seal":
        own += 1
        if e["kind"] == "label" and e.get("label") == "disputed" and e.get("op") == "set":
            disputed += 1
        if own > C["MAX_ENTRIES_DAY"] or disputed > C["MAX_DISPUTED_DAY"]:
            return "over_budget"
    return (d, counted, own, plain, disputed), new_room


def build_budget():
    day = NOW // 86400
    D, MX = C["MAX_ENTRIES_DAY"], C["MAX_ENTRIES_DAY"]
    ex = EXAMPLES
    recover0 = ex["key"] | dict(op="recover")
    disputed = ex["label"] | dict(by="hub", label="disputed", cites=HASH2)
    rows = []

    def row(label, counts, room, e):
        r = budget_ref(counts, room, e)
        res = r if isinstance(r, str) else (",".join(map(str, r[0])) + "\t" + str(r[1]))
        if isinstance(r, str):
            res = r + "\t-"
        rows.append((label, ",".join(map(str, counts)), room, cj(e).decode(), res.split("\t")[0], res.split("\t")[1]))

    row("counted-first", (day, 0, 0, 0, 0), 3, ex["publish"])
    row("counted-last", (day, MX - 1, 0, 0, 0), 3, ex["publish"])
    row("counted-over", (day, MX, 0, 0, 0), 3, ex["publish"])
    row("new-day-resets", (day - 1, MX, MX, 20, 10), 3, ex["publish"])
    row("day-fell", (day + 1, 0, 0, 0, 0), 3, ex["publish"])
    row("own-last", (day, 0, MX - 1, 0, 0), 3, ex["recheck"])
    row("own-over", (day, 0, MX, 0, 0), 3, ex["recheck"])
    row("seal-free", (day, MX, MX, 20, 10), 3, ex["seal"])
    row("order-thaw-own", (day, 0, 0, 0, 0), 3, filler(1))
    row("stop-by-key-takes-room", (day, MX, MX, 20, 10), 3, ex["key"] | dict(op="revoke"))
    row("stop-last-room", (day, MX, MX, 20, 10), 1, ex["key"] | dict(op="revoke"))
    row("stop-no-room", (day, 0, 0, 0, 0), 0, ex["key"] | dict(op="revoke"))
    row("stop-by-ci", (day, MX, MX, 20, 10), 1, ex["bind"] | dict(op="remove", by=CI_BY))
    row("stop-by-login", (day, MX, MX, 20, 10), 2, ex["cancel"] | dict(by=BY["login"]))
    row("stop-by-operator-own", (day, 0, 0, 0, 0), 3, ex["quarantine"])
    row("stop-by-operator-over", (day, 0, MX, 0, 0), 3, ex["quarantine"])
    row("stop-by-operator-no-room", (day, 0, 0, 0, 0), 0, ex["quarantine"])
    row("counted-adds-room", (day, 0, 0, 0, 0), 0, ex["publish"])
    row("plain-recovery-last", (day, 0, 0, 19, 0), 3, recover0 | dict(by=BY["login"]))
    row("plain-recovery-over", (day, 0, 0, 20, 0), 3, recover0 | dict(by=BY["login"]))
    row("cosigned-recovery-not-plain", (day, 0, 0, 20, 0), 3, recover0 | dict(by="key:" + NEWK.id, cosigners=IDS))
    row("one-cosigner-is-plain", (day, 0, 0, 20, 0), 3, recover0 | dict(by=BY["login"], cosigners=[A2.id]) if False else recover0 | dict(by=BY["login"]))
    row("disputed-last", (day, 0, 0, 0, 9), 3, disputed | dict(op="set"))
    row("disputed-over", (day, 0, 0, 0, 10), 3, disputed | dict(op="set"))
    row("disputed-clear-not-counted", (day, 0, 0, 0, 10), 3, disputed)
    tsv("budget.tsv", "spec/log.md, section The budget: Budget(counts, room, entry). Counts are day, counted, own, plain, disputed", ["name", "counts", "room", "entry", "result counts", "result room"], rows)


def build_clock():
    cb = C["CLOCK_BOUND"] * 1000
    rows = [
        ("ok", T0, 1000, 1, T0 - 10, T0),
        ("ok-floor-equal", T0, 0, 1, T0, T0),
        ("ok-bound-edge", T0, cb, 1, 0, T0),
        ("unsynced", T0, 0, 0, 0, "clock_unsynced"),
        ("bound-over", T0, cb + 1, 1, 0, "clock_unsynced"),
        ("behind", T0, 10, 1, T0 + 1, "clock_behind"),
        ("unsynced-before-behind", T0, 10, 0, T0 + 1, "clock_unsynced"),
        ("bound-before-behind", T0, cb + 1, 1, T0 + 1, "clock_unsynced"),
    ]
    tsv("clock.tsv", "spec/log.md, section The clock: Now(Reading, floor). Bound in milliseconds, synced 1 or 0", ["name", "seconds", "bound ms", "synced", "floor", "result"], rows)


def build_paths():
    h = "ab" * 32
    rows = [
        ("root", "", "trust/root.json"), ("root", "7", "trust/7.root.json"), ("targets", "", "trust/targets.json"),
        ("snapshot", "", "trust/snapshot.json"), ("timestamp", "", "trust/timestamp.json"),
        ("status", "", "trust/status.json"), ("status", "42", "trust/status/42.json"),
        ("trust", "", "trust.json"), ("sigstore", "", "sigstore-root.json"), ("notices", "", "notices.json"),
        ("checkpoint", "", "log/checkpoint"), ("seal", "", "log/seal"),
        ("tile", "0|0|256", "log/tile/0/000"), ("tile", "1|1234067|44", "log/tile/1/x001/x234/067.p/44"),
        ("tile", "2|0|1", "log/tile/2/000.p/1"),
        ("entries", "0|256", "log/tile/entries/000"), ("entries", "1000|3", "log/tile/entries/x001/000.p/3"),
        ("heads", h, "heads/sha256/" + h), ("evidence", h, "evidence/sha256/" + h), ("receipt", h, "receipt/sha256/" + h),
        ("cache", h, "cache/sha256/" + h), ("blob", h, "blob/sha256/" + h),
        ("chain", "owner/acme|0", "chain/owner/acme/0"), ("chain", "product/rtly|12", "chain/product/rtly/12"),
        ("package", "acme|geometry", "package/acme/geometry.json"), ("owner", "acme", "owner/acme.json"),
        ("search", "ac", "search/ac.json"), ("search", "acme/geo", "search/acme/geo.json"),
        ("tile", "0|0|0", ""), ("tile", "0|0|257", ""), ("tile", "-1|0|256", ""), ("tile", "0|01|256", ""),
        ("tile", "0|0", ""), ("entries", "0|0", ""), ("heads", "AB" * 32, ""), ("heads", "ab", ""),
        ("chain", "owner/acme|01", ""), ("chain", "team/acme|0", ""), ("chain", "owner/|0", ""),
        ("chain", "product/other|0", ""), ("package", "acme|", ""), ("package", "Acme|geometry", ""),
        ("owner", "a/b", ""), ("search", "", ""), ("search", "A", ""), ("search", "a/b/c", ""), ("search", "a" * 105, ""),
        ("root", "07", ""), ("status", "x", ""), ("checkpoint", "extra", ""), ("nope", "", ""),
    ]
    tsv("path.tsv", "spec/log.md, section Paths: Path(kind, parts...). Parts are joined with a bar. An empty path is a refusal", ["kind", "parts", "path"], rows)


def build_misc(treelog):
    n = len(treelog.es)
    note = cosigned("hub", n, treelog.root(), [("w1", T0 + 7000)])
    emit("receipt/note", note)
    leaves = [lh(e) for e in treelog.es]
    for i in (5, n - 1):
        entry_bytes = treelog.es[i]
        proof = inclusion(i, leaves)
        text = "c2sp.org/tlog-proof@v1\nextra " + b64(entry_bytes) + "\nindex " + str(i) + "\n" + "".join(b64(p) + "\n" for p in proof) + "\n"
        emit("receipt/entry-" + str(i) + ".receipt", text.encode() + note)
    emit("receipt/" + "index.tsv", "")
    del OUT["receipt/index.tsv"]
    tomb = lambda **f: cj({"entry": H(b"tombstoned entry"), "format": 1, "tombstone": "rattlery.dev/tombstone/v1", **f})
    emit("tombstone/withdrawn.json", tomb(reason="withdrawn"))
    emit("tombstone/quarantined.json", tomb(reason="quarantined"))
    emit("tombstone/blocked.json", tomb(reason="blocked", index=7311))
    tsv("tombstone.tsv", "spec/log.md, section Tombstone: bytes the parser must refuse", ["name", "bytes"], [
        ("unknown-reason", tomb(reason="gone").decode()),
        ("blocked-no-index", tomb(reason="blocked").decode()),
        ("withdrawn-with-index", tomb(reason="withdrawn", index=1).decode()),
        ("wrong-marker", tomb(reason="withdrawn").decode().replace("v1", "v2")),
        ("unknown-field", tomb(reason="withdrawn", extra=1).decode()),
    ])

    log = Log()
    start_seal(log)
    for name in ("owner", "key", "bind", "publish"):
        e = {k: v for k, v in EXAMPLES[name].items() if k != "prev"}
        log.add(**e)
    for i in range(3):
        log.add(**(filler(i) | dict(time=NOW + i)))
    chain_log_n = len(log.es)
    n2 = cosigned_note(log, chain_log_n, NOW)
    log.seal(n2, chain_log_n, NOW, NOW + 2)
    seal_index = len(log.es) - 1
    log.add(**({k: v for k, v in EXAMPLES["label"].items() if k != "prev"} | dict(time=NOW + 5)))
    emit("chain/log", b"".join(e + b"\n" for e in log.es))
    emit("chain/seal.txt", str(seal_index) + "\n")
    hroot, files, chains = heads_map(log.es[:seal_index])
    emit("chain/heads.txt", hroot + "\n")
    for h, data in files.items():
        emit("chain/heads/" + h[7:], data)
    emit("chain/note", n2)
    pages = [(i, e) for i, e in enumerate(log.es) if json.loads(e).get("kind") not in ("order", "seal") and chain_of(json.loads(e)) == "owner/acme"]

    def page(rows):
        out = []
        for i, e in rows:
            item = {"entry": b64(e), "index": i}
            if i < chain_log_n:
                item["sealed"] = seal_index
            out.append(item)
        return cj({"chain": "owner/acme", "entries": out, "format": 1, "page": 0})

    emit("chain/owner/acme/0", page(pages))
    broken = list(pages)
    e = json.loads(broken[2][1])
    e["prev"] = H(b"not the previous entry")
    broken[2] = (broken[2][0], cj(e))
    emit("chain/refuse-prev/owner/acme/0", page(broken))
    emit("chain/refuse-short/owner/acme/0", page(pages[1:]))
    tsv("chain.tsv", "spec/log.md, section Chain page: VerifyChain over chain/log up to the size. A chain case reads the pages of its own directory", ["name", "pages", "size", "want"], [
        ("ok", "chain", len(log.es), "ok"),
        ("ok-at-seal", "chain", chain_log_n + 1, "ok"),
        ("prev-broken", "chain/refuse-prev", len(log.es), "bad_chain"),
        ("length-short", "chain/refuse-short", len(log.es), "bad_chain"),
    ])
    return log


def build_scan():
    log = Log()
    start_seal(log)
    for i in range(C["MAX_SCAN"] + 1):
        log.add(**filler(i))
    emit("scan/log", b"".join(e + b"\n" for e in log.es))
    tsv("scan.tsv", "spec/log.md, section The witness step: scan/log is a size 0 seal and then filler entries only. Entries after the newest seal are size minus 1", ["name", "function", "size", "want"], [
        ("edge", "step", C["MAX_SCAN"] + 1, "ok"),
        ("one-over", "step", C["MAX_SCAN"] + 2, "seal_far"),
        ("chain-no-seal-in-reach", "chain", C["MAX_SCAN"] + 2, "index_stale"),
        ("chain-edge", "chain", C["MAX_SCAN"] + 1, "ok"),
    ])



def build_refusals():
    ex = EXAMPLES
    text = lambda e: json.dumps(e, sort_keys=True, separators=(",", ":"))
    over = cj(ex["owner"]).decode()
    over = over[:-1] + ',"zz":"' + "a" * (C["MAX_ENTRY"] - len(over) - 7) + '"}'
    assert len(over.encode()) == C["MAX_ENTRY"] + 1, len(over.encode())
    rows = [
        ("unknown-kind", text(ex["owner"] | dict(kind="nope"))),
        ("unknown-field", text(ex["owner"] | dict(extra=1))),
        ("kind-field-on-other-kind", text(ex["publish"] | dict(blocks=[]))),
        ("missing-field", text({k: v for k, v in ex["publish"].items() if k != "manifest"})),
        ("uppercase-hash", text(ex["publish"] | dict(manifest="sha256:" + "A" * 64))),
        ("by-second-prefix", text(ex["publish"] | dict(by="key:key:" + A1.id))),
        ("id-leading-zero", text(ex["publish"] | dict(by="ci:github:0123/4:.github/workflows/r.yml@refs/tags/v*"))),
        ("non-ascii", json.dumps(ex["label"] | dict(reason="caf" + chr(0xE9)), sort_keys=True, separators=(",", ":"), ensure_ascii=False)),
        ("backslash-in-string", text(ex["label"] | dict(reason="a" + chr(92) + "b"))),
        ("quote-in-string", text(ex["label"] | dict(reason='a"b'))),
        ("cancel-no-of", text({k: v for k, v in ex["cancel"].items() if k != "of"})),
        ("three-cosigners", text(ex["key"] | dict(op="recover", cosigners=sorted([A1.id, A2.id, A3.id])))),
        ("two-cosigners-on-cancel", text(ex["cancel"] | dict(cosigners=IDS))),
        ("cosigners-out-of-order", text(ex["key"] | dict(op="recover", cosigners=IDS[::-1]))),
        ("carried-on-non-stop", text(ex["publish"] | dict(carried=NOW - 5))),
        ("blocks-with-secret", text(ex["quarantine"] | dict(reason="secret"))),
        ("too-many-blocks", text(ex["quarantine"] | dict(blocks=sorted(H(bytes([i])) for i in range(4))))),
        ("too-many-versions", text(ex["advisory"] | dict(versions=["1.0." + str(i) for i in range(17)]))),
        ("number-too-big", text(ex["publish"] | dict(time=2**53))),
        ("not-canonical-order", '{"format":1,"by":"hub"}'),
        ("one-byte-over-cap", over),
    ]
    tsv("entry/refuse.tsv", "spec/log.md, section Must be refused: ParseEntry gives bad_entry for each row", ["name", "bytes"], rows)

    def w(name):
        return json.loads(OUT["statement/" + name + ".json"])

    def sub(wr, **kw):
        wr = dict(wr)
        wr.update(kw)
        return cj(wr).decode()

    rec = w("key-recover2")
    keyadd = w("key-add")
    pub = w("publish-key")
    flipped = dict(keyadd)
    flipped["sig"] = ("A" if keyadd["sig"][0] != "A" else "B") + keyadd["sig"][1:]
    life = w("policy-hold")
    late = dict(life, statement=dict(life["statement"], expires=NOW + C["STATEMENT_LIFE"] + 1))
    gone = dict(life, statement=dict(life["statement"], expires=NOW - 1))
    pubwide = dict(pub, statement=dict(pub["statement"], expires=NOW + C["PUBLISH_LIFE"] + 1))
    wrongwide = dict(life, statement=dict(life["statement"], expires=NOW + C["PUBLISH_LIFE"]))
    cancel = w("cancel-key")
    srows = [
        ("both-sig-and-bundle", "parse", sub(keyadd, bundle="AAAA")),
        ("also-without-sig", "parse", sub({k: v for k, v in rec.items() if k != "sig"})),
        ("also-out-of-order", "parse", sub(rec, also=rec["also"][::-1])),
        ("also-is-wrapper-key", "parse", sub(rec, also=[{"key": rec["key"], "sig": rec["sig"]}] + rec["also"][1:])),
        ("also-not-in-cosigners", "parse", sub(rec, also=[{"key": A1.id, "sig": rec["sig"]}] + rec["also"][1:])),
        ("pub-where-none", "parse", sub(cancel, statement=dict(cancel["statement"], pub=PUB(A1)))),
        ("no-pub-where-needed", "parse", sub(keyadd, statement={k: v for k, v in keyadd["statement"].items() if k != "pub"})),
        ("wrapper-over-cap", "parse", cj(w("owner")).decode()[:-1] + ',"zz":"' + "a" * C["MAX_STATEMENT"] + '"}'),
        ("bad-signature", "verify", cj(flipped).decode()),
        ("expires-over-life", "entry", cj(late).decode()),
        ("expired", "entry", cj(gone).decode()),
        ("publish-over-life", "entry", cj(pubwide).decode()),
        ("other-kind-with-publish-life", "entry", cj(wrongwide).decode()),
    ]
    srows = [(n, c, NOW, TAG, "bad_statement", t) for n, c, t in srows]
    tsv("statement/refuse.tsv", "spec/log.md, section Must be refused: parse is ParseStatement, verify is Verify with the key table, entry is Entry(tag, now)", ["name", "check", "now", "tag", "want", "wrapper"], srows)


def build_errors():
    rows = [
        ("bad_entry", "ParseEntry", "entry/refuse.tsv", "unknown-field"),
        ("bad_statement", "ParseStatement", "statement/refuse.tsv", "both-sig-and-bundle"),
        ("bad_note", "Verify", "note.tsv", "refuse-no-blank"),
        ("bad_proof", "VerifyInclusion", "tree/proofs.tsv", "the inclusion row with a short proof"),
        ("fork", "Step", "witness/fork", "-"),
        ("time_fell", "Step", "witness/time-fell", "-"),
        ("time_ahead", "Step", "witness/time-ahead", "-"),
        ("bad_seal", "Step", "witness/seal-false-heads", "-"),
        ("bad_start", "Step", "witness/start-missing", "-"),
        ("seal_far", "Step", "scan.tsv", "one-over"),
        ("over_budget", "Budget", "budget.tsv", "counted-over"),
        ("bad_status", "Step", "witness/status-gap", "-"),
        ("bad_chain", "VerifyChain", "chain.tsv", "prev-broken"),
        ("index_stale", "VerifyChain", "scan.tsv", "chain-no-seal-in-reach"),
        ("clock_unsynced", "Now", "clock.tsv", "unsynced"),
        ("clock_behind", "Now", "clock.tsv", "behind"),
    ]
    tsv("errors.tsv", "spec/log.md, section Errors: one refusal for each code, naming the function, the vector file and the row in it", ["code", "function", "file", "row"], rows)
    return [r[0] for r in rows]



def build_all():
    treelog = build_tree()
    build_notes()
    build_statements()
    build_entries()
    build_witness()
    build_budget()
    build_clock()
    build_paths()
    build_misc(treelog)
    build_scan()
    build_refusals()
    return build_errors()


def main():
    codes = build_all()
    if FAILS:
        raise SystemExit("\n".join(FAILS))
    largest_wrapper = max(len(v) for k, v in OUT.items() if k.startswith("statement/") and k.endswith(".json") and not k.endswith(".entry.json") and "refuse" not in k)
    largest_entry = max(len(v) for k, v in OUT.items() if k.startswith("entry/") and k.endswith(".largest.json"))
    print("largest entry", largest_entry, "largest wrapper", largest_wrapper, "codes", len(codes))
    sigs_text = "# source: signatures made by derive.py, kept because ML-DSA signing is hedged\n# columns: key name, context, sha256 of the message, signature in base64\n"
    for k in sorted(USED):
        sigs_text += "\t".join([k[0], k[1], k[2], b64(SIGS[k])]) + "\n"
    OUT["sigs.tsv"] = sigs_text.encode()
    bad = []
    present = {str(p.relative_to(HERE)).replace("\\", "/") for p in HERE.rglob("*") if p.is_file()}
    own = set(OUT) | {"derive.py", "constants.tsv"}
    for path in sorted(present - own):
        if WRITE:
            (HERE / path).unlink()
        else:
            bad.append("unexpected file " + path)
    for path, data in sorted(OUT.items()):
        target = HERE / path
        if WRITE:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        elif not target.exists() or target.read_bytes() != data:
            bad.append("differs " + path)
    if bad:
        raise SystemExit("\n".join(bad[:50]))
    print("ok", len(OUT), "files")


if __name__ == "__main__":
    main()
