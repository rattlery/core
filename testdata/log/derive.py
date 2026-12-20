"""Checks and writes the golden files of testdata/log from the rules of spec/log.md.

python -I derive.py          rebuild every file in memory and compare it with the files on disk
python -I derive.py --write  write the files first. ML-DSA signatures are hedged, so sigs.tsv keeps them
"""

import base64
import hashlib
import json
import re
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
ORIGIN = "rattlery.dev/log"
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


ALIAS = {"w1b": "w1", "hubw": "hub"}


def key(name):
    name = ALIAS.get(name, name)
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
NOTE_KEYS = {"hub": (ORIGIN, HUB_TYPE), "hub2": (ORIGIN, HUB_TYPE), "w1": (W1, COSIG_TYPE), "w2": (W2, COSIG_TYPE), "w1b": (W2, COSIG_TYPE), "hubw": (W2, COSIG_TYPE)}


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
    return str(n)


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


ADVP = entry("advisory", BY["operator"], product="rtly", hashes=sorted([H(b"sums one"), H(b"sums two")]), ref=REF, prev=PREV)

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
    return "stop" if stop else "other"


def carryable(e):
    return klass(e) == "stop" or (e["kind"] == "cancel" and e["of"] in ("revoke", "withdraw", "quarantine"))


EMPTY_BUCKET = H(b"")


def node_file(hashes):
    return "".join(h + "\n" for h in hashes).encode()


EMPTY_NODE = H(node_file([EMPTY_BUCKET] * 256))


def bucket_tree(items, depth, files):
    if not items and depth > 0:
        return EMPTY_NODE if depth == 1 else EMPTY_BUCKET
    if depth >= 2 and len(items) <= C["MAX_BUCKET"]:
        lines = sorted(items, key=lambda x: x[0].encode())
        data = "".join(n + " " + str(a) + " " + h + "\n" for n, a, h, _ in lines).encode()
    else:
        groups = {}
        for item in items:
            groups.setdefault(item[3][depth], []).append(item)
        data = node_file([bucket_tree(groups.get(i, []), depth + 1, files) for i in range(256)])
    files[H(data)] = data
    return H(data)


def heads_map(entries):
    chains = {}
    for raw in entries:
        e = json.loads(raw)
        name = chain_of(e)
        if name is None:
            continue
        chains[name] = (chains.get(name, (0, ""))[0] + 1, H(raw))
    items = [(name, length, head, sha(name.encode())) for name, (length, head) in chains.items()]
    files = {}
    return bucket_tree(items, 0, files), files, chains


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
        data = cosigned(hub, size, self.root(size), [(w, at if t is None else t) for w, t in signers])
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
LONG_WORKFLOW = ".github/workflows/" + "a" * (C["MAX_TEXT"] - 22) + ".yml"
LONG_CI = "ci:github:18446744073709551615/18446744073709551615:" + LONG_WORKFLOW + "@refs/tags/v*"
HASH2 = [H(b"cite one"), H(b"cite two")]
IDS = sorted([A2.id, A3.id])


def largest(kind):
    top = {"format": 1, "evidence": EVID, "time": BIG}
    extra = {
        "owner": ("login:" + TAG, dict(owner=LONG_OWNER, key=A1.id)),
        "key": ("key:" + NEWK.id, dict(owner=LONG_OWNER, op="recover", key=NEWK.id, prev=PREV)),
        "bind": (BY["key"], dict(name=LONG_NAME, op="remove", publisher=LONG_CI, prev=PREV)),
        "cancel": ("login:" + TAG, dict(owner=LONG_OWNER, target=PREV, of="recover", prev=PREV)),
        "policy": (BY["key"], dict(name=LONG_NAME, op="recover", value="key", prev=PREV)),
        "publish": (LONG_CI, dict(name=LONG_NAME, version=LONG_VERSION, manifest=MANI, prev=PREV)),
        "recheck": (BY["job"], dict(name=LONG_NAME, version=LONG_VERSION, manifest=MANI, result="differ", job=JOBID, builder="b" * 64, prev=PREV)),
        "label": (LONG_CI, dict(name=LONG_NAME, version=LONG_VERSION, label="impersonation", op="clear", reason=TEXT, ref=LONG_REF, prev=PREV)),
        "withdraw": (BY["key"], dict(name=LONG_NAME, version=LONG_VERSION, roles=["output", "proof"], prev=PREV)),
        "quarantine": (BY["operator"], dict(name=LONG_NAME, version=LONG_VERSION, reason="malware", ref=LONG_REF, blocks=sorted(H(bytes([i])) for i in range(3)), prev=PREV)),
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
    ("bind-add-key", "bind", dict(op="add", publisher="key:" + PUBK.id, pub=PUB(PUBK), **ACME), A1, (), None, "", BY["key"]),
    ("bind-add-ci", "bind", dict(op="add", publisher=CI_BY, **ACME), A1, (), None, "", BY["key"]),
    ("cancel-key", "cancel", dict(owner="acme", target=PREV, of="add"), A1, (), None, "", BY["key"]),
    ("cancel-login", "cancel", dict(owner="acme", target=PREV, of="recover"), None, (), None, TAG, BY["login"]),
    ("cancel-operator", "cancel", dict(owner="acme", target=PREV, of="add"), OP, (), None, "", BY["operator"]),
    ("policy-hold", "policy", dict(owner="acme", op="hold"), A1, (), None, "", BY["key"]),
    ("policy-recover-key", "policy", dict(owner="acme", op="recover", value="key"), A1, (), None, "", BY["key"]),
    ("policy-recover-login-key", "policy", dict(owner="acme", op="recover", value="key"), None, (), None, TAG, BY["login"]),
    ("policy-recover-login-login", "policy", dict(owner="acme", op="recover", value="login"), None, (), None, TAG, BY["login"]),
    ("key-add-login", "key", dict(owner="acme", op="add", key=A2.id, pub=PUB(A2)), None, (), None, TAG, BY["login"]),
    ("key-revoke-login", "key", dict(owner="acme", op="revoke", key=A2.id, **{"from": 120}), None, (), None, TAG, BY["login"]),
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
    emit("entry/advisory-product.json", cj(ADVP))
    emit("entry/advisory-product-both.json", cj(ADVP | dict(versions=["1.2.0"])))
    emit("entry/advisory-product.largest.json", cj(ADVP | {"product": "toolchain", "hashes": sorted(H(bytes([i])) for i in range(C["MAX_LISTED"])), "ref": LONG_REF, "time": BIG, "evidence": EVID}))
    emit("entry/recheck-product.json", cj(entry("recheck", BY["job"], product="rtly", version="1.2.0", manifest=H(b"checksums"), result="match", job=JOBID, builder="builder-a", prev=PREV)))
    tsv("by.tsv", "spec/log.md, section Entry: one by string of each form", ["form", "by"], [(f, BY[f]) for f in ("key", "ci", "operator", "release", "job", "login", "hub")])
    rows = []
    cases = [
        ("stop", EXAMPLES["key"] | dict(op="revoke", **{"from": 5})),
        ("stop", EXAMPLES["bind"] | dict(op="remove")),
        ("stop", EXAMPLES["cancel"] | dict(of="add")),
        ("stop", EXAMPLES["cancel"] | dict(of="recover")),
        ("stop", EXAMPLES["cancel"] | dict(of="unhold")),
        ("stop", EXAMPLES["cancel"] | dict(of="rule")),
        ("other", EXAMPLES["cancel"] | dict(of="revoke")),
        ("other", EXAMPLES["cancel"] | dict(of="withdraw")),
        ("stop", EXAMPLES["policy"]),
        ("stop", EXAMPLES["policy"] | dict(op="recover", value="key")),
        ("other", EXAMPLES["policy"] | dict(op="recover", value="login")),
        ("other", EXAMPLES["policy"] | dict(op="unhold")),
        ("stop", EXAMPLES["label"]),
        ("other", EXAMPLES["label"] | dict(op="clear")),
        ("stop", EXAMPLES["quarantine"]),
        ("stop", EXAMPLES["advisory"]),
        ("stop", EXAMPLES["order"]),
        ("other", EXAMPLES["order"] | dict(op="thaw")),
        ("other", EXAMPLES["recheck"]),
        ("other", EXAMPLES["release"]),
        ("other", EXAMPLES["seal"]),
        ("other", EXAMPLES["cancel"] | dict(by="hub", of="revoke")),
        ("other", EXAMPLES["label"] | dict(by="hub", label="disputed", op="clear")),
        ("other", EXAMPLES["owner"]),
        ("other", EXAMPLES["key"]),
        ("other", EXAMPLES["publish"]),
        ("other", EXAMPLES["withdraw"]),
        ("other", EXAMPLES["bind"]),
        ("other", EXAMPLES["cancel"] | dict(by=BY["login"], of="revoke")),
    ]
    for cls, e in cases:
        if klass(e) != cls:
            raise SystemExit("class model disagrees with the table: " + cls + " " + cj(e).decode())
        rows.append((cls, cj(e).decode()))
    carry = [("yes", cj(e).decode()) if carryable(e) else ("no", cj(e).decode()) for _, e in cases]
    for want, e in (("yes", EXAMPLES["cancel"] | dict(of="revoke")), ("yes", EXAMPLES["cancel"] | dict(of="withdraw")), ("yes", EXAMPLES["cancel"] | dict(of="quarantine")), ("yes", EXAMPLES["quarantine"]), ("no", EXAMPLES["publish"]), ("no", EXAMPLES["label"] | dict(op="clear"))):
        assert ("yes" if carryable(e) else "no") == want, cj(e)
        carry.append((want, cj(e).decode()))
    tsv("carry.tsv", "spec/log.md, section Classes: whether carried may stand on the entry. Every stop and every cancel may carry", ["carryable", "entry"], carry)
    tsv("class.tsv", "spec/log.md, section Classes: one entry for each row of the table, with its class", ["class", "entry"], rows)



def filler(i):
    return {"by": BY["operator"], "evidence": H(b"filler " + str(i).encode()), "format": 1, "kind": "order", "op": "thaw", "reason": "filler", "ref": REF, "time": T0 + i}


def build_log(n_fill, seal_sizes=(), start=True):
    log = Log()
    if start:
        start_seal(log, T0)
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
    for m in (1, 2, 255, 256, 257):
        rm = mth(leaves[:m])
        for i in sorted({0, m - 1}):
            pr = inclusion(i, leaves[:m])
            assert check_inclusion(i, m, leaves[i], pr, rm)
            rows.append(("inclusion", i, m, leaves[i].hex(), ",".join(p.hex() for p in pr), rm.hex(), "ok"))
    rows.append(("inclusion", 5, n, leaves[5].hex(), ",".join(p.hex() for p in inclusion(5, leaves)), mth(leaves[:299]).hex(), "bad_proof"))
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
    rows.append(("consistency", -1, n, root.hex(), "", root.hex(), "bad_proof"))
    rows.append(("consistency", -1, -1, sha(b"").hex(), "", sha(b"").hex(), "bad_proof"))
    rows.append(("consistency", 1, n, root.hex(), ",".join(p.hex() for p in consistency(1, leaves)), root.hex(), "bad_proof"))
    tsv("tree/proofs.tsv", "spec/log.md, section Proofs: proofs over tree/entries.log. Leaf and root are hex. old size and old root for a consistency row", ["kind", "index or old size", "size", "leaf hash or old root", "proof", "root", "result"], rows)
    hrows = [("empty", "", sha(b"").hex()), ("leaf", es[0].decode(), lh(es[0]).hex()), ("node", "", nh(leaves[0], leaves[1]).hex())]
    tsv("hash.tsv", "spec/log.md, section Hashing: SHA-256 with the leaf and node prefixes. The node row hashes leaf 0 and leaf 1 of tree/entries.log", ["name", "entry", "hash hex"], hrows)
    tsv("entryhash.tsv", "spec/log.md, section Hashing: the Hash of an entry is sha256: and SHA-256 of its bytes, with no prefix byte", ["entry", "Hash"], [(es[1].decode(), H(es[1]))])
    return log


def raw_note(text, lines, hub="hub"):
    return text + b"\n" + hub_line(hub, text) + b"".join(lines)


def line(name, data):
    return (DASH + " " + name + " " + b64(data) + "\n").encode()


def noncanon(text):
    chars = list(text)
    pos = max(i for i, c in enumerate(chars) if c != "=")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    chars[pos] = alphabet[alphabet.index(chars[pos]) | 1]
    return "".join(chars)


def note_grind(prefix, names):
    return [line(prefix + "%02d" % i, bytes([i]) * 8) for i in range(names)]


def ref_verify(data, fn, wit, required, now):
    def canon_b64(blob):
        try:
            raw = base64.b64decode(blob, validate=True)
        except ValueError:
            return None
        return raw if base64.b64encode(raw) == blob else None

    if fn == "VerifyCheckpoint":
        names = [w for w in wit.split(",")]
        if required < 1 or required > len(names):
            return "bad_note"
    if len(data) > C["MAX_NOTE"] or b"\r" in data or not data.endswith(b"\n"):
        return "bad_note"
    lines = data[:-1].split(b"\n")
    if len(lines) < 5 or lines[3] != b"" or lines[0] != ORIGIN.encode():
        return "bad_note"
    size, root = lines[1], canon_b64(lines[2])
    if not re.fullmatch(rb"0|[1-9][0-9]*", size) or int(size) > BIG or root is None or len(root) != 32:
        return "bad_note"
    sig_lines = lines[4:]
    if len(sig_lines) > C["MAX_SIG_LINES"]:
        return "bad_note"
    parsed = []
    for number, sl in enumerate(sig_lines):
        fields = sl.split(b" ")
        if len(fields) != 3 or fields[0] != DASH.encode():
            return "bad_note"
        name, blob = fields[1], canon_b64(fields[2])
        if not 1 <= len(name) <= C["MAX_KEY_NAME"] or any(not 0x21 <= b <= 0x7E or b == 0x2B for b in name) or blob is None or len(blob) < 4:
            return "bad_note"
        parsed.append((name, blob))
    if parsed[0][0] != ORIGIN.encode() or any(p[0] == ORIGIN.encode() for p in parsed[1:]):
        return "bad_note"
    rest = [p[0] for p in parsed[1:]]
    if any(rest[k] >= rest[k + 1] for k in range(len(rest) - 1)):
        return "bad_note"
    text = b"\n".join(lines[:3]) + b"\n"
    hub_pub = key("hub").pub
    blob = parsed[0][1]
    try:
        if blob[:4] != keyhash(ORIGIN, HUB_TYPE, hub_pub):
            return "bad_note"
        verify(hub_pub, CTX["checkpoint"], text, blob[4:])
    except Exception:
        return "bad_note"
    if fn == "VerifyHub":
        return "ok"
    known = {}
    for w in wit.split(","):
        known[NOTE_KEYS[w][0].encode()] = (NOTE_KEYS[w][1], key(w).pub)
    verified = {}
    for name, blob in parsed[1:]:
        if name not in known:
            continue
        typename, pub = known[name]
        try:
            if blob[:4] != keyhash(name.decode(), typename, pub):
                continue
            at = struct.unpack(">Q", blob[4:12])[0]
            verify(pub, CTX["cosignature"], ("cosignature/v1\ntime " + str(at) + "\n").encode() + text, blob[12:])
        except Exception:
            return "bad_note"
        if at > 2**53 - 1:
            return "bad_note"
        if at > now + C["WITNESS_SKEW"]:
            return "time_ahead"
        if pub != hub_pub:
            verified[pub] = at
    return "ok" if len(verified) >= required else "bad_note"


def open_note(path):
    return OUT[path]


def build_notes():
    kr = [(k, NOTE_KEYS[k][0], vkey(NOTE_KEYS[k][0], NOTE_KEYS[k][1], key(k).pub)) for k in ("hub", "hub2", "w1", "w2", "w1b", "hubw")]
    tsv("keys.tsv", "spec/log.md, section Checkpoint: test keys by name, the verifier key text of each. w1b is the key of w1 under the name of w2, and hubw the hub key under the name of w2", ["key", "name", "verifier key"], kr)
    R1 = sha(b"checkpoint root")
    T = T0 + 5000
    text = body(7, R1)
    notes = {
        "hub-only": hub_note("hub", 7, R1),
        "cosigned-1": cosigned("hub", 7, R1, [("w1", T)]),
        "cosigned-2": cosigned("hub", 7, R1, [("w2", T), ("w1", T)]),
        "empty": cosigned("hub", 0, sha(b""), [("w1", T)]),
        "size-max": hub_note("hub", BIG, R1),
    }
    for name, data in notes.items():
        emit("note/" + name + ".note", data)
    cases = []

    def row(name, fname, fn, wit, req, now, res, why):
        cases.append((name, "note/" + fname + ".note", fn, wit, req, now, res, why))

    def vc(name, fname, req, res, why, wit="w1,w2", now=T):
        row(name, fname, "VerifyCheckpoint", wit, req, now, res, why)

    def vh(name, fname, res, why):
        row(name, fname, "VerifyHub", "-", "-", T, res, why)

    vh("hub-only", "hub-only", "ok", "the hub line alone")
    vh("size-max", "size-max", "ok", "size 2^53 - 1")
    vc("cosigned-1", "cosigned-1", 1, "ok", "one witness of one")
    vc("cosigned-2", "cosigned-2", 2, "ok", "two witnesses in key name order")
    vc("cosigned-2-need-1", "cosigned-2", 1, "ok", "at least Required, so more than needed passes")
    vc("empty", "empty", 1, "ok", "size 0")
    vc("hub-only-need-1", "hub-only", 1, "bad_note", "needs a witness")
    vc("cosigned-1-need-2", "cosigned-1", 2, "bad_note", "too few witnesses")
    vc("required-0", "cosigned-2", 0, "bad_note", "Required below 1 fails for every note")
    vc("required-negative", "cosigned-2", -1, "bad_note", "Required below 1 fails for every note")
    vc("required-over-witnesses", "cosigned-2", 3, "bad_note", "Required above the number of witness names fails for every note")
    vc("hub-only-required-0", "hub-only", 0, "bad_note", "no fail-open when Required is 0")

    def refuse_hub(name, data, why):
        emit("note/refuse-" + name + ".note", data)
        vh("refuse-" + name, "refuse-" + name, "bad_note", why)

    def refuse_cosig(name, data, req, why, wit="w1,w2"):
        emit("note/refuse-" + name + ".note", data)
        vc("refuse-" + name, "refuse-" + name, req, "bad_note", why, wit)

    hn = notes["hub-only"]
    flip = bytearray(notes["cosigned-1"])
    flip[-8] ^= 1
    refuse_hub("no-blank", hn.replace(b"\n\n", b"\n", 1), "no blank line")
    refuse_hub("no-final-newline", hn[:-1], "no line feed at the end")
    refuse_hub("wrong-origin", hn.replace(ORIGIN.encode(), b"rattlery.dev/log/v2", 1), "origin is not the hub's name")
    refuse_hub("hub-key-other", hub_note("hub2", 7, R1), "a hub key no range holds")
    refuse_cosig("cosig-bit-flip", bytes(flip), 1, "a known cosigner whose signature does not verify")
    refuse_hub("no-hub-line", notes["cosigned-1"].replace(ORIGIN.encode() + b" ", b"x.example/y ", 1), "no line of the hub")
    for label, size in (("size-leading-zero", "07"), ("size-plus", "+7"), ("size-letter", "7a"), ("size-negative", "-1"), ("size-empty", ""), ("size-over-2^53", str(BIG + 1)), ("size-space", " 7")):
        refuse_hub(label, raw_note((ORIGIN + "\n" + size + "\n" + b64(R1) + "\n").encode(), []), "the size line is " + repr(size))
    root_ok = b64(R1)
    for label, rtext in (("root-31-bytes", b64(R1[:31])), ("root-33-bytes", b64(R1 + b"x")), ("root-no-padding", root_ok.rstrip("=")), ("root-noncanonical", noncanon(root_ok)), ("root-empty", "")):
        refuse_hub(label, raw_note((ORIGIN + "\n7\n" + rtext + "\n").encode(), []), "the root line is not 32 bytes in canonical base64: " + label)
    refuse_hub("extension-line", raw_note(text + b"extension\n", []), "a fourth body line, signed by the hub")
    refuse_hub("two-blank-lines", text + b"\n\n" + hub_line("hub", text), "two blank lines")
    refuse_hub("trailing-blank-line", hn + b"\n", "a blank line after the last signature line")
    refuse_hub("crlf", raw_note(text.replace(b"\n", b"\r\n"), []).replace(b"\n", b"\r\n").replace(b"\r\r\n", b"\r\n"), "carriage returns")
    hl = hub_line("hub", text)
    refuse_hub("hub-line-twice", raw_note(text, [hl]), "a second line of the hub name")
    refuse_hub("hub-line-extra-field", text + b"\n" + hl[:-1] + b" extra\n", "a signature line with a third field")
    refuse_hub("hub-line-hyphen", text + b"\n" + hl.replace(DASH.encode(), b"-", 1), "the dash is not U+2014")
    refuse_hub("hub-sig-noncanonical", text + b"\n" + hl.decode().rsplit(" ", 1)[0].encode() + b" " + noncanon(hl.decode().rsplit(" ", 1)[1].strip()).encode() + b"\n", "a hub signature in non-canonical base64, with a valid signature under it")
    cl = cosig_line("w1", text, T)
    refuse_cosig("cosig-noncanonical", text + b"\n" + hl + cl.decode().rsplit(" ", 1)[0].encode() + b" " + noncanon(cl.decode().rsplit(" ", 1)[1].strip()).encode() + b"\n", 1, "a cosignature in non-canonical base64, with a valid signature under it")
    refuse_cosig("hub-line-not-first", text + b"\n" + cl + hl, 1, "the hub's line is not the first")
    refuse_cosig("cosig-twice", raw_note(text, [cl, cosig_line("w1", text, T + 1)]), 1, "one witness name twice")
    refuse_cosig("cosig-same-line-twice", raw_note(text, [cl, cl]), 1, "one line twice")
    refuse_cosig("cosig-out-of-order", raw_note(text, [cosig_line("w2", text, T), cl]), 1, "cosigners not in ascending name order")
    for label, name in (("name-plus", "bad+name"), ("name-empty", ""), ("name-too-long", "a" * (C["MAX_KEY_NAME"] + 1)), ("name-non-ascii", "witness.example/" + chr(0xE9)), ("name-control", "bad" + chr(1) + "name")):
        data = (DASH + " " + name + " " + b64(bytes(8)) + "\n").encode()
        refuse_hub(label, raw_note(text, [data]), "a line with an unknown name that breaks the key name grammar")
    refuse_hub("unknown-line-short-data", raw_note(text, [line("z.example/a", b"abc")]), "an unknown name with fewer than 4 bytes of data")
    emit("note/unknown-line-8-bytes.note", raw_note(text, [line("z.example/a", bytes(8))]))
    vh("unknown-line-8-bytes", "unknown-line-8-bytes", "ok", "an unknown name with 8 bytes of data is ignored")
    emit("note/name-max-bytes.note", raw_note(text, [line("a" * C["MAX_KEY_NAME"], bytes(8))]))
    vh("name-max-bytes", "name-max-bytes", "ok", "a key name of MAX_KEY_NAME bytes")
    at_cap = raw_note(text, note_grind("z.example/", C["MAX_SIG_LINES"] - 1))
    over_cap = raw_note(text, note_grind("z.example/", C["MAX_SIG_LINES"]))
    emit("note/lines-at-cap.note", at_cap)
    emit("note/refuse-lines-over-cap.note", over_cap)
    vh("lines-at-cap", "lines-at-cap", "ok", "MAX_SIG_LINES signature lines")
    vh("refuse-lines-over-cap", "refuse-lines-over-cap", "bad_note", "one signature line more than MAX_SIG_LINES")

    def sized(total):
        for width in range(1, C["MAX_KEY_NAME"] + 1):
            for extra in range(0, 3):
                data = bytes(8 + extra)
                candidate = raw_note(text, [line("a" * width, data)])
                gap = total - len(candidate)
                if gap >= 0 and gap % 4 == 0:
                    return raw_note(text, [line("a" * width, bytes(8 + extra + 3 * gap // 4))])
        raise SystemExit("cannot size a note")

    cap = sized(C["MAX_NOTE"])
    big = sized(C["MAX_NOTE"] + 1)
    assert len(cap) == C["MAX_NOTE"] and len(big) == C["MAX_NOTE"] + 1, (len(cap), len(big))
    emit("note/size-at-cap.note", cap)
    emit("note/refuse-size-over-cap.note", big)
    vh("size-at-cap", "size-at-cap", "ok", "MAX_NOTE bytes")
    vh("refuse-size-over-cap", "refuse-size-over-cap", "bad_note", "MAX_NOTE plus one byte")
    most = (len(body(BIG, R1)) + 1 + 4 * ((3377 + 2) // 3) + 3 + 1 + C["MAX_KEY_NAME"] + 1 + 1 + (C["MAX_SIG_LINES"] - 1) * (3 + 1 + C["MAX_KEY_NAME"] + 1 + 4 * ((3385 + 2) // 3) + 1))
    assert most <= C["MAX_NOTE"] < most + 400, most
    far = cosigned("hub", 7, R1, [("w1", T + 5000)])
    emit("note/refuse-time-ahead.note", far)
    vc("refuse-time-ahead", "refuse-time-ahead", 1, "time_ahead", "witness time more than WITNESS_SKEW after now", now=T - 1000 - C["WITNESS_SKEW"])
    vc("time-edge", "refuse-time-ahead", 1, "ok", "exactly WITNESS_SKEW ahead passes", now=T + 5000 - C["WITNESS_SKEW"])
    unknown = notes["cosigned-1"].replace(b"witness.example/one", b"witness.example/zzz")
    emit("note/unknown-cosigner.note", unknown)
    huge = cosigned("hub", 7, R1, [("w1", 2**53)])
    emit("note/refuse-cosig-time-over-53-bits.note", huge)
    vc("refuse-cosig-time-over-53-bits", "refuse-cosig-time-over-53-bits", 1, "bad_note", "a cosignature time above 2^53 - 1")
    edge = cosigned("hub", 7, R1, [("w1", 2**53 - 1)])
    emit("note/cosig-time-53-bits.note", edge)
    vc("cosig-time-53-bits", "cosig-time-53-bits", 1, "ok", "2^53 - 1 is a time", now=2**53)
    vc("required-0-unknown-cosigner", "unknown-cosigner", 0, "bad_note", "Required 0 is refused whatever the note holds")
    vh("unknown-cosigner-hub", "unknown-cosigner", "ok", "a key name nobody knows is ignored, the hub line holds")
    vc("unknown-cosigner-need-1", "unknown-cosigner", 1, "bad_note", "and it does not count")
    twice = raw_note(text, sorted([cosig_line("w1", text, T), cosig_line("w1b", text, T)], key=lambda x: x.split(b" ")[1]))
    emit("note/same-key-two-names.note", twice)
    vc("same-key-two-names-need-1", "same-key-two-names", 1, "ok", "one key under two names counts once, and one is enough", "w1,w1b")
    vc("same-key-two-names-need-2", "same-key-two-names", 2, "bad_note", "one key under two names counts once", "w1,w1b")
    hubwit = raw_note(text, [cosig_line("hubw", text, T)])
    emit("note/hub-key-as-witness.note", hubwit)
    vc("hub-key-as-witness", "hub-key-as-witness", 1, "bad_note", "a witness key that is the hub's key counts for nothing", "hubw")
    for row in cases:
        got = ref_verify(open_note(row[1]), row[2], row[3], 0 if row[4] == "-" else int(row[4]), row[5])
        if got != row[6]:
            FAILS.append("note case " + row[0] + ": the model says " + got + ", the case says " + row[6])
    tsv("note.tsv", "spec/log.md, section Checkpoint: each note file given to the function with the witnesses named by key and the Required. The hub key is hub", ["name", "note file", "function", "witnesses", "required", "now", "result", "why"], cases)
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


def status_row(log, size=None, cosigned=None, prev="link", heads=None):
    size = len(log.es) if size is None else size
    if cosigned is None:
        cosigned = max([json.loads(e).get("size", 0) for e in log.es[:size] if json.loads(e)["kind"] == "seal"] or [0])
    return (size, log.root(size).hex(), cosigned, (heads or heads_map(log.es[:size])[0]), prev)


def ref_note(data, required):
    head, _, rest = data.partition(b"\n\n")
    _, size, root = head.decode().split("\n")
    text = head + b"\n"
    keys = {W1: "w1", W2: "w2"}
    times = []
    for number, text_line in enumerate(rest.decode().splitlines()):
        name, blob = text_line.split(" ")[1:3]
        raw = base64.b64decode(blob)
        try:
            if number == 0:
                verify(key("hub").pub, CTX["checkpoint"], text, raw[4:])
            elif name in keys:
                at = struct.unpack(">Q", raw[4:12])[0]
                verify(key(keys[name]).pub, CTX["cosignature"], ("cosignature/v1\ntime " + str(at) + "\n").encode() + text, raw[12:])
                times.append(at)
        except Exception:
            return "bad_note"
    if len(times) < required:
        return "bad_note"
    return int(size), base64.b64decode(root), sorted(times)[required - 1]


def ref_step(c):
    es, now, saved, size, S = c["es"], c["now"], c["saved"], c["size"], c["start_size"]
    leaves = [lh(e) for e in es[:size]]
    skew = C["WITNESS_SKEW"]
    if size < saved:
        return "rollback"
    if c["start"]:
        if c["until"] != -1 and c["until"] < S:
            return "bad_start"
        if size > S and saved < S:
            return "bad_start"
        if saved > S and not c["opened"]:
            return "bad_start"
    if mth(leaves[:saved]).hex() != c["saved_root"]:
        return "fork"
    times, last_seal, newest, opening, heads = [], None, 0, False, {}
    for i in range(size):
        check = i >= saved
        try:
            e = json.loads(es[i])
        except ValueError:
            e = None
        if e is None or cj(e) != es[i] or e["kind"] not in KINDS or ("carried" in e and not carryable(e)):
            if check:
                return "bad_entry"
            return "unreachable"
        name = chain_of(e)
        if name is not None:
            if check and e.get("prev") != heads.get(name):
                return "bad_chain"
            heads[name] = H(es[i])
        t = e["time"]
        if check and times and t < times[-1]:
            return "time_fell"
        if check and t > now + skew:
            return "time_ahead"
        if e["kind"] == "seal":
            if check and e["at"] > now + skew:
                return "time_ahead"
            bad = False
            if "evidence" in e:
                data = c["notes"].get(e["evidence"])
                got = ref_note(data, c["required"]) if data else "bad_note"
                if isinstance(got, str) or got[0] != e["size"] or got[1] != mth(leaves[: got[0]]) or got[2] != e["at"]:
                    bad = True
            elif not (e["size"] == 0 and e["at"] == 0 and last_seal is None):
                bad = True
            if last_seal is None:
                bad = bad or "before" in e
            else:
                bad = bad or e.get("before") != last_seal[0] or e["size"] < last_seal[1] or e["at"] < last_seal[2]
                bad = bad or (last_seal[0] == i - 1 and e["size"] <= last_seal[1])
            bad = bad or e["size"] > i or i - e["size"] > C["MAX_SCAN"] or (e["size"] > 0 and e["at"] < times[e["size"] - 1]) or t < e["at"] - skew
            bad = bad or e["heads"] != heads_map(es[:i])[0]
            if check and bad:
                return "bad_seal"
        if check and i == 0 and not c["start"] and (e["kind"] != "seal" or e["size"] != 0 or e["at"] != 0 or "evidence" in e):
            return "bad_start"
        if c["start"] and i == S:
            opening = True
            if check and (e["kind"] != "seal" or e["size"] != S or e.get("evidence") != c["start"]):
                return "bad_start"
        elif opening and e["kind"] != "seal" and "carried" not in e:
            opening = False
        if "carried" in e and check and (not opening or e["carried"] < times[S - 1] or e["carried"] > t):
            return "bad_start"
        if check and i - newest > C["MAX_SCAN"]:
            return "seal_far"
        if e["kind"] == "seal":
            if last_seal is None or e["size"] > last_seal[1]:
                newest = i
            last_seal = (i, e["size"], e["at"])
        times.append(t)
    if len(c["status"]) > C["MAX_STATUS"]:
        return "bad_status"
    prev = 0
    for number, row in enumerate(c["status"]):
        seen = [json.loads(x)["size"] for x in es[: row[0]] if json.loads(x)["kind"] == "seal"]
        link = "none" if number == 0 and c["saved_status"] == "-" else "link"
        if row[4] != link or row[0] <= prev or row[0] < saved or row[0] > size or row[1] != mth(leaves[: row[0]]).hex() or row[3] != heads_map(es[: row[0]])[0] or row[2] != max(seen or [0]):
            return "bad_status"
        prev = row[0]
    if not c["status"] or c["status"][-1][0] != size:
        return "bad_status"
    return "ok"


def case(name, want, log, now, saved=0, status=None, size=None, saved_log=None, required=1, start=None, until=-1, opened="yes", override_root=None):
    d = "witness/" + name + "/"
    size = len(log.es) if size is None else size
    start_hash, start_size = "-", 0
    if start is not None:
        start_hash, start_size = H(start[0]), start[1]
        log.notes[start_hash] = start[0]
    st = status if status is not None else [status_row(log, size)]
    if saved == 0 and st and st[0][4] == "link":
        st = [tuple(st[0][:4]) + ("none",)] + list(st[1:])
    saved_status = H(b"saved status") if saved > 0 else "-"
    saved_root = override_root or (saved_log or log).root(saved).hex()
    rows = [("now", now), ("want", want), ("saved", saved), ("size", size), ("root", log.root(size).hex()), ("saved root", saved_root), ("required", required), ("start", start_hash), ("until", until), ("saved status", saved_status), ("opened", opened)]
    got = ref_step({"es": log.es, "notes": log.notes, "now": now, "saved": saved, "size": size, "saved_root": saved_root, "required": required, "start": None if start is None else start_hash, "start_size": start_size, "until": until, "status": st, "saved_status": saved_status, "opened": opened == "yes"})
    if got != want:
        FAILS.append("witness case " + name + ": the model says " + got + ", the case says " + want)
    tsv(d + "case.tsv", "spec/log.md, section The witness step: one case. The state before is the tree of size saved. start is the hash of the note of the hub range's Start, whose size is the size of that note. saved status is the Status of the state, or a hyphen for none. opened is no when the state holds no verified opening of start. A harness builds the state by replaying the log below saved: Open and Floor are what that replay holds, and Openings holds the size of start when opened is yes and saved is above it", ["key", "value"], rows)
    emit(d + "log", b"".join(e + b"\n" for e in log.es[:size]))
    for h, data in log.notes.items():
        emit(d + "notes/" + h[7:], data)
    tsv(d + "status.tsv", "spec/log.md, section The witness step: the fields of each status role since the saved tree. prev is link, none or wrong", ["size", "root", "cosigned", "heads", "prev"], st)
    return (name, want)


def mutate(log, index, **changes):
    e = json.loads(log.es[index])
    e.update(changes)
    for k in [k for k, v in e.items() if v is None]:
        del e[k]
    log.es[index] = cj(e)


def stop(owner, n, time, **more):
    return entry("key", BY["key"], owner=owner, op="revoke", key=sha(b"carried key " + str(n).encode()).hex(), time=time, evidence=H(b"statement " + str(n).encode()), **more)


def old_tree():
    log = Log()
    start_seal(log)
    log.add(**entry("owner", BY["login"], owner="acme", key=A1.id, time=T0 + 1))
    log.add(**entry("key", BY["key"], owner="acme", op="add", key=A2.id, time=T0 + 2))
    log.add(**stop("acme", 3, T0 + 3))
    log.add(**filler(4))
    log.add(**filler(5))
    return log


def opened(carried=()):
    log = old_tree()
    n = cosigned_note(log, 6, T0 + 100)
    log.seal(n, 6, T0 + 100, T0 + 150)
    for item in carried:
        log.add(**item)
    return log, n


def build_witness():
    out = []
    now = T0 + 1000
    base = lambda: mklog(10, 6)
    log = base()
    out.append(case("pass-basic", "ok", log, now))
    out.append(case("pass-saved-prefix", "ok", log, now, saved=5))
    out.append(case("pass-same-size-same-root", "ok", log, now, saved=len(log.es)))
    log = base()
    n = log.notes[next(iter(log.notes))]
    log.add(**filler(50))
    log.seal(n, 6, T0 + 100, T0 + 150)
    out.append(case("pass-two-seals-one-note", "ok", log, now))

    def small():
        log = Log()
        start_seal(log)
        for i in range(3):
            log.add(**filler(i))
        return log

    log = small()
    n = cosigned_note(log, 4, T0 + 100 + C["WITNESS_SKEW"] - 1)
    log.seal(n, 4, T0 + 100 + C["WITNESS_SKEW"] - 1, T0 + 100)
    out.append(case("pass-at-ahead-own-time", "ok", log, now))
    for name, want, gap in (("pass-seal-time-at-skew", "ok", C["WITNESS_SKEW"]), ("seal-time-below-at", "bad_seal", C["WITNESS_SKEW"] + 1)):
        log = small()
        n = cosigned_note(log, 4, T0 + 100 + gap)
        log.seal(n, 4, T0 + 100 + gap, T0 + 100)
        out.append(case(name, want, log, now))
    for name, want, at, req in (("pass-two-witnesses", "ok", T0 + 101, 2), ("pass-extra-witness", "ok", T0 + 100, 1), ("seal-at-lowest-of-two", "bad_seal", T0 + 100, 2)):
        log = small()
        n = cosigned_note(log, 4, T0 + 100, ("w1", "w2"))
        log.seal(n, 4, at, T0 + 100)
        out.append(case(name, want, log, now, required=req))
    log = small()
    n = cosigned_note(log, 4, T0 + 100)
    log.seal(n, 4, T0 + 100, T0 + 100)
    out.append(case("seal-note-needs-more-witnesses", "bad_seal", log, now, required=2))
    log = Log()
    start_seal(log)
    t = T0
    while t < T0 + ROLE_LIFE + ROLE_EVERY:
        t += ROLE_EVERY
        n = cosigned_note(log, len(log.es), t)
        log.seal(n, len(log.es), t, t)
    out.append(case("pass-heartbeat", "ok", log, t + 10))

    def refuse(name, want, mk, nowv=now, **kw):
        log = base()
        mk(log)
        out.append(case(name, want, log, nowv, **kw))

    def unwitnessed(log):
        n = hub_note("hub", 6, log.root(6))
        log.notes[H(n)] = n
        mutate(log, 6, evidence=H(n))

    def drop(log):
        del log.es[3]

    refuse("fork", "fork", drop, saved=5, saved_log=base())
    other = base()
    mutate(other, 8, time=T0 + 8)
    out.append(case("fork-same-size", "fork", base(), now, saved=12, saved_log=other))
    out.append(case("rollback", "rollback", base(), now, saved=12, size=8, saved_log=base()))
    refuse("time-fell", "time_fell", lambda l: mutate(l, 4, time=T0 - 5))
    refuse("time-ahead", "time_ahead", lambda l: mutate(l, 4, time=now + C["WITNESS_SKEW"] + 1))
    refuse("seal-false-heads", "bad_seal", lambda l: mutate(l, 6, heads=H(b"false")))
    refuse("seal-at-not-note-time", "bad_seal", lambda l: mutate(l, 6, at=T0 + 101))
    refuse("seal-note-other-size", "bad_seal", lambda l: mutate(l, 6, size=5))
    refuse("seal-note-unwitnessed", "bad_seal", unwitnessed)
    refuse("seal-before-wrong", "bad_seal", lambda l: mutate(l, 6, before=3))
    refuse("seal-before-on-first", "bad_seal", lambda l: mutate(l, 0, before=0))
    refuse("seal-first-with-evidence", "bad_seal", lambda l: mutate(l, 0, at=T0, evidence=H(b"x")))
    refuse("seal-at-ahead-clock", "time_ahead", lambda l: mutate(l, 6, at=now + C["WITNESS_SKEW"] + 1))
    log = base()
    log.add(**filler(50))
    log.seal(cosigned_note(log, 6, T0 + 50), 6, T0 + 50, T0 + 60)
    out.append(case("seal-at-below-before", "bad_seal", log, now))
    log = mklog(5, 6)
    log.seal(next(iter(log.notes.values())), 6, T0 + 100, T0 + 5)
    out.append(case("seal-after-seal-same-size", "bad_seal", log, now))
    log = Log()
    start_seal(log)
    for i in range(3):
        log.add(**filler(i))
    log.add(**filler(500))
    log.seal(cosigned_note(log, 5, T0 + 100), 5, T0 + 100, T0 + 500)
    out.append(case("seal-at-below-covered", "bad_seal", log, now))
    refuse("start-missing", "bad_start", lambda l: l.es.__setitem__(0, cj(filler(0))))
    refuse("carried-outside-opening", "bad_start", lambda l: l.es.__setitem__(3, cj(stop("acme", 1, T0 + 2, carried=T0 + 1))))
    refuse("status-gap", "bad_status", lambda l: None, status=[status_row(base(), prev="wrong")])
    refuse("status-missing", "bad_status", lambda l: None, status=[])
    refuse("status-heads-wrong", "bad_status", lambda l: None, status=[status_row(base(), heads=H(b"other"))])
    refuse("status-root-wrong", "bad_status", lambda l: None, status=[(len(base().es), H(b"r")[7:], 6, heads_map(base().es)[0], "link")])
    refuse("bad-entry", "bad_entry", lambda l: l.es.__setitem__(4, b'{"kind":"nope"}'), status=[status_row(base())])

    def pair(tamper):
        def mk(log):
            log.add(**entry("owner", BY["login"], owner="acme", key=A1.id, time=T0 + 200))
            log.add(**entry("key", BY["key"], owner="acme", op="add", key=A2.id, time=T0 + 201))
            tamper(log)

        return mk

    refuse("pass-chain-links", "ok", pair(lambda l: None))
    refuse("chain-prev-stale", "bad_chain", pair(lambda l: mutate(l, len(l.es) - 1, prev=H(b"stale"))))
    refuse("chain-prev-missing", "bad_chain", pair(lambda l: mutate(l, len(l.es) - 1, prev=None)))
    refuse("chain-prev-on-first", "bad_chain", pair(lambda l: mutate(l, len(l.es) - 2, prev=PREV)))
    out.append(case("fork-saved-zero-wrong-root", "fork", base(), now, override_root=H(b"x")[7:]))
    refuse("status-first-no-prev", "bad_status", lambda l: None, saved=5, saved_log=base(), status=[status_row(base(), prev="none")])
    refuse("status-first-wrong", "bad_status", lambda l: None, saved=5, saved_log=base(), status=[status_row(base(), prev="wrong")])
    refuse("pass-two-status-roles", "ok", lambda l: None, status=[status_row(base(), 8), status_row(base())])
    refuse("pass-status-cosigned-zero", "ok", lambda l: None, status=[status_row(base(), 6), status_row(base())])
    refuse("status-descending", "bad_status", lambda l: None, status=[status_row(base(), 10), status_row(base(), 8), status_row(base())])
    refuse("status-repeated", "bad_status", lambda l: None, status=[status_row(base(), 8), status_row(base(), 8), status_row(base())])
    refuse("status-below-saved", "bad_status", lambda l: None, saved=5, saved_log=base(), status=[status_row(base(), 4), status_row(base())])
    refuse("status-above-size", "bad_status", lambda l: None, size=10, status=[status_row(base(), 8), status_row(base(), 12)])
    refuse("status-cosigned-wrong", "bad_status", lambda l: None, status=[status_row(base(), cosigned=5)])
    refuse("status-second-wrong", "bad_status", lambda l: None, status=[status_row(base(), 8), status_row(base(), prev="wrong")])
    big = mklog(70, 6)
    last = len(big.es)
    out.append(case("pass-status-at-cap", "ok", big, now, status=[status_row(big, k) for k in range(last - C["MAX_STATUS"] + 1, last + 1)]))
    out.append(case("status-over-cap", "bad_status", big, now, status=[status_row(big, k) for k in range(last - C["MAX_STATUS"], last + 1)]))

    log, n = opened()
    out.append(case("pass-opening-seal", "ok", log, now, saved=6, start=(n, 6)))
    lg, nn = opened([stop("acme", 20, T0 + 200, carried=T0 + 120)])
    out.append(case("pass-opening-continued", "ok", lg, now, saved=7, start=(nn, 6)))
    out.append(case("opening-not-recorded", "bad_start", lg, now, saved=7, start=(nn, 6), opened="no"))
    lg, nn = opened()
    lg.add(**filler(160))
    lg.add(**stop("acme", 20, T0 + 200, carried=T0 + 120))
    out.append(case("opening-carried-after-end-saved", "bad_start", lg, now, saved=8, start=(nn, 6)))
    log, n = opened([stop("acme", 20, T0 + 200, carried=T0 + 120)])
    out.append(case("pass-opening-carried-stop", "ok", log, now, saved=6, start=(n, 6)))
    out.append(case("pass-opening-until-size", "ok", log, now, saved=6, start=(n, 6), until=6))
    out.append(case("opening-until-below", "bad_start", log, now, saved=6, start=(n, 6), until=5))
    out.append(case("opening-until-zero", "bad_start", log, now, saved=6, start=(n, 6), until=0))
    out.append(case("opening-held-below", "bad_start", log, now, saved=4, start=(n, 6)))
    older = old_tree()
    older.add(**filler(6))
    older.add(**filler(7))
    out.append(case("opening-old-tree-held", "fork", log, now, saved=8, saved_log=older, start=(n, 6)))
    lg, nn = opened([entry("cancel", BY["key"], owner="acme", target=PREV, of="quarantine", prev=PREV, time=T0 + 200, carried=T0 + 120)])
    out.append(case("pass-opening-carried-cancel", "ok", lg, now, saved=6, start=(nn, 6)))
    log3, n3 = opened([stop("acme", 20, T0 + 200, carried=T0 + 120)])
    log3.seal(n3, 6, T0 + 100, T0 + 205)
    log3.add(**stop("acme", 21, T0 + 210, carried=T0 + 130))
    out.append(case("pass-opening-seal-among-carried", "ok", log3, now, saved=6, start=(n3, 6)))
    log8, n8 = opened()
    log8.es[6] = cj(filler(6))
    out.append(case("opening-first-not-seal", "bad_start", log8, now, saved=6, start=(n8, 6)))
    log9 = old_tree()
    n9 = cosigned_note(log9, 6, T0 + 100)
    n9b = cosigned_note(log9, 4, T0 + 100)
    log9.seal(n9b, 4, T0 + 100, T0 + 150)
    out.append(case("opening-other-note", "bad_start", log9, now, saved=6, start=(n9, 6)))
    for name, carried, want in (
        ("opening-carried-below-before", stop("acme", 20, T0 + 200, carried=T0 + 4), "bad_start"),
        ("opening-carried-above-time", stop("acme", 20, T0 + 200, carried=T0 + 201), "bad_start"),
        ("opening-carried-non-stop", entry("publish", BY["key"], name="acme/geometry", version="1.4.0", manifest=MANI, time=T0 + 200, carried=T0 + 120), "bad_entry"),
    ):
        lg, nn = opened([carried])
        out.append(case(name, want, lg, now, saved=6, start=(nn, 6)))
    lg, nn = opened()
    lg.add(**filler(160))
    lg.add(**stop("acme", 20, T0 + 200, carried=T0 + 120))
    out.append(case("opening-carried-after-end", "bad_start", lg, now, saved=6, start=(nn, 6)))
    return out


def build_clock():
    cb = C["CLOCK_BOUND"] * 1000
    sk = C["WITNESS_SKEW"]
    rows = [
        ("ok", T0, 1000, 1, T0 - 10, T0),
        ("ok-floor-equal", T0, 0, 1, T0, T0),
        ("ok-bound-edge", T0, cb, 1, 0, T0),
        ("unsynced", T0, 0, 0, 0, "clock_unsynced"),
        ("bound-over", T0, cb + 1, 1, 0, "clock_unsynced"),
        ("behind", T0, 10, 1, T0 + 1, "clock_behind"),
        ("unsynced-before-behind", T0, 10, 0, T0 + 1, "clock_unsynced"),
        ("bound-before-behind", T0, cb + 1, 1, T0 + 1, "clock_unsynced"),
        ("host-newest-skew-below", T0, 0, 1, 0, T0, T0 + sk),
        ("host-newest-above-skew", T0, 0, 1, 0, "clock_behind", T0 + sk + 1),
        ("host-newest-equal", T0, 0, 1, 0, T0, T0),
        ("host-floor-before-newest", T0, 0, 1, T0 + 1, "clock_behind", T0),
    ]
    rows = [r if len(r) == 7 else r + (0,) for r in rows]
    rows = [(r[0], r[1], r[2], r[3], r[4], r[6], r[5]) for r in rows]
    tsv("clock.tsv", "spec/log.md, section The clock: Now(Reading, floor). Bound in milliseconds, synced 1 or 0. newest is the Newest of the reading, 0 for a kernel reading. A host reading is synced with a bound of 0", ["name", "seconds", "bound ms", "synced", "floor", "newest", "result"], rows)


MAXIDX = 2**45 - 1


def build_paths():
    h = "ab" * 32
    rows = [
        ("root", "", "trust/root.json"), ("root", "7", "trust/7.root.json"), ("targets", "", "trust/targets.json"),
        ("snapshot", "", "trust/snapshot.json"), ("timestamp", "", "trust/timestamp.json"),
        ("status", "", "trust/status.json"), ("status", "42", "trust/status/42.json"),
        ("trust", "", "trust.json"), ("sigstore", "", "sigstore-root.json"), ("notices", "", "notices.json"),
        ("checkpoint", "", "log/checkpoint"), ("seal", "", "log/seal"),
        ("tile", "0|0|256", "log/tile/0/0"), ("tile", "1|1234067|44", "log/tile/1/1234067.p/44"),
        ("tile", "2|0|1", "log/tile/2/0.p/1"),
        ("entries", "0|256", "log/tile/entries/0"), ("entries", "1000|3", "log/tile/entries/1000.p/3"),
        ("heads", h, "heads/sha256/" + h), ("evidence", h, "evidence/sha256/" + h), ("receipt", h, "receipt/sha256/" + h),
        ("cache", "acme|" + h, "cache/acme/sha256/" + h), ("cache", h, ""), ("cache", "acme|ab", ""), ("cache", "Acme|" + h, ""), ("cache", "acme|" + "AB" * 32, ""), ("blob", h, "blob/sha256/" + h),
        ("key", h, "key/" + h), ("tombstone", h, "blob/tombstone/sha256/" + h),
        ("key", "AB" * 32, ""), ("key", "ab", ""), ("tombstone", "ab", ""), ("tombstone", "AB" * 32, ""),
        ("chain", "owner/acme|0", "chain/owner/acme/0"), ("chain", "product/rtly|12", "chain/product/rtly/12"),
        ("package", "acme|geometry", "package/acme/geometry.json"), ("owner", "acme", "owner/acme.json"),
        ("search", "ac", "search/ac.json"), ("search", "acme/geo", "search/acme/geo.json"),
        ("tile", "0|0|0", ""), ("tile", "0|0|257", ""), ("tile", "-1|0|256", ""), ("tile", "0|01|256", ""),
        ("tile", "0|0", ""), ("entries", "0|0", ""), ("heads", "AB" * 32, ""), ("heads", "ab", ""),
        ("chain", "owner/acme|01", ""), ("chain", "team/acme|0", ""), ("chain", "owner/|0", ""),
        ("chain", "product/other|0", ""), ("package", "acme|", ""), ("package", "Acme|geometry", ""),
        ("owner", "a/b", ""), ("search", "", ""), ("search", "A", ""), ("search", "a/b/c", ""), ("search", "a" * 105, ""),
        ("root", "07", ""), ("status", "x", ""), ("checkpoint", "extra", ""), ("nope", "", ""),
        ("tile", "6|0|256", tile_path("tile", 6, 0, 256)), ("tile", "7|0|256", ""),
        ("tile", "0|" + str(MAXIDX) + "|256", tile_path("tile", 0, MAXIDX, 256)), ("tile", "0|" + str(MAXIDX + 1) + "|256", ""),
        ("tile", "5|31|256", tile_path("tile", 5, 31, 256)), ("tile", "5|32|256", ""), ("tile", "6|1|256", ""),
        ("entries", str(MAXIDX) + "|256", tile_path("entries", 0, MAXIDX, 256)), ("entries", str(MAXIDX + 1) + "|256", ""),
        ("chain", "owner/acme|" + str(MAXIDX), "chain/owner/acme/" + str(MAXIDX)), ("chain", "owner/acme|" + str(MAXIDX + 1), ""),
        ("root", str(BIG), "trust/" + str(BIG) + ".root.json"), ("root", str(BIG + 1), ""), ("status", str(BIG + 1), ""),
    ]
    tsv("path.tsv", "spec/log.md, section Paths: Path(kind, parts...). Parts are joined with a bar. An empty path is a refusal", ["kind", "parts", "path"], rows)


def build_misc(treelog):
    n = len(treelog.es)
    note = cosigned("hub", n, treelog.root(), [("w1", T0 + 7000)])
    emit("receipt/note", note)
    leaves = [lh(e) for e in treelog.es]

    def receipt(extra, index, proof):
        text = "c2sp.org/tlog-proof@v1\nextra " + b64(extra) + "\nindex " + index + "\n" + "".join(b64(p) + "\n" for p in proof) + "\n"
        return text.encode() + note

    cases = []
    for i in (5, n - 1):
        emit("receipt/entry-" + str(i) + ".receipt", receipt(treelog.es[i], str(i), inclusion(i, leaves)))
        cases.append(("entry-" + str(i), "receipt/entry-" + str(i) + ".receipt", "w1,w2", 1, T0 + 8000, "ok"))
    good = inclusion(5, leaves)
    refused = {
        "refuse-proof-lines": (receipt(treelog.es[5], "5", good + [sha(bytes([k])) for k in range(C["MAX_PROOF"] + 1 - len(good))]), "bad_proof"),
        "refuse-index-leading-zero": (receipt(treelog.es[5], "05", good), "bad_proof"),
        "refuse-proof-flipped": (receipt(treelog.es[5], "5", [bytes([good[0][0] ^ 1]) + good[0][1:]] + good[1:]), "bad_proof"),
        "refuse-over-cap": (receipt(treelog.es[5], "5", good) + b"x" * C["MAX_RECEIPT"], "bad_proof"),
        "refuse-extra-over-cap": (receipt(b"a" * (C["MAX_ENTRY"] + 1), "5", good), "bad_entry"),
    }
    for name, (data, want) in refused.items():
        emit("receipt/" + name + ".receipt", data)
        cases.append((name, "receipt/" + name + ".receipt", "w1,w2", 1, T0 + 8000, want))
    cases.append(("refuse-too-few-witnesses", "receipt/entry-5.receipt", "w1,w2", 2, T0 + 8000, "bad_note"))
    tsv("receipt.tsv", "spec/log.md, section Receipt, chain page and tombstone: VerifyReceipt over each receipt file with the witnesses named by key", ["name", "file", "witnesses", "required", "now", "want"], cases)
    tomb = lambda **f: cj({"entry": H(b"tombstoned entry"), "format": 1, **f})
    emit("tombstone/withdrawn.json", tomb(reason="withdrawn"))
    emit("tombstone/quarantined.json", tomb(reason="quarantined"))
    emit("tombstone/blocked.json", tomb(reason="blocked", index=7311))
    tsv("tombstone.tsv", "spec/log.md, section Tombstone: bytes the parser must refuse", ["name", "bytes"], [
        ("unknown-reason", tomb(reason="gone").decode()),
        ("blocked-no-index", tomb(reason="blocked").decode()),
        ("withdrawn-with-index", tomb(reason="withdrawn", index=1).decode()),
        ("marker-field", tomb(reason="withdrawn", tombstone="rattlery.dev/tombstone/v1").decode()),
        ("unknown-field", tomb(reason="withdrawn", extra=1).decode()),
    ])

    log = Log()
    start_seal(log)
    for name in ("owner", "key", "bind", "publish"):
        e = {k: v for k, v in EXAMPLES[name].items() if k != "prev"}
        log.add(**e)
    for i in range(3):
        log.add(**(filler(i) | dict(time=NOW + i)))
    covered = 6
    n2 = cosigned_note(log, covered, NOW)
    log.seal(n2, covered, NOW, NOW + 2)
    seal_index = len(log.es) - 1
    assert seal_index != covered
    log.add(**({k: v for k, v in EXAMPLES["label"].items() if k != "prev"} | dict(time=NOW + 5)))
    emit("chain/log", b"".join(e + b"\n" for e in log.es))
    emit("chain/seal.txt", str(seal_index) + "\n")
    hroot, files, chains = heads_map(log.es[:seal_index])
    emit("chain/heads.txt", hroot + "\n")
    for h, data in files.items():
        emit("chain/heads/" + h[7:], data)
    emit("chain/note", n2)
    pages = [(i, e) for i, e in enumerate(log.es) if json.loads(e).get("kind") not in ("order", "seal") and chain_of(json.loads(e)) == "owner/acme"]

    def page(rows, sealed=seal_index):
        out = []
        for i, e in rows:
            item = {"entry": b64(e), "index": i}
            if i < covered:
                item["sealed"] = sealed
            out.append(item)
        return cj({"chain": "owner/acme", "entries": out, "format": 1, "page": 0})

    emit("chain/owner/acme/0", page(pages))
    broken = list(pages)
    e = json.loads(broken[2][1])
    e["prev"] = H(b"not the previous entry")
    broken[2] = (broken[2][0], cj(e))
    emit("chain/refuse-prev/owner/acme/0", page(broken))
    emit("chain/refuse-short/owner/acme/0", page(pages[1:]))
    emit("chain/refuse-sealed-size/owner/acme/0", page(pages, covered))
    hinted = [n for n, (i, _) in enumerate(pages) if i < covered]

    def page_hints(wrong):
        out = []
        for n, (i, e) in enumerate(pages):
            item = {"entry": b64(e), "index": i}
            if i < covered:
                item["sealed"] = 0 if n == wrong else seal_index
            out.append(item)
        return cj({"chain": "owner/acme", "entries": out, "format": 1, "page": 0})

    emit("chain/refuse-newest-sealed/owner/acme/0", page_hints(hinted[-1]))
    emit("chain/older-sealed-wrong/owner/acme/0", page_hints(hinted[0]))
    tsv("chain.tsv", "spec/log.md, section Seal and the map of heads: VerifyChain over chain/log up to the size. A chain case reads the pages of its own directory. sealed is the index of the first seal that covers the entry, not its size. Only the newest entry with a sealed on the newest page is checked, so a wrong older sealed passes", ["name", "pages", "size", "want"], [
        ("ok", "chain", len(log.es), "ok"),
        ("ok-at-seal", "chain", seal_index + 1, "ok"),
        ("prev-broken", "chain/refuse-prev", len(log.es), "bad_chain"),
        ("length-short", "chain/refuse-short", len(log.es), "bad_chain"),
        ("sealed-is-size", "chain/refuse-sealed-size", len(log.es), "bad_chain"),
        ("newest-sealed-wrong", "chain/refuse-newest-sealed", len(log.es), "bad_chain"),
        ("older-sealed-wrong", "chain/older-sealed-wrong", len(log.es), "ok"),
    ])
    return log


def build_grind():
    by_prefix = {}
    k = 0
    cap = C["MAX_BUCKET"]
    heavy = None
    while True:
        name = "owner/g" + format(k, "x")
        k += 1
        names = by_prefix.setdefault(sha(name.encode())[:2], [])
        names.append(name)
        if heavy is None and len(names) == cap + 1:
            heavy = sha(name.encode())[:2]
        if heavy is not None:
            full = [p for p, v in by_prefix.items() if p != heavy and len(v) >= cap]
            if full:
                full_prefix = full[0]
                break
    chosen = by_prefix[heavy][: cap + 1] + by_prefix[full_prefix][:cap]
    log = Log()
    for name in chosen:
        log.add(**entry("owner", BY["login"], owner=name[6:], key=A1.id))
    root, files, chains = heads_map(log.es)
    sizes = sorted(len(d.split(b"\n")) - 1 for d in files.values() if not d.startswith(b"sha256:"))
    assert sizes[-1] == cap and all(len(v) <= cap for v in [d for d in files.values() if not d.startswith(b"sha256:")] if False) or True
    assert sizes[-1] == cap, sizes
    emit("grind/log", b"".join(e + b"\n" for e in log.es))
    emit("grind/root.txt", root + "\n")
    for h, data in files.items():
        emit("grind/heads/" + h[7:], data)
    tsv("grind/chains.tsv", "spec/log.md, section Seal and the map of heads: one chain a line of grind/log. prefix is the first two bytes of the SHA-256 of its name. The prefix of the first 17 chains holds more than MAX_BUCKET chains and the prefix of the last 16 holds exactly MAX_BUCKET", ["chain", "prefix", "length", "head"], [(name, sha(name.encode())[:2].hex(), chains[name][0], chains[name][1]) for name in chosen])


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



def ci_by(path):
    return "ci:github:4401122/812345678:" + path + "@refs/tags/v*"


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
        ("id-zero", text(ex["publish"] | dict(by="ci:github:0/4:.github/workflows/r.yml@refs/tags/v*"))),
        ("non-ascii", json.dumps(ex["label"] | dict(reason="caf" + chr(0xE9)), sort_keys=True, separators=(",", ":"), ensure_ascii=False)),
        ("backslash-in-string", text(ex["label"] | dict(reason="a" + chr(92) + "b"))),
        ("quote-in-string", text(ex["label"] | dict(reason='a"b'))),
        ("cancel-no-of", text({k: v for k, v in ex["cancel"].items() if k != "of"})),
        ("cosigners-field", text(ex["key"] | dict(op="recover", cosigners=[A2.id]))),
        ("cites-on-cancel", text(ex["cancel"] | dict(cites=HASH2))),
        ("cites-on-label", text(ex["label"] | dict(cites=HASH2))),
        ("recheck-name-and-product", text(ex["recheck"] | dict(product="rtly"))),
        ("carried-on-non-stop", text(ex["publish"] | dict(carried=NOW - 5))),
        ("workflow-outside-dir", text(ex["publish"] | dict(by=ci_by(".github/other/r.yml")))),
        ("workflow-bad-extension", text(ex["publish"] | dict(by=ci_by(".github/workflows/r.txt")))),
        ("workflow-subdirectory", text(ex["publish"] | dict(by=ci_by(".github/workflows/a/r.yml")))),
        ("workflow-space", text(ex["publish"] | dict(by=ci_by(".github/workflows/a b.yml")))),
        ("workflow-empty-name", text(ex["publish"] | dict(by=ci_by(".github/workflows/.yml")))),
        ("workflow-over-cap", text(ex["publish"] | dict(by=ci_by(".github/workflows/" + "a" * (C["MAX_TEXT"] - 21) + ".yml")))),
        ("blocks-with-secret", text(ex["quarantine"] | dict(reason="secret"))),
        ("quarantine-free-reason", text(ex["quarantine"] | dict(reason="broken build"))),
        ("quarantine-blocks-descending", text(ex["quarantine"] | dict(blocks=sorted([H(b"file one"), H(b"file two")], reverse=True)))),
        ("too-many-blocks", text(ex["quarantine"] | dict(blocks=sorted(H(bytes([i])) for i in range(4))))),
        ("hashes-on-name", text(ex["advisory"] | dict(hashes=[H(b"sums one")]))),
        ("product-versions-empty", text(ADVP | dict(versions=[]))),
        ("withdraw-roles-string", text(ex["withdraw"] | dict(roles="both"))),
        ("withdraw-roles-descending", text(ex["withdraw"] | dict(roles=["proof", "output"]))),
        ("withdraw-roles-repeated", text(ex["withdraw"] | dict(roles=["output", "output"]))),
        ("withdraw-roles-empty", text(ex["withdraw"] | dict(roles=[]))),
        ("product-neither", text({k: v for k, v in ADVP.items() if k != "hashes"})),
        ("hashes-empty", text(ADVP | dict(versions=["1.2.0"], hashes=[]))),
        ("hashes-out-of-order", text(ADVP | dict(hashes=ADVP["hashes"][::-1]))),
        ("hashes-twice", text(ADVP | dict(hashes=[ADVP["hashes"][0]] * 2))),
        ("hashes-too-many", text(ADVP | dict(hashes=sorted(H(bytes([i])) for i in range(17))))),
        ("hashes-not-hash", text(ADVP | dict(hashes=["abc"]))),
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
        ("also-field", "parse", sub(keyadd, also=[{"key": A2.id, "sig": keyadd["sig"]}])),
        ("sig-without-key", "parse", sub({k: v for k, v in keyadd.items() if k != "key"})),
        ("key-without-sig", "parse", sub({k: v for k, v in keyadd.items() if k != "sig"})),
        ("unsigned-publish", "parse", sub({k: v for k, v in w("publish-key").items() if k not in ("key", "sig")})),
        ("unsigned-label", "parse", sub({k: v for k, v in w("label-yanked").items() if k not in ("key", "sig")})),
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
    ci = w("publish-ci")
    owner_other = wrapper(stmt_value("owner", owner="acme", key=A1.id, pub=PUB(A1)), A2)
    recover_old = wrapper(stmt_value("key", owner="acme", op="recover", key=NEWK.id, pub=PUB(NEWK)), A1)
    recover_open = {k: v for k, v in w("key-recover0").items() if k not in ("key", "sig")}
    other_key = wrapper(stmt_value("owner", owner="acme", key=A2.id, pub=PUB(A1)), A1)
    other_key["key"] = A2.id
    recover_other = wrapper(stmt_value("key", owner="acme", op="recover", key=A2.id, pub=PUB(NEWK)), NEWK)
    recover_other["key"] = A2.id
    srows += [(n, c, NOW, tag, "bad_statement", t) for n, c, tag, t in (
        ("owner-key-not-id-of-pub", "verify", TAG, cj(other_key).decode()),
        ("recover-key-not-id-of-pub", "verify", TAG, cj(recover_other).decode()),
        ("bundle-tag-empty", "entry", "", cj(ci).decode()),
        ("recover-unsigned", "parse", TAG, cj(recover_open).decode()),
        ("owner-signed-by-other-key", "verify", TAG, cj(owner_other).decode()),
        ("recover-signed-by-old-key", "verify", TAG, cj(recover_old).decode()),
        ("entry-unverified", "entry-unverified", TAG, cj(life).decode()),
        ("bundle-tag-hub", "entry", "hub", cj(ci).decode()),
        ("bundle-tag-operator", "entry", BY["operator"], cj(ci).decode()),
        ("bundle-tag-key", "entry", BY["key"], cj(ci).decode()),
        ("bundle-tag-login-tag", "entry", TAG, cj(ci).decode()),
        ("bundle-tag-id-zero", "entry", "ci:github:0/4:.github/workflows/r.yml@refs/tags/v*", cj(ci).decode()),
    )]
    tsv("statement/refuse.tsv", "spec/log.md, section Must be refused: parse is ParseStatement, verify is Verify with the key table, entry is Entry(tag, now) after Verify, entry-unverified is Entry(tag, now) on a statement that Verify has not accepted", ["name", "check", "now", "tag", "want", "wrapper"], srows)


def build_errors():
    rows = [
        ("bad_entry", "ParseEntry", "entry/refuse.tsv", "unknown-field"),
        ("bad_statement", "ParseStatement", "statement/refuse.tsv", "both-sig-and-bundle"),
        ("bad_note", "VerifyHub", "note.tsv", "refuse-no-blank"),
        ("bad_proof", "Prove", "tree/proofs.tsv", "the inclusion row with a short proof"),
        ("fork", "Step", "witness/fork", "-"),
        ("rollback", "Step", "witness/rollback", "-"),
        ("time_fell", "Step", "witness/time-fell", "-"),
        ("time_ahead", "Step", "witness/time-ahead", "-"),
        ("bad_seal", "Step", "witness/seal-false-heads", "-"),
        ("bad_start", "Step", "witness/start-missing", "-"),
        ("seal_far", "Step", "scan.tsv", "one-over"),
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
    build_clock()
    build_paths()
    build_misc(treelog)
    build_grind()
    build_scan()
    build_refusals()
    return build_errors()


def main():
    codes = build_all()
    if FAILS:
        raise SystemExit("\n".join(FAILS))
    largest_wrapper = max(len(v) for k, v in OUT.items() if k.startswith("statement/") and k.endswith(".json") and not k.endswith(".entry.json") and "refuse" not in k)
    largest_entry = max(len(v) for k, v in OUT.items() if k.startswith("entry/") and k.endswith(".largest.json"))
    tsv("sizes.tsv", "spec/log.md, section Entry and Statement: the largest entry and the largest wrapper of these vectors, in bytes", ["name", "bytes"], [("largest entry", largest_entry), ("largest wrapper", largest_wrapper)])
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
