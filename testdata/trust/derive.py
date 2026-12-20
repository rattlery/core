"""Checks and writes the golden files of testdata/trust from the rules of spec/trust.md.

python -I derive.py          rebuild every file in memory and compare it with the files on disk
python -I derive.py --write  write the files first. ML-DSA signing is hedged, so sigs.tsv keeps the signatures
"""

import base64
import copy
import datetime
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
WITNESS_SKEW = C["WITNESS_SKEW"]
NOW = 1797811200
BUILT = NOW - 30 * 86400

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
CTX = {
    "tuf": b"rattlery.dev/tuf/v1",
    "statement": b"rattlery.dev/statement/v1",
    "checkpoint": b"rattlery.dev/checkpoint/v1",
    "cosignature": b"rattlery.dev/cosignature/v1",
}
ORIGIN = "rattlery.dev/log"
HUB_TYPE = b"rattlery.dev/mldsa65-ed25519/v1"
COSIG_TYPE = b"rattlery.dev/cosignature-mldsa65-ed25519/v1"
DASH = chr(0x2014)
MAX_INT = 2**53 - 1


class Refuse(Exception):
    def __init__(self, code, why=""):
        super().__init__(code + " " + why)
        self.code = code


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text, size=None):
    try:
        data = base64.b64decode(text, validate=True)
    except Exception:
        return None
    if b64(data) != text or (size is not None and len(data) != size):
        return None
    return data


def sha(data):
    return hashlib.sha256(data).digest()


def hx(data):
    return hashlib.sha256(data).hexdigest()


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


def verify_sig(pub, ctxname, message, signature):
    if len(signature) != 3373 or len(pub) != 1984:
        return False
    mp = mprime(CTX[ctxname], message)
    try:
        MLDSA65PublicKey.from_public_bytes(pub[:1952]).verify(signature[:3309], mp, LABEL)
        Ed25519PublicKey.from_public_bytes(pub[1952:]).verify(signature[3309:], mp)
    except Exception:
        return False
    return True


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
    if not verify_sig(key(name).pub, ctxname, message, SIGS[k]):
        raise SystemExit("stored signature does not verify: " + repr(k))
    USED.add(k)
    return SIGS[k]


def keyhash(name, typename, pub):
    return sha(name.encode() + b"\n" + b"\xff" + typename + pub)[:4]


W1 = "rattlery.dev/witness/1"
W2 = "rattlery.dev/witness/2"
WX = "rattlery.dev/witness/x"
NOTE_KEYS = {"hub": (ORIGIN, HUB_TYPE), "hub2": (ORIGIN, HUB_TYPE), "stranger": (ORIGIN, HUB_TYPE), "w1": (W1, COSIG_TYPE), "w2": (W2, COSIG_TYPE), "wx": (WX, COSIG_TYPE)}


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


def cosigned_note(hubkey, size, root, cosigners):
    text = body(size, root)
    lines = sorted(((NOTE_KEYS[w][0], cosig_line(w, text, at)) for w, at in cosigners), key=lambda x: x[0].encode())
    return text + b"\n" + hub_line(hubkey, text) + b"".join(line for _, line in lines)


def ensure(cond, code):
    if not cond:
        raise Refuse(code)


def is_int(x, low=0, high=MAX_INT):
    return type(x) is int and low <= x <= high


def canon_load(data, limit, code):
    ensure(isinstance(data, bytes) and len(data) <= limit, code)
    try:
        text = data.decode("ascii")

        def pairs(items):
            keys = [k for k, _ in items]
            ensure(len(keys) == len(set(keys)), code)
            return dict(items)

        def refuse(_):
            raise Refuse(code)

        obj = json.loads(text, object_pairs_hook=pairs, parse_float=refuse, parse_constant=refuse)
    except Refuse:
        raise
    except Exception:
        raise Refuse(code)

    def walk(node, depth):
        ensure(depth <= 8, code)
        if isinstance(node, dict):
            for value in node.values():
                walk(value, depth + 1)
        elif isinstance(node, list):
            for value in node:
                walk(value, depth + 1)
        elif type(node) is int:
            ensure(0 <= node <= MAX_INT, code)
        else:
            ensure(isinstance(node, (str, bool)), code)

    walk(obj, 1)
    ensure(cj(obj) == data, code)
    return obj


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def uniso(text):
    ensure(isinstance(text, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", text) is not None, "bad_role")
    t = int(datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp())
    ensure(iso(t) == text, "bad_role")
    return t


HASH_RE = re.compile(r"sha256:[0-9a-f]{64}")
HEX_RE = re.compile(r"[0-9a-f]{64}")


def keyobj(k):
    return {"keytype": "mldsa65-ed25519", "keyval": {"public": b64(k.pub)}, "scheme": "mldsa65-ed25519-sha512"}


def pk(name):
    return b64(key(name).pub)


def file_obj(f, version=False):
    out = {"hashes": {"sha256": f["hash"]}, "length": f["length"]}
    if version:
        out["version"] = f["version"]
    return out


def role_signed(kind, f):
    if kind == "timestamp":
        return {"_type": "timestamp", "cosigned": f["cosigned"], "expires": iso(f["expires"]), "meta": {"snapshot.json": file_obj(f["snapshot"], True)}, "root": f["rootver"], "spec_version": "1.0", "version": f["version"]}
    if kind == "snapshot":
        return {"_type": "snapshot", "expires": iso(f["expires"]), "meta": {"status.json": file_obj(f["status"], True), "targets.json": file_obj(f["targets"], True)}, "spec_version": "1.0", "version": f["version"]}
    if kind == "status":
        heads = file_obj(f["heads"])
        heads["custom"] = {"cosigned": f["cosigned"], "prev": f["prev"], "root": f["root"], "size": f["size"]}
        return {"_type": "targets", "expires": iso(f["expires"]), "spec_version": "1.0", "targets": {"heads.json": heads, "notices.json": file_obj(f["notices"])}, "version": f["version"]}
    return {"_type": "targets", "spec_version": "1.0", "targets": {"sigstore-root.json": file_obj(f["sigstore"]), "trust.json": file_obj(f["trust"])}, "version": f["version"]}


def role_file(signed, signatures):
    return cj({"signatures": signatures, "signed": signed})


def get_file(m, version):
    ensure(set(m) == ({"hashes", "length", "version"} if version else {"hashes", "length"}) or (set(m) == {"custom", "hashes", "length"} and not version), "bad_role")
    f = {"hash": m["hashes"]["sha256"], "length": m["length"], "version": m.get("version")}
    ensure(HEX_RE.fullmatch(f["hash"]) is not None and is_int(f["length"]) and (not version or is_int(f["version"], 1)), "bad_role")
    return f


def extract(kind, s):
    f = {"version": s["version"]}
    ensure(is_int(f["version"], 1), "bad_role")
    if kind != "targets":
        f["expires"] = uniso(s["expires"])
    if kind == "timestamp":
        f["cosigned"] = s["cosigned"]
        f["rootver"] = s["root"]
        ensure(is_int(f["cosigned"]) and is_int(f["rootver"], 1), "bad_role")
        f["snapshot"] = get_file(s["meta"]["snapshot.json"], True)
    elif kind == "snapshot":
        f["status"] = get_file(s["meta"]["status.json"], True)
        f["targets"] = get_file(s["meta"]["targets.json"], True)
    elif kind == "status":
        h = s["targets"]["heads.json"]
        f["heads"] = get_file(h, False)
        c = h["custom"]
        f["cosigned"], f["prev"], f["root"], f["size"] = c["cosigned"], c["prev"], c["root"], c["size"]
        ensure(is_int(f["cosigned"]) and is_int(f["size"]) and isinstance(f["prev"], str) and HASH_RE.fullmatch(f["prev"]) is not None, "bad_role")
        ensure(isinstance(f["root"], str) and unb64(f["root"], 32) is not None, "bad_role")
        f["notices"] = get_file(s["targets"]["notices.json"], False)
    else:
        f["sigstore"] = get_file(s["targets"]["sigstore-root.json"], False)
        f["trust"] = get_file(s["targets"]["trust.json"], False)
    return f


def parse_role(kind, data):
    ensure(len(data) <= C["MAX_ROLE"], "bad_role")
    try:
        obj = canon_load(data, C["MAX_ROLE"], "bad_role")
        signed, sigs = obj["signed"], obj["signatures"]
        f = extract(kind, signed)
        ensure(isinstance(sigs, list) and len(sigs) == 1 and set(sigs[0]) == {"keyid", "sig"}, "bad_role")
        ensure(isinstance(sigs[0]["keyid"], str) and HEX_RE.fullmatch(sigs[0]["keyid"]) is not None and unb64(sigs[0]["sig"], 3373) is not None, "bad_role")
        ensure(role_file(role_signed(kind, f), sigs) == data, "bad_role")
    except Refuse:
        raise
    except Exception:
        raise Refuse("bad_role")
    return f, sigs[0], cj(signed)


def check_role_sig(sig, signed, keyid, pub):
    ensure(sig["keyid"] == keyid and verify_sig(pub, "tuf", signed, unb64(sig["sig"])), "bad_role")


ROOT_ROLES = ("root", "snapshot", "status", "targets", "timestamp")


def parse_root(data):
    try:
        obj = canon_load(data, C["MAX_ROOT"], "bad_root")
        ensure(set(obj) == {"signatures", "signed"}, "bad_root")
        s = obj["signed"]
        ensure(set(s) == {"_type", "consistent_snapshot", "keys", "roles", "spec_version", "version"}, "bad_root")
        ensure(s["_type"] == "root" and s["consistent_snapshot"] is False and s["spec_version"] == "1.0" and is_int(s["version"], 1), "bad_root")
        keys = {}
        for kid, ko in s["keys"].items():
            ensure(set(ko) == {"keytype", "keyval", "scheme"} and ko["keytype"] == "mldsa65-ed25519" and ko["scheme"] == "mldsa65-ed25519-sha512" and set(ko["keyval"]) == {"public"}, "bad_root")
            pub = unb64(ko["keyval"]["public"], 1984)
            ensure(pub is not None and hashlib.sha256(b"mldsa65-ed25519\n" + pub).hexdigest() == kid, "bad_root")
            keys[kid] = pub
        ensure(set(s["roles"]) == set(ROOT_ROLES), "bad_root")
        ids = {}
        for role, ro in s["roles"].items():
            ensure(set(ro) == {"keyids", "threshold"} and ro["threshold"] == 1 and isinstance(ro["keyids"], list) and len(ro["keyids"]) == 1 and ro["keyids"][0] in keys, "bad_root")
            ids[role] = ro["keyids"][0]
        rid, hid = ids["root"], ids["snapshot"]
        ensure(ids["targets"] == rid and ids["timestamp"] == hid and ids["status"] == hid and rid != hid and set(keys) == {rid, hid}, "bad_root")
        sigs = obj["signatures"]
        ensure(isinstance(sigs, list) and 1 <= len(sigs) <= 2, "bad_root")
        got = []
        for sg in sigs:
            ensure(set(sg) == {"keyid", "sig"} and isinstance(sg["keyid"], str) and unb64(sg["sig"], 3373) is not None, "bad_root")
            got.append((sg["keyid"], unb64(sg["sig"])))
        ensure([g[0] for g in got] == sorted({g[0] for g in got}), "bad_root")
    except Refuse:
        raise
    except Exception:
        raise Refuse("bad_root")
    return {"version": s["version"], "rid": rid, "hid": hid, "rpub": keys[rid], "hpub": keys[hid], "sigs": got, "signed": cj(s)}


def check_signers(new, ids):
    ensure([g[0] for g in new["sigs"]] == sorted(ids), "bad_root")


def root_sigs_ok(new, pubs):
    for kid, sg in new["sigs"]:
        ensure(kid in pubs and verify_sig(pubs[kid], "tuf", new["signed"], sg), "bad_root")


def check_builtin(data):
    r = parse_root(data)
    check_signers(r, {r["rid"]})
    root_sigs_ok(r, {r["rid"]: r["rpub"]})
    return r


def root_step(old, data):
    new = parse_root(data)
    ensure(new["version"] == old["version"] + 1, "bad_root")
    ids = {old["rid"], new["rid"]}
    check_signers(new, ids)
    root_sigs_ok(new, {old["rid"]: old["rpub"], new["rid"]: new["rpub"]})
    return new


URL_RE = re.compile(r"https://[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._~%-]+)*/")
ISSUER_RE = re.compile(r"https://[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._~%-]+)*")


def origin_of(url):
    return re.match(r"https://[a-z0-9.-]+(:[0-9]+)?", url).group(0)


def name_ok(name):
    return isinstance(name, str) and 1 <= len(name) <= 64 and all(0x21 <= ord(c) <= 0x7E and c != "+" for c in name)


def bad(cond):
    ensure(cond, "bad_trust")


def parse_range(o, start_ok):
    bad(isinstance(o, dict) and {"from", "key"} <= set(o) and set(o) <= {"from", "key", "to", "start"} | set())
    bad(start_ok or "start" not in o)
    bad(is_int(o["from"]) and unb64(o["key"], 1984) is not None)
    if "to" in o:
        bad(is_int(o["to"]) and o["to"] > o["from"])
    if "start" in o:
        s = o["start"]
        bad(isinstance(s, dict) and {"note", "version"} <= set(s) and set(s) <= {"note", "version", "until"})
        bad(isinstance(s["note"], str) and HASH_RE.fullmatch(s["note"]) is not None and is_int(s["version"], 1))
        bad("until" not in s or (is_int(s["until"]) and s["until"] >= o["from"] - 1))
    return o


def parse_hub_ranges(lst):
    bad(isinstance(lst, list) and 1 <= len(lst) <= C["MAX_RANGES"])
    prev = None
    for i, o in enumerate(lst):
        parse_range(o, i > 0)
        bad((i == 0) == ("start" not in o) and (i == 0 and o["from"] == 0 or i > 0 and "to" in prev and o["from"] == prev["to"]))
        bad(("to" in o) == (i < len(lst) - 1))
        if i > 1:
            bad(o["start"]["version"] > prev["start"]["version"])
        prev = o
    return lst


def parse_plain_ranges(lst):
    bad(isinstance(lst, list) and 1 <= len(lst) <= C["MAX_RANGES"])
    for i, o in enumerate(lst):
        parse_range(o, False)
        if i > 0:
            bad("to" in lst[i - 1] and o["from"] >= lst[i - 1]["to"])
    return lst


def parse_trust(data, root):
    t = canon_load(data, C["MAX_TRUST"], "bad_trust")
    bad(set(t) == {"format", "hub", "keyless", "operator", "release", "sources", "witnesses"} and t["format"] == 1)
    hub = t["hub"]
    bad(isinstance(hub, dict) and set(hub) == {"epoch", "keys", "origin"} and is_int(hub["epoch"], 1) and hub["origin"] == ORIGIN)
    hub_ranges = parse_hub_ranges(hub["keys"])
    kl = t["keyless"]
    bad(isinstance(kl, dict) and set(kl) == {"issuers", "root"} and isinstance(kl["root"], str) and HASH_RE.fullmatch(kl["root"]) is not None)
    iss = kl["issuers"]
    bad(isinstance(iss, list) and 1 <= len(iss) <= C["MAX_ISSUERS"] and all(isinstance(x, str) and len(x) <= C["MAX_URL"] and ISSUER_RE.fullmatch(x) for x in iss))
    bad(all(iss[k].encode() < iss[k + 1].encode() for k in range(len(iss) - 1)))
    op = t["operator"]
    bad(isinstance(op, dict) and set(op) == {"keys"})
    op_ranges = parse_plain_ranges(op["keys"])
    rel = t["release"]
    bad(isinstance(rel, dict) and set(rel) == {"keys", "workflow"} and isinstance(rel["workflow"], str) and 1 <= len(rel["workflow"]) <= C["MAX_URL"] and all(0x20 <= ord(c) <= 0x7E for c in rel["workflow"]))
    rel_ranges = parse_plain_ranges(rel["keys"])
    src = t["sources"]
    bad(isinstance(src, list) and 1 <= len(src) <= C["MAX_SOURCES"])
    for i, s in enumerate(src):
        bad(isinstance(s, dict) and {"blob", "read"} <= set(s) and set(s) <= {"blob", "read", "write"} and ("write" not in s or i == 0))
        urls = [s[k] for k in ("blob", "read", "write") if k in s]
        bad(all(isinstance(u, str) and len(u) <= C["MAX_URL"] and URL_RE.fullmatch(u) for u in urls))
        origins = [origin_of(u) for u in urls]
        bad(len(set(origins)) == len(origins))
    w = t["witnesses"]
    bad(isinstance(w, dict) and set(w) == {"keys", "required"} and isinstance(w["keys"], list) and w["keys"])
    names = []
    open_names = {}
    last = None
    for o in w["keys"]:
        bad(isinstance(o, dict) and {"from", "key", "name"} <= set(o) and set(o) <= {"from", "key", "name", "to"})
        parse_range({k: v for k, v in o.items() if k != "name"}, False)
        bad(name_ok(o["name"]) and o["name"] != ORIGIN)
        if last is not None:
            ok = (o["name"].encode(), o["from"]) > (last["name"].encode(), last["from"])
            if o["name"] == last["name"]:
                ok = "to" in last and o["from"] >= last["to"]
            bad(ok)
        if o["name"] not in names:
            names.append(o["name"])
        open_names[o["name"]] = "to" not in o
        last = o
    bad(len(names) <= C["MAX_WITNESSES"] and is_int(w["required"], 1, len(names)))
    bad(w["required"] <= sum(open_names.values()))
    bad(len(w["keys"]) <= C["MAX_WITNESSES"] * C["MAX_RANGES"])
    allkeys = [o["key"] for o in hub_ranges + op_ranges + rel_ranges + w["keys"]]
    bad(len(allkeys) == len(set(allkeys)) and b64(root["rpub"]) not in allkeys)
    bad(hub_ranges[-1]["key"] == b64(root["hpub"]))
    start = hub_ranges[-1].get("start")
    return {"epoch": hub["epoch"], "hub": hub_ranges, "witnesses": w, "required": w["required"], "keyless_root": kl["root"], "start": start}


def holds(o, n):
    return o["from"] <= n and ("to" not in o or n < o["to"])


def canon_b64(blob):
    raw = base64.b64decode(blob, validate=True) if re.fullmatch(rb"[A-Za-z0-9+/]*={0,2}", blob) else None
    if raw is None or base64.b64encode(raw) != blob:
        return None
    return raw


def verify_checkpoint(data, tr, now):
    if len(data) > 73728 or b"\r" in data or not data.endswith(b"\n"):
        raise Refuse("bad_note")
    lines = data[:-1].split(b"\n")
    ensure(len(lines) >= 5 and lines[3] == b"" and lines[0] == ORIGIN.encode(), "bad_note")
    size_t, root = lines[1], canon_b64(lines[2])
    ensure(re.fullmatch(rb"0|[1-9][0-9]*", size_t) is not None and int(size_t) <= MAX_INT and root is not None and len(root) == 32, "bad_note")
    size = int(size_t)
    sig_lines = lines[4:]
    ensure(len(sig_lines) <= 16, "bad_note")
    parsed = []
    for sl in sig_lines:
        fields = sl.split(b" ")
        ensure(len(fields) == 3 and fields[0] == DASH.encode(), "bad_note")
        name, blob = fields[1], canon_b64(fields[2])
        ensure(1 <= len(name) <= 64 and all(0x21 <= b <= 0x7E and b != 0x2B for b in name) and blob is not None and len(blob) >= 4, "bad_note")
        parsed.append((name, blob))
    ensure(parsed[0][0] == ORIGIN.encode() and all(p[0] != ORIGIN.encode() for p in parsed[1:]), "bad_note")
    rest = [p[0] for p in parsed[1:]]
    ensure(all(rest[k] < rest[k + 1] for k in range(len(rest) - 1)), "bad_note")
    text = b"\n".join(lines[:3]) + b"\n"
    hub = [o for o in tr["hub"] if holds(o, size)]
    ensure(len(hub) == 1, "bad_note")
    hub_pub = unb64(hub[0]["key"])
    blob = parsed[0][1]
    ensure(blob[:4] == keyhash(ORIGIN, HUB_TYPE, hub_pub) and verify_sig(hub_pub, "checkpoint", text, blob[4:]), "bad_note")
    known = {}
    for o in tr["witnesses"]["keys"]:
        if holds(o, size):
            known[o["name"].encode()] = (o["name"], unb64(o["key"]))
    verified = {}
    for name, blob in parsed[1:]:
        if name not in known:
            continue
        wname, pub = known[name]
        if blob[:4] != keyhash(wname, COSIG_TYPE, pub):
            continue
        ensure(len(blob) == 4 + 8 + 3373, "bad_note")
        at = struct.unpack(">Q", blob[4:12])[0]
        ensure(verify_sig(pub, "cosignature", ("cosignature/v1\ntime " + str(at) + "\n").encode() + text, blob[12:]), "bad_note")
        ensure(at <= now + WITNESS_SKEW, "time_ahead")
        if pub != hub_pub:
            verified[pub] = at
    ensure(len(verified) >= tr["required"], "bad_note")
    return {"size": size, "root": root, "times": sorted(verified.values(), reverse=True)}


EMPTY = H(b"")


def new_state(built):
    return {"built": built, "checkpointfile": b"", "cosigned": 0, "epoch": 0, "fresh": 0, "root": b"", "start": "", "status": b"", "targets": 0, "targetsfile": b"", "trust": b"", "version": 0}


def state_bytes(st):
    o = {k: v for k, v in st.items() if k not in ("checkpoint",)}
    for k in ("root", "status", "targetsfile", "checkpointfile", "trust"):
        o[k] = b64(st[k])
    if st.get("checkpoint"):
        o["checkpoint"] = {"root": b64(st["checkpoint"]["root"]), "size": st["checkpoint"]["size"]}
    return cj(o)


def parse_state(data):
    try:
        o = canon_load(data, C["MAX_STATE"], "bad_state")
        base = {"built", "checkpointfile", "cosigned", "epoch", "fresh", "root", "start", "status", "targets", "targetsfile", "trust", "version"}
        ensure(set(o) in (base, base | {"checkpoint"}), "bad_state")
        for k in ("built", "cosigned", "epoch", "fresh", "targets", "version"):
            ensure(is_int(o[k]), "bad_state")
        ensure(isinstance(o["start"], str) and (o["start"] == "" or HASH_RE.fullmatch(o["start"])), "bad_state")
        st = dict(o)
        for k in ("root", "status", "targetsfile", "checkpointfile", "trust"):
            ensure(isinstance(o[k], str), "bad_state")
            st[k] = unb64(o[k])
            ensure(st[k] is not None, "bad_state")
        if "checkpoint" in o:
            c = o["checkpoint"]
            ensure(isinstance(c, dict) and set(c) == {"root", "size"} and is_int(c["size"]) and unb64(c["root"], 32) is not None, "bad_state")
            st["checkpoint"] = {"root": unb64(c["root"]), "size": c["size"]}
            ensure(o["cosigned"] == c["size"], "bad_state")
        try:
            root = parse_root(st["root"])
            if st["trust"]:
                parse_trust(st["trust"], root)
            if st["status"]:
                ensure(parse_role("status", st["status"])[0]["version"] == o["version"], "bad_state")
        except Refuse:
            raise Refuse("bad_state")
    except Refuse:
        raise Refuse("bad_state")
    return st


def rebase(st, root_bytes):
    st = dict(st)
    new = parse_root(root_bytes)
    keep = parse_root(st["root"])["hid"] == new["hid"]
    if keep and st["trust"]:
        try:
            parse_trust(st["trust"], new)
        except Refuse:
            keep = False
    if keep and parse_root(st["root"])["rid"] != new["rid"]:
        keep = False
    if not keep:
        st["trust"] = b""
        st["status"] = b""
        st["targetsfile"] = b""
        st["checkpointfile"] = b""
    st["root"] = root_bytes
    return st


def targets_ok(st):
    if not st["trust"]:
        return st["targetsfile"] == b"" and st["checkpointfile"] == b""
    if not st["checkpointfile"]:
        return False
    try:
        root = parse_root(st["root"])
        f, sig, sb = parse_role("targets", st["targetsfile"])
        check_role_sig(sig, sb, root["rid"], root["rpub"])
        ensure(f["version"] == st["targets"], "bad_state")
        ensure((f["trust"]["hash"], f["trust"]["length"]) == (hx(st["trust"]), len(st["trust"])), "bad_state")
        ensure(parse_trust(st["trust"], root)["keyless_root"] == "sha256:" + f["sigstore"]["hash"], "bad_state")
    except Refuse:
        return False
    return True


def chains(b, data):
    s = parse_root(data)
    try:
        root_step(b, data)
        return True
    except Refuse:
        pass
    if s["rid"] != b["rid"]:
        return False
    try:
        check_signers(s, {s["rid"]})
        root_sigs_ok(s, {s["rid"]: s["rpub"]})
    except Refuse:
        return False
    return True


def adopt(saved, builtin, built):
    b = check_builtin(builtin)
    if saved is None:
        st = new_state(built)
        st["root"] = builtin
        return st
    st = parse_state(saved)
    if not targets_ok(st):
        st = new_state(built)
        st["root"] = builtin
        return st
    st["built"] = max(st["built"], built)
    have = parse_root(st["root"])["version"]
    if have < b["version"]:
        if parse_root(st["root"])["hid"] != b["hid"]:
            st = new_state(st["built"])
            st["root"] = builtin
            return st
        return rebase(st, builtin)
    if (have == b["version"] and st["root"] != builtin) or (have > b["version"] and not chains(b, st["root"])):
        st = new_state(st["built"])
        st["root"] = builtin
    return st


MAX_NOTE = 73728


def mth(leaves):
    if not leaves:
        return sha(b"")
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return sha(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))


FAULT = object()
NF = "not_found"
UNAVAILABLE = "unavailable"


def first_code(codes):
    for c in codes:
        if c != NF:
            return c
    return NF


def extends(saved, nxt, srcs):
    path = "log/tile/0/000.p/%d" % nxt["size"]
    ensure(1 <= nxt["size"] <= 255, "bad_proof")
    codes = []
    for s in srcs:
        tile = s.get(path)
        if tile is None:
            codes.append(NF)
            continue
        if tile is FAULT:
            codes.append(UNAVAILABLE)
            continue
        got = [tile[i:i + 32] for i in range(0, len(tile), 32)]
        if len(tile) > 8192 or len(tile) != 32 * nxt["size"] or mth(got) != nxt["root"]:
            codes.append("bad_proof")
            continue
        if mth(got[:saved["size"]]) != saved["root"]:
            codes.append("fork")
            continue
        return
    raise Refuse(first_code(codes))


def check_meta(raw, f):
    ensure(len(raw) == f["length"] and hx(raw) == f["hash"], "bad_role")


def update(st, srcs, now):
    def usable(path, kind, kid, pub):
        out, codes = [], []
        for s in srcs:
            data = s.get(path)
            if data is None:
                codes.append(NF)
                continue
            if data is FAULT:
                codes.append(UNAVAILABLE)
                continue
            try:
                f, sig, sb = parse_role(kind, data)
                check_role_sig(sig, sb, kid, pub)
                out.append((f, data))
            except Refuse as e:
                codes.append(e.code)
        return out, first_code(codes)

    def named(path, f, limit, code):
        ensure(f["length"] <= limit, code)
        codes = []
        for s in srcs:
            data = s.get(path)
            if data is None:
                codes.append(NF)
            elif data is FAULT:
                codes.append(UNAVAILABLE)
            elif len(data) == f["length"] and hx(data) == f["hash"]:
                return data
            else:
                codes.append(code)
        raise Refuse(first_code(codes))

    def complete(ts, root):
        ensure(ts["snapshot"]["version"] == ts["version"], "bad_role")
        raw_snap = named("trust/snapshot.json", ts["snapshot"], C["MAX_ROLE"], "bad_role")
        sn, sig, sb = parse_role("snapshot", raw_snap)
        check_role_sig(sig, sb, root["hid"], root["hpub"])
        ensure(sn["version"] == ts["version"] and sn["expires"] == ts["expires"], "bad_role")
        raw_status = named("trust/status.json", sn["status"], C["MAX_ROLE"], "bad_role")
        stt, sig, sb = parse_role("status", raw_status)
        check_role_sig(sig, sb, root["hid"], root["hpub"])
        ensure(stt["version"] == ts["version"] and sn["status"]["version"] == ts["version"] and stt["expires"] == ts["expires"], "bad_role")
        return sn, raw_status, stt

    ensure(now >= st["built"] and now + WITNESS_SKEW >= st["fresh"], "clock_skew")
    cur = st["root"]
    root = parse_root(cur)
    steps = 0
    while True:
        path = "trust/%d.root.json" % (root["version"] + 1)
        taken = None
        for s in srcs:
            data = s.get(path)
            if data is None or data is FAULT or len(data) > C["MAX_ROOT"]:
                continue
            try:
                taken = (root_step(root, data), data)
                break
            except Refuse:
                pass
        if taken is None:
            break
        if steps == C["MAX_ROOT_STEPS"]:
            return rebase(st, cur), "more"
        root, cur = taken
        steps += 1
    cands, code = usable("trust/timestamp.json", "timestamp", root["hid"], root["hpub"])
    ensure(cands, code)
    cands = sorted(cands, key=lambda c: -c[0]["version"])
    chosen, first = None, None
    for ts, raw_ts in cands:
        try:
            chosen = (ts, raw_ts) + complete(ts, root)
            break
        except Refuse as e:
            first = first or e.code
    ensure(chosen is not None, first)
    ts, raw_ts, sn, raw_status, stt = chosen
    ensure(ts["expires"] <= now + C["ROLE_AHEAD"], "clock_skew")
    ensure(ts["expires"] > now, "trust_expired")
    ensure(root["version"] >= ts["rootver"], "root_stale")
    tgs, code = usable("trust/targets.json", "targets", root["rid"], root["rpub"])
    ensure(tgs, code)
    tg, raw_targets = max(tgs, key=lambda c: c[0]["version"])
    meta = sn["targets"]
    ensure(tg["version"] >= meta["version"], "bad_role")
    ensure(tg["version"] > meta["version"] or (len(raw_targets) == meta["length"] and hx(raw_targets) == meta["hash"]), "bad_role")
    raw_trust = named("trust.json", tg["trust"], C["MAX_TRUST"], "bad_trust")
    raw_sig = named("sigstore-root.json", tg["sigstore"], C["MAX_SIGSTORE"], "bad_trust")
    tr = parse_trust(raw_trust, root)
    ensure(tr["keyless_root"] == H(raw_sig), "bad_trust")
    saved_cp, saved_cosigned = st.get("checkpoint"), st["cosigned"]
    ensure(tr["epoch"] >= st["epoch"], "role_rollback")
    if tr["epoch"] > st["epoch"]:
        saved_cp, saved_cosigned = None, 0
    start_note = tr["start"]["note"] if tr["start"] else ""
    floor = st["version"]
    if start_note and start_note != st["start"]:
        floor = tr["start"]["version"]
    ensure(ts["version"] >= floor and tg["version"] >= st["targets"] and ts["cosigned"] >= saved_cosigned, "role_rollback")
    vc, vcdata, codes = None, b"", []
    for s in srcs:
        data = s.get("log/checkpoint")
        if data is None:
            codes.append(NF)
            continue
        if data is FAULT:
            codes.append(UNAVAILABLE)
            continue
        try:
            got = verify_checkpoint(data, tr, now)
            ensure(got["size"] == ts["cosigned"], "bad_status")
            vc, vcdata = got, data
            break
        except Refuse as e:
            codes.append(e.code)
    if vc is None:
        raise Refuse(first_code(codes))
    ensure(stt["cosigned"] == ts["cosigned"] and stt["size"] >= vc["size"], "bad_status")
    ensure(stt["size"] > vc["size"] or stt["root"] == b64(vc["root"]), "bad_status")
    adjacent = st["status"] and st["version"] + 1 == stt["version"] and tr["epoch"] == st["epoch"] and start_note == st["start"]
    ensure(not adjacent or stt["prev"] == H(st["status"]), "bad_status")
    if saved_cp:
        if vc["size"] == saved_cp["size"]:
            ensure(vc["root"] == saved_cp["root"], "fork")
        else:
            extends(saved_cp, vc, srcs)
    newest = vc["times"][tr["required"] - 1]
    ensure(now - newest <= C["ROLE_LIFE"], "trust_expired")
    return {"built": st["built"], "checkpoint": {"root": vc["root"], "size": vc["size"]}, "checkpointfile": vcdata, "cosigned": ts["cosigned"], "epoch": tr["epoch"], "fresh": max(st["fresh"], now), "root": cur, "start": start_note, "status": raw_status, "targets": tg["version"], "targetsfile": raw_targets, "trust": raw_trust, "version": ts["version"]}, "ok"


def root_held(st_root, builtin):
    b = parse_root(builtin)
    have = parse_root(st_root)
    return st_root == builtin or (have["version"] > b["version"] and chains(b, st_root))


def bundle(st, builtin):
    try:
        ensure(st["trust"] != b"" and root_held(st["root"], builtin) and targets_ok(st), "trust_expired")
        root = parse_root(st["root"])
        tr = parse_trust(st["trust"], root)
        f, sig, sb = parse_role("status", st["status"])
        check_role_sig(sig, sb, root["hid"], root["hpub"])
        vc = verify_checkpoint(st["checkpointfile"], tr, 2**62)
        cp = st.get("checkpoint")
        ensure(cp is not None and cp["size"] == vc["size"] and cp["root"] == vc["root"] and f["cosigned"] == st["cosigned"], "trust_expired")
    except Refuse:
        raise Refuse("trust_expired")
    return f["expires"], vc["times"][tr["required"] - 1]


def load(data, builtin, now):
    st = parse_state(data)
    check_builtin(builtin)
    ensure(now >= st["built"] and now + WITNESS_SKEW >= st["fresh"], "clock_skew")
    expires, cosigntime = bundle(st, builtin)
    limit = min(expires - 1, cosigntime + C["ROLE_LIFE"])
    if now <= limit:
        return "fresh"
    ensure(now <= limit + C["STALE_GRACE"], "trust_expired")
    return "stale"


R1 = sha(b"checkpoint root")
R2 = sha(b"other checkpoint root")
T = NOW - 600
EXP = NOW - 3600 + C["ROLE_LIFE"]
WORKFLOW = "ci:github:4401122/812345678:.github/workflows/release.yml@refs/tags/v*"
SIGSTORE = cj({"format": 1, "roots": ["sigstore test root"]})
NOTICES = cj({"format": 1, "notices": []})
EMPTY_CHILD = H(("%s\n" % H(b"")).encode() * 256)
HEADS = ("%s\n" % EMPTY_CHILD).encode() * 256


def fobj(raw):
    return {"hash": hx(raw), "length": len(raw)}


def rspec(version, key="root", hub="hub", signers=None, prev="root", **kw):
    spec = {"version": version, "key": key, "hub": hub, "signers": signers if signers is not None else sorted({prev, key})}
    spec.update(kw)
    return spec


def build_root(spec):
    r, h = key(spec["key"]), key(spec["hub"])
    ids = {r.id: keyobj(r), h.id: keyobj(h)}
    for e in spec.get("extra", []):
        ids[key(e).id] = keyobj(key(e))
    tk = key(spec["targets_key"]) if "targets_key" in spec else r
    ids[tk.id] = keyobj(tk)
    th = spec.get("threshold", 1)
    roles = {"root": {"keyids": [r.id], "threshold": th}, "targets": {"keyids": [tk.id], "threshold": 1}}
    for name in ("snapshot", "timestamp", "status"):
        roles[name] = {"keyids": [h.id], "threshold": 1}
    signed = {"_type": "root", "consistent_snapshot": False, "keys": ids, "roles": roles, "spec_version": "1.0", "version": spec["version"]}
    sb = cj(signed)
    sigs = []
    for name in sorted(spec["signers"], key=lambda n: key(n).id):
        sg = sign(name, "tuf", sb)
        if spec.get("badsig"):
            sg = bytes([sg[0] ^ 1]) + sg[1:]
        sigs.append({"keyid": key(name).id, "sig": b64(sg)})
    return cj({"signatures": sigs, "signed": signed})


def signed_file(signed, signer, ctx="tuf"):
    return cj({"signatures": [{"keyid": key(signer).id, "sig": b64(sign(signer, ctx, cj(signed)))}], "signed": signed})


def default_trust(eff):
    return {
        "format": 1,
        "hub": {"epoch": 1, "keys": [{"from": 0, "key": pk(eff["hub"])}], "origin": ORIGIN},
        "keyless": {"issuers": ["https://token.actions.githubusercontent.com"], "root": None},
        "operator": {"keys": [{"from": 0, "key": pk("op")}]},
        "release": {"keys": [{"from": 0, "key": pk("rel")}], "workflow": WORKFLOW},
        "sources": [{"blob": "https://blob.example/", "read": "https://read.example/"}],
        "witnesses": {"keys": [{"from": 0, "key": pk("w1"), "name": W1}, {"from": 0, "key": pk("w2"), "name": W2}], "required": 2},
    }


def params(**mods):
    P = {
        "builtin": rspec(1, signers=["root"]), "roots": [], "trust_mut": None, "ver": 100, "exp": EXP, "ver_ts": None, "ver_snap": None, "ver_status": None,
        "exp_snap": None, "exp_status": None, "targets_ver": 7, "snap_targets_ver": None, "targets_signer": None, "online_signer": "hub", "ts_signer": None,
        "snap_signer": None, "status_signer": None, "online_ctx": "tuf", "cp": {"hub": "hub", "size": 40, "root": R1, "cosign": [("w1", T), ("w2", T)]},
        "st_size": None, "st_root": None, "st_cosigned": None, "ts_cosigned": None, "prev": EMPTY, "rootver": None, "tiles": {}, "lenfix": {}, "tamper": {}, "post": {}, "drop": [], "fault": [], "sigstore": SIGSTORE,
    }
    P.update(mods)
    return P


def build_world(P):
    eff = P["roots"][-1] if P["roots"] else P["builtin"]
    files = {}
    for spec in P["roots"]:
        files["trust/%d.root.json" % spec.get("serve_as", spec["version"])] = build_root(spec)
    files["trust/root.json"] = build_root(eff)
    tm = P["tamper"]

    def tp(name, raw):
        return tm[name](raw) if name in tm else raw

    tr = default_trust(eff)
    tr["keyless"]["root"] = H(P["sigstore"])
    if P["trust_mut"]:
        P["trust_mut"](tr)
    trust_raw = tp("trust", cj(tr))
    sig_raw = tp("sigstore", P["sigstore"])
    lf = P["lenfix"]

    def named_obj(raw, key):
        return dict(fobj(raw), **({"length": lf[key]} if key in lf else {}))

    files["trust.json"], files["sigstore-root.json"] = trust_raw, sig_raw
    targets = tp("targets", signed_file(role_signed("targets", {"version": P["targets_ver"], "sigstore": named_obj(sig_raw, "sigstore"), "trust": named_obj(trust_raw, "trust")}), P["targets_signer"] or eff["key"]))
    cp = P["cp"]
    cp_raw = tp("cp", cosigned_note(cp["hub"], cp["size"], cp["root"], cp["cosign"]))
    files["log/checkpoint"], files["notices.json"] = cp_raw, NOTICES
    ver = P["ver"]
    v_status = P["ver_status"] or ver
    cosigned = cp["size"] if P["ts_cosigned"] is None else P["ts_cosigned"]
    heads = fobj(HEADS)
    status_f = {"version": v_status, "expires": P["exp_status"] or P["exp"], "heads": heads, "cosigned": cosigned if P["st_cosigned"] is None else P["st_cosigned"], "prev": P["prev"],
                "root": b64(cp["root"]) if P["st_root"] is None else P["st_root"], "size": cp["size"] if P["st_size"] is None else P["st_size"], "notices": fobj(NOTICES)}
    status = tp("status", signed_file(role_signed("status", status_f), P["status_signer"] or P["online_signer"], P["online_ctx"]))
    v_snap = P["ver_snap"] or ver
    snap_f = {"version": v_snap, "expires": P["exp_snap"] or P["exp"], "status": dict(named_obj(status, "status"), version=v_status), "targets": dict(fobj(targets), version=P["snap_targets_ver"] or P["targets_ver"])}
    snap = tp("snapshot", signed_file(role_signed("snapshot", snap_f), P["snap_signer"] or P["online_signer"], P["online_ctx"]))
    ts_f = {"version": P["ver_ts"] or ver, "expires": P["exp"], "cosigned": cosigned, "snapshot": dict(named_obj(snap, "snapshot"), version=v_snap), "rootver": eff["version"] if P["rootver"] is None else P["rootver"]}
    ts = tp("timestamp", signed_file(role_signed("timestamp", ts_f), P["ts_signer"] or P["online_signer"], P["online_ctx"]))
    files.update(P["tiles"])
    files.update({"trust/targets.json": targets, "trust/status.json": status, "trust/snapshot.json": snap, "trust/timestamp.json": ts})
    for path, fn in P["post"].items():
        files[path] = fn(files[path])
    for path in P["drop"]:
        del files[path]
    for path in P["fault"]:
        files[path] = FAULT
    return files


def flip(raw, at=40):
    return raw[:at] + bytes([raw[at] ^ 1]) + raw[at + 1:]


def reshape(raw, fn):
    obj = json.loads(raw)
    fn(obj)
    return cj(obj)


BASE_P = params()
BASE = build_world(BASE_P)
STATES = {}
CASE_ROWS = []
LOAD_ROWS = []
ADOPT_ROWS = []
CASE_RESULTS = {}


def put_state(name, st):
    data = state_bytes(st)
    emit("update/state/" + name + ".json", data)
    STATES[name] = data
    return "update/state/" + name + ".json"


def start_note(size=1200):
    return H(cosigned_note("hub", size, R1, [("w1", T), ("w2", T)]))


def hub_rotated(tr):
    tr["hub"]["keys"] = [{"from": 0, "to": 1201, "key": pk("hub")}, {"from": 1201, "key": pk("hub2"), "start": {"note": start_note(), "version": 101}}]


def rotated(**mods):
    base = {"roots": [rspec(2, hub="hub2", signers=["root"])], "trust_mut": hub_rotated, "online_signer": "hub2", "ver": 101, "cp": {"hub": "hub2", "size": 1300, "root": R1, "cosign": [("w1", T), ("w2", T)]}}
    base.update(mods)
    return params(**base)


def variant(**ch):
    st = dict(CASE_RESULTS["first-run"])
    st.update(ch)
    if "version" in ch and "status" not in ch:
        st["status"] = b""
    if ("targets" in ch or "root" in ch) and "targetsfile" not in ch:
        rid = parse_root(st["root"])["rid"]
        signer = next(nm for nm in ("root", "root2") if key(nm).id == rid)
        st["targetsfile"] = signed_file(role_signed("targets", {"version": st["targets"], "sigstore": fobj(SIGSTORE), "trust": fobj(st["trust"])}), signer)
    for k in [k for k, v in ch.items() if v is None]:
        del st[k]
    return st


def case(name, P, state, now, want, P2=None):
    files = build_world(P)
    worlds = [files] + ([build_world(P2)] if P2 else [])
    builtin = build_root(P["builtin"])
    bpath = "update/builtin/" + name + ".root.json" if P["builtin"] != BASE_P["builtin"] else "update/builtin/v1.root.json"
    emit(bpath, builtin)
    spath = "-"
    saved = None
    if state is not None:
        spath = "update/state/" + state + ".json"
        saved = STATES[state]
    result = None
    try:
        st = adopt(saved, builtin, BUILT)
        result, got = update(st, worlds, now)
    except Refuse as e:
        got = e.code
    if got != want:
        FAILS.append("case " + name + ": model gives " + got + ", declared " + want)
    ov = []
    for n, world in enumerate(worlds, 1):
        prefix = "" if n == 1 else "@%d:" % n
        if n > 1:
            ov.append("@%d" % n)
        folder = "update/case/" + name + ("/" if n == 1 else "/%d/" % n)
        for path in sorted(set(world) | set(BASE)):
            if world.get(path) is not FAULT and world.get(path) == BASE.get(path) and n == 1:
                continue
            if world.get(path) is FAULT:
                ov.append(prefix + path + "=!")
            elif path not in world:
                ov.append(prefix + path + "=-")
            elif n > 1 and world[path] == BASE.get(path):
                continue
            else:
                emit(folder + path, world[path])
                ov.append(prefix + path + "=" + folder + path)
    wpath = "-"
    if result is not None:
        CASE_RESULTS[name] = result
        wpath = "update/want/" + name + ".json"
        emit(wpath, state_bytes(result))
    CASE_ROWS.append((name, bpath, now, spath, got, ",".join(ov) or "-", wpath))


def build_cases():
    emit("update/heads-root.txt", HEADS)
    for path, data in BASE.items():
        emit("update/base/" + path, data)
    case("first-run", params(), None, NOW, "ok")
    put_state("s1", CASE_RESULTS["first-run"])
    put_state("s-v200", variant(version=200))
    put_state("s-v5000", variant(version=5000, checkpoint=None, cosigned=0, start=""))
    put_state("s-epoch2", variant(epoch=2))
    put_state("s-targets9", variant(targets=9))
    put_state("s-cosigned50", variant(cosigned=50, checkpoint=None))
    put_state("s-fork", variant(checkpoint={"root": R2, "size": 40}))
    put_state("s-epoch1-size50", variant(checkpoint={"root": R2, "size": 50}, cosigned=50))
    case("quiet-rerun", params(), "s1", NOW + 3600, "ok")
    case("newer-online", params(ver=101, exp=NOW - 1800 + C["ROLE_LIFE"], prev=H(BASE["trust/status.json"])), "s1", NOW, "ok")
    case("targets-bump", params(targets_ver=8, trust_mut=lambda t: t["sources"].append({"blob": "https://blob2.example/", "read": "https://read2.example/"})), "s1", NOW, "ok")
    case("root-key-rotation", params(roots=[rspec(2, key="root2", signers=["root", "root2"])]), None, NOW, "ok")
    case("hub-rotated", rotated(), None, NOW, "ok")
    case("start-floor-reset", rotated(), "s-v5000", NOW, "ok")
    case("epoch-rise", params(trust_mut=lambda t: t["hub"].update(epoch=2)), "s-epoch1-size50", NOW, "ok")
    case("status-size-above", params(st_size=45), None, NOW, "ok")
    case("expires-edge-ahead", params(exp=NOW + C["ROLE_AHEAD"]), None, NOW, "ok")
    case("expires-one-left", params(exp=NOW + 1), None, NOW, "ok")
    case("cosign-edge-skew", params(cp={"hub": "hub", "size": 40, "root": R1, "cosign": [("w1", NOW + WITNESS_SKEW), ("w2", T)]}), None, NOW, "ok")
    case("cosign-edge-life", params(cp={"hub": "hub", "size": 40, "root": R1, "cosign": [("w1", NOW - C["ROLE_LIFE"]), ("w2", NOW - C["ROLE_LIFE"])]}), None, NOW, "ok")
    for label, spec, want in (
        ("root-version-skip", rspec(3, serve_as=2, signers=["root"]), "root_stale"),
        ("root-missing-new-sig", rspec(2, key="root2", signers=["root"]), "root_stale"),
        ("root-missing-old-sig", rspec(2, key="root2", signers=["root2"]), "root_stale"),
        ("root-third-sig", rspec(2, key="root2", signers=["root", "root2", "hub"]), "root_stale"),
        ("root-threshold-2", rspec(2, signers=["root"], threshold=2), "root_stale"),
        ("root-unused-key", rspec(2, signers=["root"], extra=["op"]), "root_stale"),
        ("root-key-is-hub", rspec(2, hub="root", signers=["root"]), "root_stale"),
        ("root-bad-sig", rspec(2, signers=["root"], badsig=True), "root_stale"),
        ("root-targets-differ", rspec(2, signers=["root"], targets_key="root2"), "root_stale"),
        ("root-signed-by-hub", rspec(2, signers=["hub"]), "root_stale"),
    ):
        case(label, params(roots=[spec]), None, NOW, want)
    case("clock-before-built", params(), "s1", BUILT - 1, "clock_skew")
    case("expires-too-far", params(exp=NOW + C["ROLE_AHEAD"] + 1), None, NOW, "clock_skew")
    case("expired", params(exp=NOW), None, NOW, "trust_expired")
    case("cosign-ahead", params(cp={"hub": "hub", "size": 40, "root": R1, "cosign": [("w1", NOW + WITNESS_SKEW + 1), ("w2", T)]}), None, NOW, "time_ahead")
    case("cosign-stale", params(cp={"hub": "hub", "size": 40, "root": R1, "cosign": [("w1", NOW - C["ROLE_LIFE"] - 1), ("w2", T)]}), None, NOW, "trust_expired")
    case("timestamp-wrong-signer", params(ts_signer="root"), None, NOW, "bad_role")
    case("snapshot-wrong-signer", params(snap_signer="op"), None, NOW, "bad_role")
    case("status-wrong-signer", params(status_signer="hub2"), None, NOW, "bad_role")
    case("targets-signed-by-hub", params(targets_signer="hub"), None, NOW, "bad_role")
    case("wrong-context", params(online_ctx="checkpoint"), None, NOW, "bad_role")
    case("snapshot-version-mismatch", params(ver_snap=101), None, NOW, "bad_role")
    case("status-version-mismatch", params(ver_status=99), None, NOW, "bad_role")
    case("snapshot-expires-differ", params(exp_snap=EXP + 1), None, NOW, "bad_role")
    case("status-expires-differ", params(exp_status=EXP + 1), None, NOW, "bad_role")
    case("targets-meta-version", params(snap_targets_ver=8), None, NOW, "bad_role")
    case("snapshot-hash-mismatch", params(post={"trust/snapshot.json": flip}), None, NOW, "bad_role")
    case("snapshot-not-canonical", params(tamper={"snapshot": lambda b: json.dumps(json.loads(b), sort_keys=True).encode()}), None, NOW, "bad_role")
    case("status-extra-member", params(tamper={"status": lambda b: reshape(b, lambda o: o["signed"].update(x=1))}), None, NOW, "bad_role")
    case("timestamp-missing", params(drop=["trust/timestamp.json"]), None, NOW, "not_found")
    case("trust-hash-mismatch", params(post={"trust.json": flip}), None, NOW, "bad_trust")
    case("sigstore-hash-mismatch", params(post={"sigstore-root.json": flip}), None, NOW, "bad_trust")
    case("keyless-root-mismatch", params(trust_mut=lambda t: t["keyless"].update(root=H(b"other"))), None, NOW, "bad_trust")
    case("trust-unknown-member", params(trust_mut=lambda t: t.update(extra=1)), None, NOW, "bad_trust")
    case("trust-epoch-0", params(trust_mut=lambda t: t["hub"].update(epoch=0)), None, NOW, "bad_trust")
    case("trust-open-key-mismatch", params(trust_mut=lambda t: t["hub"]["keys"][0].update(key=pk("hub2"))), None, NOW, "bad_trust")
    case("trust-root-key-listed", params(trust_mut=lambda t: t["operator"]["keys"][0].update(key=pk("root"))), None, NOW, "bad_trust")
    case("trust-duplicate-key", params(trust_mut=lambda t: t["release"]["keys"][0].update(key=pk("op"))), None, NOW, "bad_trust")
    case("trust-required-too-high", params(trust_mut=lambda t: t["witnesses"].update(required=3)), None, NOW, "bad_trust")
    case("trust-same-origin", params(trust_mut=lambda t: t["sources"][0].update(read="https://blob.example/read/")), None, NOW, "bad_trust")
    case("rollback-version", params(), "s-v200", NOW, "role_rollback")
    case("rollback-epoch", params(), "s-epoch2", NOW, "role_rollback")
    case("rollback-targets", params(), "s-targets9", NOW, "role_rollback")
    case("rollback-cosigned", params(), "s-cosigned50", NOW, "role_rollback")
    case("checkpoint-wrong-range", rotated(cp={"hub": "hub", "size": 1300, "root": R1, "cosign": [("w1", T), ("w2", T)]}), None, NOW, "bad_note")
    case("checkpoint-one-witness", params(cp={"hub": "hub", "size": 40, "root": R1, "cosign": [("w1", T)]}), None, NOW, "bad_note")
    case("checkpoint-unknown-witness", params(cp={"hub": "hub", "size": 40, "root": R1, "cosign": [("w1", T), ("wx", T)]}), None, NOW, "bad_note")
    case("checkpoint-wrong-hub", params(cp={"hub": "stranger", "size": 40, "root": R1, "cosign": [("w1", T), ("w2", T)]}), None, NOW, "bad_note")
    case("checkpoint-fork", params(), "s-fork", NOW, "fork")
    case("status-size-below", params(st_size=39), None, NOW, "bad_status")
    case("status-root-differs", params(st_root=b64(R2)), None, NOW, "bad_status")
    case("status-cosigned-differs", params(st_cosigned=39), None, NOW, "bad_status")
    case("cosigned-not-checkpoint", params(ts_cosigned=39, st_cosigned=39), None, NOW, "bad_status")
    new_cases()


def leaf(i):
    return sha(b"\x00" + b"trust vector entry %d" % i)


def troot(n):
    return mth([leaf(i) for i in range(n)])


def tile(n):
    return {"log/tile/0/000.p/%d" % n: b"".join(leaf(i) for i in range(n))}


def grown(size, **kw):
    return params(cp={"hub": "hub", "size": size, "root": troot(size), "cosign": [("w1", T), ("w2", T)]}, **kw)


def new_cases():
    put_state("s-grow-3", variant(checkpoint={"root": troot(3), "size": 3}, cosigned=3))
    put_state("s-grow-fork-3", variant(checkpoint={"root": R2, "size": 3}, cosigned=3))
    case("grow-extends", grown(5, tiles=tile(5)), "s-grow-3", NOW, "ok")
    case("grow-fork", grown(5, tiles=tile(5)), "s-grow-fork-3", NOW, "fork")
    case("grow-no-tile", grown(5), "s-grow-3", NOW, "not_found")
    bad_tile = tile(5)
    key0 = next(iter(bad_tile))
    bad_tile[key0] = flip(bad_tile[key0], 40)
    case("grow-bad-tile", grown(5, tiles=bad_tile), "s-grow-3", NOW, "bad_proof")
    case("grow-same-size", grown(3), "s-grow-3", NOW, "ok")
    case("status-prev-wrong", params(ver=101, exp=NOW - 1800 + C["ROLE_LIFE"]), "s1", NOW, "bad_status")
    case("status-prev-gap", params(ver=105, exp=NOW - 1800 + C["ROLE_LIFE"]), "s1", NOW, "ok")
    case("clock-set-back", params(), "s1", NOW - WITNESS_SKEW - 1, "clock_skew")
    case("clock-set-back-edge", params(), "s1", NOW - WITNESS_SKEW, "ok")
    chain = [rspec(v, signers=["root"]) for v in range(2, C["MAX_ROOT_STEPS"] + 3)]
    case("roots-over-cap", params(roots=chain), None, NOW, "more")
    put_state("s-roots-cap", CASE_RESULTS["roots-over-cap"])
    case("roots-continue", params(roots=chain), "s-roots-cap", NOW, "ok")
    case("roots-exactly-cap", params(roots=chain[:C["MAX_ROOT_STEPS"]]), None, NOW, "ok")
    rot = [rspec(2, key="root2", signers=["root", "root2"])]
    case("root-stale", params(roots=rot, drop=["trust/2.root.json"]), None, NOW, "root_stale")
    case("freeze-other-source", params(), None, NOW, "ok", P2=params(ver=101, exp=NOW - 1800 + C["ROLE_LIFE"], roots=rot))
    case("second-source-targets", params(), "s1", NOW, "ok", P2=params(targets_ver=8, trust_mut=lambda t: t["sources"].append({"blob": "https://blob2.example/", "read": "https://read2.example/"})))
    case("frozen-expired", params(), "s1", EXP + 10, "trust_expired")
    case("timestamp-oversize", params(post={"trust/timestamp.json": lambda b: b + b" " * (C["MAX_ROLE"] + 1)}), None, NOW, "bad_role")
    case("snapshot-length-over-cap", params(lenfix={"snapshot": C["MAX_ROLE"] + 1}), None, NOW, "bad_role")
    case("status-length-over-cap", params(lenfix={"status": C["MAX_ROLE"] + 1}), None, NOW, "bad_role")
    case("trust-length-over-cap", params(lenfix={"trust": C["MAX_TRUST"] + 1}), None, NOW, "bad_trust")
    case("sigstore-length-over-cap", params(lenfix={"sigstore": C["MAX_SIGSTORE"] + 1}), None, NOW, "bad_trust")
    case("trust-longer-than-named", params(post={"trust.json": lambda b: b + b" "}), None, NOW, "bad_trust")
    bad_tile2 = dict(tile(5))
    bad_tile2[key0] = flip(bad_tile2[key0], 40)
    case("grow-bad-tile-first-source", grown(5, tiles=bad_tile2), "s-grow-3", NOW, "ok", P2=grown(5, tiles=tile(5)))
    case("checkpoint-bad-first-source", params(post={"log/checkpoint": flip}), None, NOW, "ok", P2=params())
    case("root-bad-first-source", params(roots=[rspec(2, key="root2", signers=["root2"])]), None, NOW, "ok", P2=params(roots=rot))
    case("root-oversize", params(roots=rot, post={"trust/2.root.json": lambda b: b + b" " * C["MAX_ROOT"]}), None, NOW, "root_stale")
    case("roots-17th-invalid", params(roots=chain[:C["MAX_ROOT_STEPS"]] + [rspec(C["MAX_ROOT_STEPS"] + 2, signers=["hub"])]), None, NOW, "root_stale")
    case("roots-over-cap-new-hub", params(roots=[rspec(v, hub="hub2", signers=["root"]) for v in range(2, C["MAX_ROOT_STEPS"] + 3)]), "s1", NOW, "more")
    case("state-old-cosign", params(cp={"hub": "hub", "size": 40, "root": R1, "cosign": [("w1", NOW - 4600), ("w2", NOW - 4600)]}), None, NOW, "ok")
    case("state-at-built", params(exp=BUILT + C["ROLE_LIFE"], cp={"hub": "hub", "size": 40, "root": R1, "cosign": [("w1", BUILT), ("w2", BUILT)]}), None, BUILT, "ok")
    case("roots-over-cap-same-hub", params(roots=chain), "s1", NOW, "more")
    junk = rspec(2, key="root2", signers=["root2"])
    case("root-junk-one-source", params(tiles={"trust/2.root.json": build_root(junk)}), None, NOW, "ok", P2=params())
    case("root-fault-one-source", params(fault=["trust/2.root.json"]), None, NOW, "ok", P2=params())
    part = params(ver=101, exp=NOW - 1800 + C["ROLE_LIFE"], drop=["trust/snapshot.json"])
    case("newest-set-partial", part, None, NOW, "ok", P2=params())
    case("timestamp-bad-first-source", params(post={"trust/timestamp.json": flip}), None, NOW, "ok", P2=params())
    case("snapshot-bad-first-source", params(post={"trust/snapshot.json": flip}), None, NOW, "ok", P2=params())
    case("timestamp-fault-first-source", params(fault=["trust/timestamp.json"]), None, NOW, "ok", P2=params())
    case("timestamp-unavailable", params(fault=["trust/timestamp.json"]), None, NOW, "unavailable")
    case("snapshot-missing-then-bad", params(drop=["trust/snapshot.json"]), None, NOW, "bad_role", P2=params(post={"trust/snapshot.json": flip}))
    case("snapshot-fault-then-bad", params(fault=["trust/snapshot.json"]), None, NOW, "unavailable", P2=params(post={"trust/snapshot.json": flip}))
    case("snapshot-bad-then-fault", params(post={"trust/snapshot.json": flip}), None, NOW, "bad_role", P2=params(fault=["trust/snapshot.json"]))
    case("grow-no-tile-then-bad", grown(5), "s-grow-3", NOW, "bad_proof", P2=grown(5, tiles=bad_tile2))
    case("grow-no-tile-then-good", grown(5), "s-grow-3", NOW, "ok", P2=grown(5, tiles=tile(5)))
    for gone in ("trust/snapshot.json", "trust/status.json", "trust/targets.json", "trust.json", "sigstore-root.json"):
        case("missing-" + gone.replace("/", "-").replace(".json", ""), params(drop=[gone]), None, NOW, "not_found")
    case("checkpoint-oversize", params(post={"log/checkpoint": lambda b: b + b"x" * 74000}), None, NOW, "bad_note")



def role_cases():
    names = {"timestamp": "trust/timestamp.json", "snapshot": "trust/snapshot.json", "status": "trust/status.json", "targets": "trust/targets.json"}
    rows = []
    for kind, path in names.items():
        emit("role/" + kind + ".json", BASE[path])
        f, _, _ = parse_role(kind, BASE[path])
        rows.append((kind, kind, "role/" + kind + ".json", "ok", cj(f).decode()))

    def sg(o, fn):
        fn(o["signed"])

    muts = [
        ("timestamp", "version-0", lambda o: sg(o, lambda s: s.update(version=0))),
        ("timestamp", "hash-upper", lambda o: sg(o, lambda s: s["meta"]["snapshot.json"]["hashes"].update(sha256=s["meta"]["snapshot.json"]["hashes"]["sha256"].upper()))),
        ("timestamp", "expires-offset", lambda o: sg(o, lambda s: s.update(expires=s["expires"][:-1] + "+00:00"))),
        ("timestamp", "wrong-type", lambda o: sg(o, lambda s: s.update(_type="snapshot"))),
        ("timestamp", "no-meta", lambda o: sg(o, lambda s: s.pop("meta"))),
        ("timestamp", "length-string", lambda o: sg(o, lambda s: s["meta"]["snapshot.json"].update(length="5"))),
        ("timestamp", "spec-version", lambda o: sg(o, lambda s: s.update(spec_version="1.1"))),
        ("timestamp", "extra-member", lambda o: sg(o, lambda s: s.update(x=1))),
        ("timestamp", "two-signatures", lambda o: o.update(signatures=o["signatures"] * 2)),
        ("timestamp", "no-signature", lambda o: o.update(signatures=[])),
        ("snapshot", "missing-targets", lambda o: sg(o, lambda s: s["meta"].pop("targets.json"))),
        ("snapshot", "extra-meta", lambda o: sg(o, lambda s: s["meta"].update({"root.json": s["meta"]["targets.json"]}))),
        ("status", "prev-not-hash", lambda o: sg(o, lambda s: s["targets"]["heads.json"]["custom"].update(prev="abc"))),
        ("status", "root-not-base64", lambda o: sg(o, lambda s: s["targets"]["heads.json"]["custom"].update(root="!!"))),
        ("status", "missing-notices", lambda o: sg(o, lambda s: s["targets"].pop("notices.json"))),
        ("targets", "extra-file", lambda o: sg(o, lambda s: s["targets"].update({"other.json": s["targets"]["trust.json"]}))),
        ("targets", "has-expires", lambda o: sg(o, lambda s: s.update(expires="2026-12-20T00:00:00Z"))),
    ]
    for kind, label, fn in muts:
        obj = json.loads(BASE[names[kind]])
        fn(obj)
        data = cj(obj)
        emit("role/refuse/" + kind + "-" + label + ".json", data)
        rows.append((kind + "-" + label, kind, "role/refuse/" + kind + "-" + label + ".json", "bad_role", "-"))
    for kind in names:
        data = json.dumps(json.loads(BASE[names[kind]]), sort_keys=True).encode()
        emit("role/refuse/" + kind + "-spaces.json", data)
        rows.append((kind + "-spaces", kind, "role/refuse/" + kind + "-spaces.json", "bad_role", "-"))
    for name, kind, path, want, _ in rows:
        try:
            parse_role(kind, OUT[path])
            got = "ok"
        except Refuse as e:
            got = e.code
        if got != want:
            FAILS.append("role " + name + ": " + got)
    tsv("role.tsv", "spec/trust.md, section Roles: each role file, its kind, the result of role.Parse, and for a good file the Fields it holds", ["name", "kind", "file", "want", "fields"], rows)


def fake_pub(label):
    seed = hashlib.sha512(b"fake key " + label.encode()).digest()
    return b64((seed * 31)[:1984])


def trust_cases():
    root_a = BASE["trust/root.json"]
    files_b = build_world(rotated())
    root_b, trust_b = files_b["trust/root.json"], files_b["trust.json"]
    emit("trustjson/root-a.json", root_a)
    emit("trustjson/root-b.json", root_b)
    rows = []
    ra, rb = parse_root(root_a), parse_root(root_b)
    A = json.loads(BASE["trust.json"])
    B = json.loads(trust_b)

    def add(name, data, root, want):
        emit("trustjson/" + name + ".json", data)
        try:
            parse_trust(data, ra if root == "root-a" else rb)
            got = "ok"
        except Refuse as e:
            got = e.code
        if got != want:
            FAILS.append("trustjson " + name + ": " + got)
        rows.append((name, "trustjson/" + name + ".json", root, want))

    def mut(name, base, fn, root="root-a", raw=None):
        obj = copy.deepcopy(base)
        fn(obj)
        add(name, raw(obj) if raw else cj(obj), root, "bad_trust")

    add("valid-a", BASE["trust.json"], "root-a", "ok")
    add("valid-b", trust_b, "root-b", "ok")
    big = copy.deepcopy(A)
    big["hub"]["keys"] = []
    for i in range(C["MAX_RANGES"]):
        o = {"from": 100 * i, "key": fake_pub("hub%d" % i)}
        if i < C["MAX_RANGES"] - 1:
            o["to"] = 100 * (i + 1)
        else:
            o["key"] = pk("hub")
        if i > 0:
            o["start"] = {"note": H(b"start %d" % i), "version": i, "until": 100 * i + 5}
        big["hub"]["keys"].append(o)
    big["operator"]["keys"] = [dict({"from": 10 * i, "key": fake_pub("op%d" % i)}, **({"to": 10 * i + 5} if i < C["MAX_RANGES"] - 1 else {})) for i in range(C["MAX_RANGES"])]
    big["release"]["keys"] = [dict({"from": 10 * i, "key": fake_pub("rel%d" % i)}, **({"to": 10 * i + 5} if i < C["MAX_RANGES"] - 1 else {})) for i in range(C["MAX_RANGES"])]
    wk = []
    for n in range(C["MAX_WITNESSES"]):
        for i in range(C["MAX_RANGES"]):
            o = {"from": 10 * i, "key": fake_pub("w%d-%d" % (n, i)), "name": "rattlery.dev/witness/%d" % (n + 1)}
            if i < C["MAX_RANGES"] - 1:
                o["to"] = 10 * i + 5
            wk.append(o)
    big["witnesses"] = {"keys": wk, "required": C["MAX_WITNESSES"]}
    big["sources"] = [{"blob": "https://b%d.example/" % i, "read": "https://r%d.example/" % i} for i in range(C["MAX_SOURCES"])]
    big["sources"][0]["write"] = "https://w.example/"
    big["keyless"]["issuers"] = ["https://i%d.example" % i for i in range(C["MAX_ISSUERS"])]
    big_raw = cj(big)
    if len(big_raw) > C["MAX_TRUST"]:
        FAILS.append("largest trust.json is %d bytes" % len(big_raw))
    OUT["_largest"] = big_raw
    add("largest", big_raw, "root-a", "ok")
    del OUT["_largest"]
    mut("unknown-member", A, lambda t: t.update(extra=1))
    mut("missing-member", A, lambda t: t.pop("release"))
    mut("format-2", A, lambda t: t.update(format=2))
    mut("epoch-0", A, lambda t: t["hub"].update(epoch=0))
    mut("epoch-string", A, lambda t: t["hub"].update(epoch="1"))
    mut("origin-wrong", A, lambda t: t["hub"].update(origin="rattlery.dev/log/v2"))
    mut("hub-first-has-start", A, lambda t: t["hub"]["keys"][0].update(start={"note": H(b"x"), "version": 1}))
    mut("hub-second-no-start", B, lambda t: t["hub"]["keys"][1].pop("start"), "root-b")
    mut("hub-gap", B, lambda t: (t["hub"]["keys"][0].update(to=1200), t["hub"]["keys"][1].update(**{"from": 1202})), "root-b")
    mut("hub-last-closed", A, lambda t: t["hub"]["keys"][0].update(to=5))
    mut("hub-first-open", B, lambda t: t["hub"]["keys"][0].pop("to"), "root-b")
    mut("hub-from-not-0", A, lambda t: t["hub"]["keys"][0].update(**{"from": 1}))
    mut("hub-to-not-above-from", B, lambda t: (t["hub"]["keys"][0].update(to=0)), "root-b")
    mut("hub-start-version-0", B, lambda t: t["hub"]["keys"][1]["start"].update(version=0), "root-b")
    mut("hub-start-until-low", B, lambda t: t["hub"]["keys"][1]["start"].update(until=1199), "root-b")
    mut("hub-start-note-not-hash", B, lambda t: t["hub"]["keys"][1]["start"].update(note="abc"), "root-b")
    mut("hub-open-key-not-roots", A, lambda t: None, "root-b", None)
    mut("hub-key-short", A, lambda t: t["hub"]["keys"][0].update(key=b64(b"x" * 1983)))
    mut("issuers-empty", A, lambda t: t["keyless"].update(issuers=[]))
    mut("issuers-unsorted", A, lambda t: t["keyless"].update(issuers=["https://b.example", "https://a.example"]))
    mut("issuers-http", A, lambda t: t["keyless"].update(issuers=["http://a.example"]))
    mut("operator-overlap", A, lambda t: t["operator"].update(keys=[{"from": 0, "to": 10, "key": pk("op")}, {"from": 5, "key": pk("op2")}]))
    mut("operator-to-equals-from", A, lambda t: t["operator"].update(keys=[{"from": 5, "to": 5, "key": pk("op")}]))
    mut("operator-to-below-from", A, lambda t: t["operator"].update(keys=[{"from": 5, "to": 4, "key": pk("op")}]))
    mut("release-starts-before-end", A, lambda t: t["release"].update(keys=[{"from": 0, "to": 10, "key": pk("rel")}, {"from": 9, "key": pk("rel2")}]))
    mut("witness-range-overlap", A, lambda t: t["witnesses"].update(keys=[{"from": 0, "to": 10, "key": pk("w1"), "name": W1}, {"from": 5, "key": pk("wx"), "name": W1}, {"from": 0, "key": pk("w2"), "name": W2}]))
    mut("witness-first-range-open", A, lambda t: t["witnesses"].update(keys=[{"from": 0, "key": pk("w1"), "name": W1}, {"from": 10, "key": pk("wx"), "name": W1}, {"from": 0, "key": pk("w2"), "name": W2}]))
    mut("witness-to-not-above-from", A, lambda t: t["witnesses"]["keys"][0].update(to=0))
    mut("witness-required-closed", A, lambda t: t["witnesses"]["keys"][0].update(to=10))
    mut("release-first-open", A, lambda t: t["release"].update(keys=[{"from": 0, "key": pk("rel")}, {"from": 5, "key": pk("rel2")}]))
    mut("workflow-empty", A, lambda t: t["release"].update(workflow=""))
    mut("source-write-second", A, lambda t: t["sources"].append({"blob": "https://b2.example/", "read": "https://r2.example/", "write": "https://w2.example/"}))
    mut("source-same-origin", A, lambda t: t["sources"][0].update(read="https://blob.example/read/"))
    mut("source-empty", A, lambda t: t.update(sources=[]))
    mut("url-upper", A, lambda t: t["sources"][0].update(blob="https://Blob.example/"))
    mut("url-no-slash", A, lambda t: t["sources"][0].update(blob="https://blob.example"))
    mut("url-too-long", A, lambda t: t["sources"][0].update(blob="https://blob.example/" + "a" * 200 + "/"))
    mut("witness-required-0", A, lambda t: t["witnesses"].update(required=0))
    mut("witness-required-3", A, lambda t: t["witnesses"].update(required=3))
    mut("witness-name-is-origin", A, lambda t: t["witnesses"]["keys"][0].update(name=ORIGIN))
    mut("witness-unsorted", A, lambda t: t["witnesses"]["keys"].reverse())
    mut("witness-name-plus", A, lambda t: t["witnesses"]["keys"][0].update(name="a+b"))
    mut("witness-five-names", A, lambda t: t["witnesses"].update(keys=[{"from": 0, "key": pk("w%d" % i), "name": "rattlery.dev/witness/%d" % i} for i in range(1, 6)]))
    mut("key-duplicate", A, lambda t: t["release"]["keys"][0].update(key=pk("op")))
    mut("root-key-listed", A, lambda t: t["operator"]["keys"][0].update(key=pk("root")))
    mut("null-member", A, lambda t: None, raw=lambda t: cj(t).replace(b'"epoch":1', b'"epoch":null'))
    mut("not-canonical", A, lambda t: None, raw=lambda t: json.dumps(t, sort_keys=True).encode())
    mut("float", A, lambda t: None, raw=lambda t: cj(t).replace(b'"epoch":1', b'"epoch":1.0'))
    tsv("trustjson.tsv", "spec/trust.md, section trust.json: each file, the root it is read against, and the result of ParseTrust", ["name", "file", "root", "want"], rows)


def other_tables():
    s1 = STATES["s1"]
    st = CASE_RESULTS["first-run"]
    v1 = build_root(BASE_P["builtin"])
    E, CT = bundle(st, v1)
    FR, GR = st["fresh"], C["STALE_GRACE"]
    L = min(E - 1, CT + C["ROLE_LIFE"])
    put_state("s-old-fresh", CASE_RESULTS["state-old-cosign"])
    E2, CT2 = bundle(CASE_RESULTS["state-old-cosign"], v1)
    Lo = min(E2 - 1, CT2 + C["ROLE_LIFE"])
    put_state("s-fresh-at-built", CASE_RESULTS["state-at-built"])
    ptrust = reshape(st["trust"], lambda t: t["release"]["keys"][0].update(key=pk("hub2")))
    put_state("s-planted-trust", variant(trust=ptrust))
    put_state("s-planted-root", variant(root=build_root(rspec(1, key="root2", signers=["root2"])), trust=ptrust))
    empty = new_state(BUILT)
    empty["root"] = build_root(BASE_P["builtin"])
    put_state("s-empty", empty)
    raw = json.loads(s1)
    bad_states = {
        "s-spaces": json.dumps(raw, sort_keys=True).encode(),
        "s-trailing-newline": s1 + b"\n",
        "s-extra-member": cj(dict(raw, extra=1)),
        "s-missing-member": cj({k: v for k, v in raw.items() if k != "epoch"}),
        "s-bad-root": cj(dict(raw, root=b64(b"x"))),
        "s-bad-trust": cj(dict(raw, trust=b64(BASE["trust.json"][:-3]))),
        "s-trust-not-for-root": cj(dict(raw, trust=b64(build_world(rotated())["trust.json"]))),
        "s-bad-start": cj(dict(raw, start="abc")),
        "s-negative": cj(dict(raw, version=-1)),
        "s-checkpoint-short-root": cj(dict(raw, checkpoint={"root": b64(b"x" * 31), "size": 40})),
        "s-checkpoint-size-differs": cj(dict(raw, checkpoint={"root": b64(R1), "size": 50})),
        "s-null-member": s1.replace(b'"epoch":1', b'"epoch":null'),
        "s-zero-bytes": b"",
        "s-planted-expires": cj(dict(raw, expires=NOW + 10**8, cosigntime=NOW + 10**8)),
        "s-targets-version": cj(dict(raw, targets=raw["targets"] + 1)),
        "s-status-version": cj(dict(raw, version=raw["version"] + 1)),
    }
    for name, data in bad_states.items():
        emit("update/state/" + name + ".json", data)
    rows = []

    def lrow(name, state, now, want, builtin="update/builtin/v1.root.json"):
        try:
            got = load(OUT["update/state/" + state + ".json"], OUT[builtin], now)
        except Refuse as e:
            got = e.code
        if got != want:
            FAILS.append("load " + name + ": " + got)
        rows.append((name, "update/state/" + state + ".json", builtin, now, want))

    emit("adopt/newer-builtin-same-root-key.builtin.json", build_root(rspec(2, signers=["root"])))
    lrow("fresh-at-limit", "s1", L, "fresh")
    lrow("stale-after-limit", "s1", L + 1, "stale")
    lrow("stale-at-grace", "s1", L + GR, "stale")
    lrow("expired-after-grace", "s1", L + GR + 1, "trust_expired")
    lrow("fresh-limit-from-update", "s-old-fresh", Lo, "fresh")
    lrow("stale-from-update", "s-old-fresh", Lo + 1, "stale")
    lrow("before-built", "s1", BUILT - 1, "clock_skew")
    lrow("at-built", "s-fresh-at-built", BUILT, "fresh")
    lrow("clock-set-back", "s1", FR - WITNESS_SKEW - 1, "clock_skew")
    lrow("clock-set-back-edge", "s1", FR - WITNESS_SKEW, "fresh")
    lrow("no-trust-yet", "s-empty", NOW, "trust_expired")
    for name in bad_states:
        lrow("refused-" + name[2:], name, NOW, "bad_state" if name != "s-targets-version" else "trust_expired")
    lrow("planted-trust", "s-planted-trust", NOW, "trust_expired")
    lrow("planted-root", "s-planted-root", NOW, "trust_expired")
    lrow("planted-root-late", "s-planted-root", NOW + 10**8, "trust_expired")
    lrow("older-root-than-builtin", "s1", NOW, "trust_expired", builtin="adopt/newer-builtin-same-root-key.builtin.json")
    tsv("load.tsv", "spec/trust.md, section Load: a state file, now, and the result of Load: fresh, stale, or the code", ["name", "state", "builtin", "now", "want"], rows)
    rows = []

    def arow(name, saved, builtin, built, want=None):
        emit("adopt/" + name + ".builtin.json", builtin)
        try:
            out = adopt(saved, builtin, built)
            got = "ok"
            emit("adopt/" + name + ".want.json", state_bytes(out))
            wp = "adopt/" + name + ".want.json"
        except Refuse as e:
            got, wp = e.code, "-"
        if got != want:
            FAILS.append("adopt " + name + ": " + got)
        spath = "-"
        if saved is not None:
            spath = "adopt/" + name + ".saved.json"
            emit(spath, saved)
        rows.append((name, spath, "adopt/" + name + ".builtin.json", built, got, wp))

    v1 = build_root(BASE_P["builtin"])
    v2 = build_root(rspec(2, key="root2", signers=["root2"]))
    v2chain = build_root(rspec(2, key="root2", signers=["root", "root2"]))
    arow("fresh", None, v1, BUILT, "ok")
    arow("keeps-saved", s1, v1, BUILT, "ok")
    arow("newer-builtin", s1, v2, BUILT + 86400, "ok")
    saved2 = state_bytes(variant(root=v2chain))
    arow("older-builtin", saved2, v1, BUILT, "ok")
    arow("same-version-other-bytes", s1, build_root(rspec(1, signers=["root"], hub="hub2")), BUILT, "ok")
    arow("newer-builtin-new-hub", s1, build_root(rspec(2, signers=["root"], hub="hub2")), BUILT + 86400, "ok")
    arow("built-never-lowers", s1, v1, BUILT - 5, "ok")
    arow("builtin-wrong-signer", None, build_root(rspec(1, signers=["root2"])), BUILT, "bad_root")
    arow("builtin-two-signers", None, build_root(rspec(1, key="root", signers=["root", "hub"])), BUILT, "bad_root")
    arow("builtin-not-root", None, BASE["trust/targets.json"], BUILT, "bad_root")
    arow("corrupt-saved", bad_states["s-spaces"], v1, BUILT, "bad_state")
    arow("planted-trust", OUT["update/state/s-planted-trust.json"], v1, BUILT, "ok")
    arow("planted-root", OUT["update/state/s-planted-root.json"], v1, BUILT, "ok")
    arow("newer-builtin-same-root-key", s1, build_root(rspec(2, signers=["root"])), BUILT + 86400, "ok")
    arow("saved-poisoned", state_bytes(variant(root=build_root(rspec(99, key="root2", signers=["root2"])))), v1, BUILT, "ok")
    arow("saved-same-key-ahead", state_bytes(variant(root=build_root(rspec(5, signers=["root"])))), v1, BUILT, "ok")
    arow("saved-rotated-not-adjacent", state_bytes(variant(root=build_root(rspec(5, key="root2", signers=["root", "root2"])))), v1, BUILT, "ok")
    tsv("adopt.tsv", "spec/trust.md, section Adopt: a saved state, the root built into the program, its build time, and the result", ["name", "saved", "builtin", "built", "want", "state"], rows)
    tsv("update.tsv", "spec/trust.md, section Update: the served tree is update/base with the overrides applied (path=file, or path=- to remove it). A source that cannot be reached for a path is path=! . A second source is @N, and its overrides start with @N: . The state is the one before the call, - for none, and want is ok, more or the code. The state after an ok call is in the last column", ["name", "builtin", "now", "state", "want", "overrides", "want state"], CASE_ROWS)


ERRORS = [
    ("bad_root", "A built-in root that is not whole or not self-signed. Update gives no bad_root: a root that does not follow is skipped"),
    ("bad_role", "A role file that is not the template, is not signed by its role's key, or does not match the file that names it"),
    ("bad_trust", "A trust.json that breaks the grammar or the root, or a hash that is not the one the targets role names"),
    ("bad_state", "A saved state that is not whole"),
    ("role_rollback", "A role or an epoch older than what the state already held"),
    ("trust_expired", "The roles ran out, or the newest cosignature is older than ROLE_LIFE"),
    ("clock_skew", "A clock that is behind the build or the saved fresh, or a role dated further ahead than it may be"),
    ("time_ahead", "A cosignature dated further ahead than WITNESS_SKEW"),
    ("fork", "A checkpoint of the saved size with another root, or a saved tree that the new one does not extend"),
    ("bad_note", "A checkpoint that translog refuses"),
    ("bad_status", "A status role that does not agree with the checkpoint or the timestamp"),
    ("not_found", "A file the walk needs is not there"),
    ("unavailable", "A source that cannot be reached: no connection, a timeout or a TLS fault"),
    ("root_stale", "The timestamp names a root version above the one the walk reached"),
]


def main():
    tsv("constants.tsv", "the Constants table of spec/trust.md, the rows that trust owns. Durations are whole seconds", ["name", "value"], [(k, v) for k, v in C.items()])
    tsv("errors.tsv", "spec/trust.md, section Errors: every code trust gives. bad_proof, from translog.Extends, passes through unchanged", ["code", "meaning"], ERRORS)
    tsv("keys.tsv", "spec/trust.md, section Vectors: the test keys by name, derived as in hybrid.md. root and root2 are root keys, hub and hub2 hub keys", ["name", "key id", "public"], [(n, key(n).id, b64(key(n).pub)) for n in ("root", "root2", "hub", "hub2", "op", "rel", "w1", "w2", "wx", "stranger")])
    build_cases()
    role_cases()
    trust_cases()
    other_tables()
    for path in ("trust/root.json", "trust/targets.json"):
        if len(BASE[path]) > C["MAX_ROOT"]:
            FAILS.append("too large " + path)
    for path in ("trust/timestamp.json", "trust/snapshot.json", "trust/status.json"):
        if len(BASE[path]) > C["MAX_ROLE"]:
            FAILS.append("too large " + path)
    lines = "# source: spec/trust.md, section Vectors: the hedged ML-DSA signatures under the test keys. A signature is stored so that a check run needs no signing\n# columns: key, context, sha256 of the message, signature in base64\n"
    for k in sorted(USED):
        lines += "\t".join((k[0], k[1], k[2], b64(SIGS[k]))) + "\n"
    emit("sigs.tsv", lines)
    if WRITE:
        for path, data in OUT.items():
            target = HERE / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        ondisk = {p.relative_to(HERE).as_posix() for p in HERE.rglob("*") if p.is_file() and p.name != "derive.py" and "__pycache__" not in p.parts}
        for extra in sorted(ondisk - set(OUT)):
            (HERE / extra).unlink()
    else:
        ondisk = {p.relative_to(HERE).as_posix() for p in HERE.rglob("*") if p.is_file() and p.name != "derive.py" and "__pycache__" not in p.parts}
        for path, data in OUT.items():
            if not (HERE / path).exists() or (HERE / path).read_bytes() != data:
                FAILS.append("differs on disk: " + path)
        for extra in sorted(ondisk - set(OUT)):
            FAILS.append("not derived: " + extra)
    if FAILS:
        print("\n".join(FAILS[:60]))
        raise SystemExit(1)
    print("trust vectors ok: %d files" % len(OUT))


main()
