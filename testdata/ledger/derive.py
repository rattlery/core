"""Checks and writes the golden files of testdata/ledger from the rules of spec/ledger.md.

python -I derive.py          rebuild every file in memory and compare it with the files on disk
python -I derive.py --write  write the files first

The model below is written from the spec alone and shares no code with the Go package. It reduces a chain
of facts event by event. A case states what it expects and the script refuses to write a file the model
disagrees with, so a wrong rule shows here first.
"""

import hashlib
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WRITE = "--write" in sys.argv
OUT = {}
FAILS = []
INF = 1 << 62


def read_tsv(path):
    rows = []
    for text in path.read_text().splitlines():
        if text and not text.startswith("#"):
            rows.append(text.split("\t"))
    return rows


C = {name: int(value) for name, value in read_tsv(HERE / "constants.tsv")}
T0 = 1797811200
DAY = 86400
ADD = C["DELAY_ADD"]
REV = C["DELAY_REVOKE"]
WDR = C["DELAY_WITHDRAW"]
LAPSE = C["LAPSE_CLAIM"]
RECLAIM = C["RECLAIM_WAIT"]
REGAIN = C["DELAY_REGAIN"]


def cj(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def H(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def kid(name):
    return hashlib.sha256(b"rattlery ledger vector key " + name.encode()).hexdigest()


def tag(name):
    return H(b"rattlery ledger vector login " + name.encode())


def bykey(name):
    return "key:" + kid(name)


def bylogin(name):
    return "login:" + tag(name)


OPERATOR = "operator:" + kid("operator")
RELEASE = "release:" + kid("release")
CI = "ci:github:4401122:812345678:.github/workflows/release.yml@refs/tags/v*".replace("4401122:812345678", "4401122/812345678")
MAN = H(b"manifest")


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


def fail(text):
    FAILS.append(text)


def vkey(text):
    parts = text.split(".")
    core, _, pre = text.partition("-")
    nums = [int(x) for x in core.split(".")]
    pres = pre.split(".") if pre else None
    return nums, pres


def vcmp(a, b):
    na, pa = vkey(a)
    nb, pb = vkey(b)
    if na != nb:
        return -1 if na < nb else 1
    if pa is None and pb is None:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    for x, y in zip(pa, pb):
        if x == y:
            continue
        xn, yn = x.isdigit(), y.isdigit()
        if xn and yn:
            return -1 if int(x) < int(y) else 1
        if xn:
            return -1
        if yn:
            return 1
        return -1 if x < y else 1
    if len(pa) == len(pb):
        return 0
    return -1 if len(pa) < len(pb) else 1


def skeleton(text):
    def sub(text, pairs):
        out = ""
        i = 0
        while i < len(text):
            for src, dst in pairs:
                if text.startswith(src, i):
                    out += dst
                    i += len(src)
                    break
            else:
                out += text[i]
                i += 1
        return out

    text = text.replace("-", "")
    text = sub(text, [("0", "o")])
    text = sub(text, [("1", "l"), ("i", "l")])
    text = sub(text, [("rn", "m")])
    text = sub(text, [("vv", "w")])
    return text


def is_stop(e):
    kind = e["kind"]
    if kind in ("quarantine", "advisory"):
        return True
    if kind == "key":
        return e["op"] == "revoke"
    if kind == "bind":
        return e["op"] == "remove"
    if kind == "cancel":
        return e["of"] in ("add", "recover", "unhold", "rule")
    if kind == "policy":
        return e["op"] == "hold" or (e["op"] == "recover" and e.get("value") == "key")
    if kind == "label":
        return e["op"] == "set"
    if kind == "order":
        return e["op"] == "freeze"
    return False


def carryable(e):
    return is_stop(e) or (e["kind"] == "cancel" and e["of"] in ("revoke", "withdraw", "quarantine"))


def etime(e):
    return e.get("carried", e["time"]) if carryable(e) else e["time"]


class Item:
    def __init__(self, **kw):
        self.dead = None
        self.__dict__.update(kw)


STOPS = ("key", "bind", "policy", "label", "cancel")


class Roles:
    def __init__(self, rows):
        self.rows = rows

    def holds(self, role, keyid, index):
        return any(r == role and k == keyid and f <= index and (to == 0 or index < to) for r, k, f, to in self.rows)


class State:
    def __init__(self):
        self.reserved = False
        self.tag = None
        self.claim_t = None
        self.owner_idx = None
        self.keys = {}
        self.bind = {}
        self.bound_by = {}
        self.rule = {}
        self.versions = {}
        self.withdrawn = {}
        self.yank = set()
        self.quar = {}
        self.adv = {}
        self.releases = []
        self.cut = -1


class Ledger:
    def __init__(self, chain, roles):
        self.chain = chain
        self.owner = chain.split("/", 1)[1] if chain.startswith("owner/") else None
        self.roles = roles
        self.items = []
        self.head = None
        self.evidence = set()
        self.findings = []
        self.lapsed = []
        self.released_at = None
        self.seen_owner = False
        self.ftimes = []
        self.last = 0

    def known(self, it, i):
        return it.delay is None or (it.seal >= 0 and it.seal < i)

    def when(self, it, i):
        if it.delay is None:
            return (it.t, 1, it.idx)
        if not self.known(it, i):
            return None
        return (it.counts + it.delay, 0, it.idx)

    def mat_idx(self, when, i):
        for ix, ft in self.ftimes:
            if ft >= when:
                return ix
        return self.last if i == INF else i

    def sim(self, i, t):
        S = State()
        matured, failed = set(), set()
        events = []
        for n, it in enumerate(self.items):
            if it.dead is not None:
                continue
            w = self.when(it, i)
            if w is None or w[0] > t:
                continue
            events.append((w, n))
        events.sort()
        for w, n in events:
            it = self.items[n]
            if self.apply(S, it, w[0], i):
                matured.add(n)
            else:
                failed.add(n)
        return S, matured, failed

    @staticmethod
    def kif(S, kid_):
        k = S.keys.get(kid_)
        return k is not None and k["end"] is None

    def apply(self, S, it, t, i):
        k = it.kind
        p = it.p
        if it.delay is not None and it.ask.startswith("key:"):
            if not self.kif(S, it.ask[4:]):
                return False
            if S.keys[it.ask[4:]]["origin"] != "own" and any(v == "key" for v in S.rule.values()):
                return False
        if it.delay is not None and it.idx < S.cut:
            return False
        if it.delay is not None and it.ask.startswith("operator:") and not self.roles.holds("operator", it.ask[9:], self.mat_idx(t, i)):
            return False
        if k == "owner":
            S.reserved = p["reserved"]
            S.tag = p["tag"]
            S.claim_t = t
            S.owner_idx = it.idx
            if p["key"]:
                S.keys[p["key"]] = {"origin": "own", "start": t, "end": None, "via": "", "add": it.idx}
        elif k == "keyadd":
            S.keys[p["key"]] = {"origin": p["origin"], "start": t, "end": None, "via": "", "add": it.idx}
        elif k == "keyrevoke":
            tgt = S.keys.get(p["key"])
            if tgt is None or tgt["end"] is not None:
                return False
            tgt["end"] = t
            tgt["via"] = p["via"]
            self.unbind(S, p["key"], p["lo"])
        elif k == "retro":
            self.unbind(S, p["key"], p["lo"])
        elif k == "recover":
            S.cut = it.idx
            for rec in S.keys.values():
                if rec["end"] is None:
                    rec["end"] = t
                    rec["via"] = "login"
                    self.unbind(S, next(n for n, r in S.keys.items() if r is rec), 0)
            S.keys[p["key"]] = {"origin": "login", "start": t, "end": None, "via": "", "add": it.idx}
        elif k == "bindadd":
            S.bind[(p["name"], p["publisher"])] = {"start": t, "idx": it.idx, "by": it.ask}
            S.bound_by[(p["name"], p["publisher"])] = (it.ask, it.idx)
        elif k == "bindremove":
            S.bind.pop((p["name"], p["publisher"]), None)
        elif k == "rule":
            S.rule[p["name"]] = p["value"]
        elif k == "publish":
            S.versions[(p["name"], p["version"])] = {"by": it.ask, "idx": it.idx, "manifest": p["manifest"], "hash": it.hash}
        elif k == "withdraw":
            if (p["name"], p["version"]) not in S.versions:
                return False
            S.withdrawn.setdefault((p["name"], p["version"]), set()).update(p["roles"])
        elif k == "yank":
            if p["op"] == "set":
                S.yank.add((p["name"], p["version"]))
            else:
                S.yank.discard((p["name"], p["version"]))
        elif k == "quarantine":
            S.quar[it.n] = p
        elif k == "advisory":
            for v in p["versions"]:
                S.adv.setdefault((p.get("name", ""), v), True)
        elif k == "release":
            S.releases.append({"version": p["version"], "commit": p["commit"], "checksums": p["checksums"], "index": it.idx, "hash": it.hash})
        return True

    @staticmethod
    def unbind(S, key, lo):
        for kk, b in list(S.bind.items()):
            if b["by"] == "key:" + key and b["idx"] >= lo:
                del S.bind[kk]

    def released(self, S, t):
        if S.owner_idx is None or S.reserved or S.tag is None:
            return False
        if any(it.kind == "publish" and it.dead is None for it in self.items):
            return False
        return t >= S.claim_t + LAPSE

    def reset(self):
        self.items = []

    def blocked(self, hashes):
        for it in self.items:
            if it.kind == "quarantine" and it.dead is None and set(it.p["blocks"]) & set(hashes):
                return True
        return False

    def stage(self, **kw):
        it = Item(**kw)
        it.n = len(self.items)
        self.items.append(it)
        return it

    def published(self):
        return any(it.kind == "publish" for it in self.items)

    def apply_fact(self, fact):
        e = fact["entry"]
        i = fact["index"]
        h = H(cj(e))
        code = self.judge(fact, h)
        if code in ("bad_link", "blocked", "bad_target") and self.outside(e) or code in ("bad_link", "blocked"):
            self.findings.append({"index": i, "entry": h, "code": code})
            return code
        self.head = h
        self.ftimes.append((i, etime(e)))
        self.last = i
        self.evidence.add(e["evidence"])
        if code:
            self.findings.append({"index": i, "entry": h, "code": code})
        return code

    def outside(self, e):
        kind = e["kind"]
        if kind in ("order", "seal"):
            return True
        if "product" in e:
            return self.chain != "product/" + e["product"]
        if "name" in e:
            return self.chain != "owner/" + e["name"].split("/", 1)[0]
        return self.chain != "owner/" + e["owner"]

    def judge(self, fact, h):
        e = fact["entry"]
        i = fact["index"]
        t = etime(e)
        kind = e["kind"]
        if self.outside(e):
            return "bad_target"
        if e.get("prev") != self.head:
            return "bad_link"
        if e["evidence"] in self.evidence:
            return "replayed"
        by = e["by"]
        S, matured, failed = self.sim(i, t)
        if not self.chain.startswith("product/") and kind != "owner" and (S.owner_idx is None or self.released(S, t)):
            return "no_right"
        later = (
            (kind == "recheck" and not self.chain.startswith("product/"))
            or (kind == "policy" and (e["op"] != "recover" or "name" not in e))
            or (kind == "label" and (e["label"] != "yanked" or "version" not in e or "name" not in e))
            or (kind == "cancel" and e["of"] == "unhold")
            or (kind == "key" and e["op"] not in ("add", "revoke", "recover"))
        )
        if later:
            return "later"
        if self.chain.startswith("product/"):
            return self.judge_product(fact, h, kind, by, i, t)
        if kind in ("release",) or "product" in e:
            return "bad_target"
        if kind == "owner":
            return self.j_owner(fact, h, S, t)
        if S.owner_idx is None:
            return "no_right"
        if self.released(S, t):
            return "no_right"
        who = self.who(by, S, i)
        if (self.login(who) or (who["form"] == "key" and who.get("inforce") and who["origin"] != "own")) and any(v == "key" for v in S.rule.values()) and not (kind == "policy" and e.get("value") == "login" and S.rule.get(e.get("name"), "login") == "key"):
            return "no_right"
        if kind == "key":
            return self.j_key(fact, h, S, t, who, matured, failed)
        if kind == "bind":
            return self.j_bind(fact, h, S, t, who)
        if kind == "cancel":
            return self.j_cancel(fact, h, S, t, who, matured, failed)
        if kind == "policy":
            return self.j_policy(fact, h, S, t, who)
        if kind == "publish":
            return self.j_publish(fact, h, S, t, who)
        if kind == "withdraw":
            return self.j_withdraw(fact, h, S, t, who)
        if kind == "label":
            return self.j_label(fact, h, S, t, who)
        if kind in ("quarantine", "advisory"):
            return self.j_operator(fact, h, S, t, who)
        return "bad_target"

    def who(self, by, S, i):
        w = {"form": by.split(":", 1)[0], "by": by, "origin": None, "key": None}
        if by.startswith("key:"):
            w["key"] = by[4:]
            rec = S.keys.get(by[4:])
            if rec is not None and rec["end"] is None:
                w["origin"] = rec["origin"]
                w["inforce"] = True
        elif by.startswith("login:"):
            w["login"] = S.tag is not None and not S.reserved and by == "login:" + S.tag
        elif by.startswith("operator:"):
            w["role"] = self.roles.holds("operator", by[9:], i)
        elif by.startswith("release:"):
            w["role"] = self.roles.holds("release", by[8:], i)
        return w

    @staticmethod
    def acct(w):
        return w["form"] == "key" and w.get("inforce")

    @staticmethod
    def own(w):
        return w["form"] == "key" and w.get("inforce") and w["origin"] == "own"

    @staticmethod
    def login(w):
        return w["form"] == "login" and w.get("login")

    @staticmethod
    def operator(w):
        return w["form"] == "operator" and w.get("role")

    def asker_ok(self, w, strict):
        if strict:
            return self.own(w)
        return self.acct(w) or self.login(w)

    def strict(self, S, name):
        return S.rule.get(name, "login") == "key"

    def delayed(self, **kw):
        return self.stage(**kw)

    def j_owner(self, fact, h, S, t):
        e = fact["entry"]
        by = e["by"]
        i = fact["index"]
        reserved = by.startswith("operator:")
        if reserved:
            if not self.roles.holds("operator", by[9:], i) or "key" in e:
                return "no_right"
        elif by.startswith("login:"):
            if "key" not in e:
                return "no_right"
        else:
            return "no_right"
        if S.owner_idx is not None:
            if not self.released(S, t):
                return "name_taken"
            self.lapsed.append({"tag": S.tag, "at": S.claim_t + LAPSE})
            self.released_at = S.claim_t + LAPSE
            self.reset()
        self.stage(kind="owner", idx=i, hash=h, t=t, delay=None, ask=by, p={"reserved": reserved, "tag": None if reserved else by[6:], "key": None if reserved else e["key"]}, seal=-1, counts=0)
        return None

    def add_item(self, fact, h, kind, delay, ask, p):
        return self.stage(kind=kind, idx=fact["index"], hash=h, t=etime(fact["entry"]), delay=delay, ask=ask, p=p, seal=fact["seal"], counts=fact["counts"])

    def waiting_alive(self, matured, failed, pred):
        return [it for it in self.items if it.dead is None and it.delay is not None and it.n not in matured and it.n not in failed and pred(it)]

    def j_key(self, fact, h, S, t, who, matured, failed):
        e = fact["entry"]
        op = e["op"]
        by = e["by"]
        i = fact["index"]
        target = e["key"]
        if op == "add":
            if self.acct(who):
                origin = who["origin"]
                delay = None if not self.published() else ADD
            elif self.login(who):
                origin, delay = "login", None
            elif self.operator(who) and S.reserved:
                if S.keys or self.waiting_alive(matured, failed, lambda it: it.kind == "keyadd"):
                    return "no_right"
                origin, delay = "own", ADD
            else:
                return "no_right"
            if target in S.keys or self.waiting_alive(matured, failed, lambda it: it.kind in ("keyadd", "recover") and it.p["key"] == target):
                return "no_op"
            self.add_item(fact, h, "keyadd", delay, by, {"key": target, "origin": origin})
            return None
        if op == "revoke":
            if not (self.acct(who) or self.login(who)):
                return "no_right"
            rec = S.keys.get(target)
            if rec is None:
                return "bad_target"
            if rec["end"] is not None:
                return "no_op"
            waiting = self.waiting_alive(matured, failed, lambda it: it.kind == "keyrevoke" and it.p["key"] == target)
            if waiting and not self.login(who):
                return "no_op"
            frm = e.get("from")
            if frm is not None and frm > i:
                return "bad_target"
            rest = [k for k, r in S.keys.items() if r["end"] is None and k != target]
            for it in self.waiting_alive(matured, failed, lambda it: it.kind == "keyadd"):
                if it.ask != "key:" + target and it.ask.startswith("key:") and self.kif(S, it.ask[4:]):
                    rest.append(it.p["key"])
            if not rest:
                return "no_op"
            if self.login(who):
                delay, via = None, "login"
            else:
                via = "key"
                if who["key"] == target or (who["origin"] == "own" and rec["origin"] == "login"):
                    delay = None
                else:
                    delay = REV
            for it in waiting:
                it.dead = i
            lo = frm if frm is not None and delay is not None else i
            self.add_item(fact, h, "keyrevoke", delay, by, {"key": target, "via": via, "lo": min(lo, i)})
            if delay is None and frm is not None and frm < i:
                self.add_item(fact, h, "retro", REV, by, {"key": target, "lo": frm})
            return None
        if op == "recover":
            if not self.login(who):
                return "no_right"
            if target in S.keys or self.waiting_alive(matured, failed, lambda it: it.kind in ("keyadd", "recover") and it.p["key"] == target):
                return "no_op"
            self.add_item(fact, h, "recover", ADD, by, {"key": target})
            return None
        return "later"

    def name_ok(self, name):
        return name.split("/", 1)[0] == self.owner

    def exists(self, S, name):
        return any(n == name for n, _ in S.versions) or any(n == name for n, _ in S.bind) or any(
            it.dead is None and it.kind in ("bindadd",) and it.p["name"] == name for it in self.items
        )

    def j_bind(self, fact, h, S, t, who):
        e = fact["entry"]
        name, pub, op = e["name"], e["publisher"], e["op"]
        by = e["by"]
        if not self.name_ok(name):
            return "bad_target"
        if not self.acct(who) or (self.strict(S, name) and not self.own(who)):
            return "no_right"
        _, matured, failed = None, None, None
        S2, matured, failed = self.sim(fact["index"], t)
        waiting = self.waiting_alive(matured, failed, lambda it: it.kind == "bindadd" and it.p["name"] == name and it.p["publisher"] == pub)
        bound = (name, pub) in S2.bind
        if op == "add":
            if pub.startswith("key:"):
                if not self.kif(S2, pub[4:]):
                    return "bad_target"
            if bound or waiting:
                return "no_op"
            delay = None if not self.published() else ADD
            self.add_item(fact, h, "bindadd", delay, by, {"name": name, "publisher": pub})
            return None
        if not bound and not waiting:
            return "no_op"
        for it in waiting:
            it.dead = fact["index"]
        self.add_item(fact, h, "bindremove", None, by, {"name": name, "publisher": pub})
        return None

    def j_cancel(self, fact, h, S, t, who, matured, failed):
        e = fact["entry"]
        of = e["of"]
        tgt = [it for it in self.items if it.hash == e["target"] and it.dead is None]
        if of == "quarantine":
            if not self.operator(who):
                return "no_right"
            if not tgt or tgt[0].kind != "quarantine":
                return "bad_target"
            tgt[0].dead = fact["index"]
            return None
        kinds = {"add": ("keyadd", "bindadd"), "recover": ("recover",), "revoke": ("keyrevoke", "retro"), "rule": ("rule",), "withdraw": ("withdraw",)}
        live = [x for x in tgt if x.delay is not None and x.n not in matured and x.n not in failed and x.kind in kinds.get(of, ())]
        if not live:
            return "bad_target"
        it = live[0]
        name = it.p.get("name")
        strict = name is not None and self.strict(S, name)
        if it.kind in ("retro", "recover"):
            if not self.own(who):
                return "no_right"
        elif of in ("withdraw", "rule") or it.kind == "bindadd":
            if not self.asker_ok(who, strict):
                return "no_right"
        elif not (self.acct(who) or self.login(who)):
            return "no_right"
        it.dead = fact["index"]
        return None

    def j_policy(self, fact, h, S, t, who):
        e = fact["entry"]
        name, value = e["name"], e["value"]
        if not self.name_ok(name):
            return "bad_target"
        S2, matured, failed = self.sim(fact["index"], t)
        if not self.exists(S2, name):
            return "bad_target"
        cur = S2.rule.get(name, "login")
        if value == "key":
            if not (self.acct(who) or self.login(who)):
                return "no_right"
            if cur == "key":
                return "no_op"
            self.add_item(fact, h, "rule", None, e["by"], {"name": name, "value": "key"})
            return None
        if value == "login":
            if not (self.own(who) or self.login(who)):
                return "no_right"
            if cur == "login" or self.waiting_alive(matured, failed, lambda it: it.kind == "rule" and it.p["name"] == name):
                return "no_op"
            self.add_item(fact, h, "rule", REGAIN if self.login(who) else ADD, e["by"], {"name": name, "value": "login"})
            return None
        return "bad_target"

    def publisher_ok(self, S, name, by):
        if (name, by) not in S.bind:
            return False
        if by.startswith("ci:"):
            return True
        rec = S.keys.get(by[4:])
        return rec is not None and rec["end"] is None

    def j_publish(self, fact, h, S, t, who):
        e = fact["entry"]
        name, ver, by = e["name"], e["version"], e["by"]
        if not self.name_ok(name):
            return "bad_target"
        if not self.publisher_ok(S, name, by):
            return "no_right"
        if (name, ver) in S.versions:
            return "version_exists"
        if self.blocked(fact.get("files", [])):
            return "blocked"
        self.add_item(fact, h, "publish", None, by, {"name": name, "version": ver, "manifest": e["manifest"]})
        return None

    def j_withdraw(self, fact, h, S, t, who):
        e = fact["entry"]
        name, ver = e["name"], e["version"]
        if not self.name_ok(name):
            return "bad_target"
        if not self.acct(who) or (self.strict(S, name) and not self.own(who)):
            return "no_right"
        if (name, ver) not in S.versions:
            return "bad_target"
        roles = e["roles"]
        _, matured, failed = self.sim(fact["index"], t)[0], *self.sim(fact["index"], t)[1:]
        have = set(S.withdrawn.get((name, ver), set()))
        for it in self.waiting_alive(matured, failed, lambda it: it.kind == "withdraw" and it.p["name"] == name and it.p["version"] == ver):
            have |= set(it.p["roles"])
        if set(roles) <= have:
            return "no_op"
        self.add_item(fact, h, "withdraw", WDR, e["by"], {"name": name, "version": ver, "roles": roles})
        return None

    def j_label(self, fact, h, S, t, who):
        e = fact["entry"]
        name, ver, op = e["name"], e["version"], e["op"]
        by = e["by"]
        if not self.name_ok(name):
            return "bad_target"
        strict = self.strict(S, name)
        if op == "set":
            ok = (self.acct(who) and (not strict or self.own(who))) or (by.startswith(("key:", "ci:")) and self.publisher_ok(S, name, by))
        else:
            ok = self.acct(who) and (not strict or self.own(who))
        if not ok:
            return "no_right"
        if (name, ver) not in S.versions:
            return "bad_target"
        yanked = (name, ver) in S.yank
        if (op == "set") == yanked:
            return "no_op"
        self.add_item(fact, h, "yank", None, by, {"name": name, "version": ver, "op": op})
        return None

    def j_operator(self, fact, h, S, t, who):
        e = fact["entry"]
        if not self.operator(who):
            return "no_right"
        if e["kind"] == "quarantine":
            if "version" in e:
                if not self.name_ok(e["name"]):
                    return "bad_target"
                if (e["name"], e["version"]) not in S.versions:
                    return "bad_target"
                cover = [(e["name"], e["version"])]
                held = {x for it in self.items if it.kind == "quarantine" and it.dead is None and cover[0] in it.p["cover"] for x in it.p["blocks"]}
                if any(it.kind == "quarantine" and it.dead is None and cover[0] in it.p["cover"] for it in self.items) and set(e.get("blocks", [])) <= held:
                    return "no_op"
            else:
                if e.get("owner") != self.owner:
                    return "bad_target"
                cover = [k for k, v in S.versions.items() if v["idx"] < fact["index"]]
            self.add_item(fact, h, "quarantine", None, e["by"], {"cover": cover, "blocks": e.get("blocks", [])})
            return None
        if not self.name_ok(e["name"]):
            return "bad_target"
        for v in e["versions"]:
            if (e["name"], v) not in S.versions:
                return "bad_target"
        self.add_item(fact, h, "advisory", None, e["by"], {"name": e["name"], "versions": e["versions"]})
        return None

    def judge_product(self, fact, h, kind, by, i, t):
        e = fact["entry"]
        if kind == "advisory":
            if not by.startswith("operator:") or not self.roles.holds("operator", by[9:], i):
                return "no_right"
            S, _, _ = self.sim(i, t)
            have = {r["version"] for r in S.releases}
            for v in e.get("versions", []):
                if v not in have:
                    return "bad_target"
            sums = {r["checksums"] for r in S.releases}
            for x in e.get("hashes", []):
                if x not in sums:
                    return "bad_target"
            self.stage(kind="advisory", idx=i, hash=h, t=t, delay=None, ask=by, p={"versions": e.get("versions", []), "hashes": e.get("hashes", [])}, seal=-1, counts=0)
            return None
        if kind == "recheck":
            if not by.startswith("job:") or not self.roles.holds("job", by[4:], i):
                return "no_right"
            S, _, _ = self.sim(i, t)
            if not any(r["version"] == e["version"] and r["checksums"] == e["manifest"] for r in S.releases):
                return "bad_target"
            return None
        if kind != "release":
            return "bad_target"
        if not by.startswith("release:") or not self.roles.holds("release", by[8:], i):
            return "no_right"
        S, _, _ = self.sim(i, t)
        ver = e["version"]
        advised = {v for it in self.items if it.kind == "advisory" and it.dead is None for v in it.p["versions"]}
        hashes = {x for it in self.items if it.kind == "advisory" and it.dead is None for x in it.p["hashes"]}
        advised |= {r["version"] for r in S.releases if r["checksums"] in hashes}
        if e["checksums"] in hashes or any(r["checksums"] == e["checksums"] for r in S.releases):
            return "bad_version"
        counted = [r for r in S.releases if r["version"] not in advised]
        if counted:
            top = counted[0]["version"]
            for r in counted:
                if vcmp(r["version"], top) > 0:
                    top = r["version"]
            if vcmp(ver, top) <= 0:
                return "bad_version"
            major = max(int(r["version"].split(".")[0].split("-")[0]) for r in counted)
            if int(ver.split(".")[0].split("-")[0]) > major + 1:
                return "bad_version"
        self.stage(kind="release", idx=i, hash=h, t=t, delay=None, ask=by, p={"version": ver, "commit": e["commit"], "checksums": e["checksums"]}, seal=-1, counts=0)
        return None

    def view(self, asof):
        S, matured, failed = self.sim(INF, asof)
        if self.chain.startswith("product/"):
            import functools
            rel = sorted(S.releases, key=functools.cmp_to_key(lambda a, b: vcmp(a["version"], b["version"])))
            advs = []
            for it in self.items:
                if it.kind == "advisory" and it.dead is None:
                    advs.append({"versions": it.p["versions"], "hashes": it.p["hashes"], "entry": it.hash})
            return {"chain": self.chain, "releases": rel, "advisories": advs}
        released = self.released(S, asof)
        keys = []
        if not released:
            for k, r in sorted(S.keys.items()):
                keys.append({"id": k, "origin": r["origin"], "state": "in_force" if r["end"] is None else "revoked", "added": r["add"], "since": r["start"], "ends": r["end"] or 0, "via": r["via"]})
        waiting = []
        for it in self.items:
            if it.dead is None and it.delay is not None and it.n not in matured and it.n not in failed and not released:
                known = it.seal >= 0
                kindmap = {"keyadd": "add_key", "recover": "recover", "bindadd": "add_bind", "keyrevoke": "revoke", "retro": "retro", "rule": "rule", "withdraw": "withdraw"}
                if it.kind in ("keyadd", "keyrevoke", "retro", "recover"):
                    subject = it.p["key"]
                elif it.kind == "bindadd":
                    subject = it.p["name"] + " " + it.p["publisher"]
                elif it.kind == "rule":
                    subject = it.p["name"] + " " + it.p["value"]
                else:
                    subject = it.p["name"] + " " + it.p["version"]
                waiting.append({"entry": it.hash, "index": it.idx, "of": kindmap[it.kind], "subject": subject, "counts": it.counts + it.delay if known else 0})
        waiting.sort(key=lambda w: w["index"])
        packages = {}
        if not released:
            names = {n for n, _ in S.bind} | {n for n, _ in S.versions}
            for it in self.items:
                if it.dead is None and it.kind == "bindadd" and it.n not in matured and it.n not in failed:
                    names.add(it.p["name"])
            for n in sorted(names):
                pubs = [{"publisher": p, "bound": b["idx"], "since": b["start"]} for (nn, p), b in sorted(S.bind.items()) if nn == n]
                vers = []
                for (nn, v), r in S.versions.items():
                    if nn != n:
                        continue
                    labels, state = self.labels(S, matured, failed, nn, v, r)
                    vers.append({"version": v, "manifest": r["manifest"], "publish": r["hash"], "index": r["idx"], "by": r["by"], "state": state, "labels": labels, "withdrawn": bool(S.withdrawn.get((nn, v)))})
                import functools
                vers.sort(key=functools.cmp_to_key(lambda a, b: vcmp(a["version"], b["version"])))
                packages[n] = {"name": n, "rule": S.rule.get(n, "login"), "publishers": pubs, "versions": vers}
        lapses = list(self.lapsed)
        if released:
            lapses.append({"tag": S.tag, "at": S.claim_t + LAPSE})
        return {"chain": self.chain, "reserved": S.reserved, "released": released, "tag": S.tag or "", "keys": keys, "lapses": lapses, "waiting": waiting, "packages": [packages[n] for n in sorted(packages)]}

    def labels(self, S, matured, failed, name, ver, r):
        labels = set()
        revoked = False
        for it in self.items:
            if it.dead is not None or it.kind not in ("keyrevoke", "retro"):
                continue
            if it.kind == "keyrevoke" and it.delay is None:
                continue
            key = it.p["key"]
            prov = S.bound_by.get((name, r["by"]))
            if r["by"] != "key:" + key and not (prov and prov[0] == "key:" + key and prov[1] >= it.p["lo"]):
                continue
            if r["idx"] < it.p["lo"]:
                continue
            if it.n in matured:
                revoked = True
            elif it.n not in failed:
                labels.add("pending")
        quarantined = any(it.kind == "quarantine" and it.dead is None and (name, ver) in it.p["cover"] for it in self.items)
        if revoked:
            labels.add("revoked")
        if quarantined:
            labels.add("quarantined")
        if (name, ver) in S.yank:
            labels.add("yanked")
        if (name, ver) in S.adv:
            labels.add("advisory")
        state = "quarantined" if quarantined else "revoked" if revoked else "available"
        return sorted(labels), state


class Log:
    def __init__(self, chain, roles=None, start=100, step=10):
        self.chain = chain
        self.facts = []
        self.idx = start
        self.step = step
        self.n = 0
        self.opening = None
        self.roles = roles if roles is not None else [("operator", kid("operator"), 0, 0), ("release", kid("release"), 0, 0)]
        self.prev = None

    def add(self, kind, by, t, sealed=None, want=None, prev="auto", evidence=None, files=None, skip=False, **fields):
        e = {"format": 1, "kind": kind, "by": by, "time": t, "evidence": evidence or H(("evidence " + self.chain + " " + str(self.n)).encode())}
        e.update(fields)
        if prev == "auto":
            if self.prev is not None:
                e["prev"] = self.prev
        elif prev is not None:
            e["prev"] = prev
        self.n += 1
        seal, counts = -1, 0
        if sealed is not None:
            seal, counts = self.idx + sealed[0], t + sealed[1]
            if len(sealed) > 2:
                counts = sealed[2]
        fact = {"index": self.idx, "seal": seal, "counts": counts, "entry": e, "want": want, "files": files or []}
        self.idx += self.step
        self.facts.append(fact)
        if not skip:
            self.prev = H(cj(e))
        return fact

    def open(self):
        self.opening = self.idx
        self.idx += self.step

    def reduce(self, asof):
        led = Ledger(self.chain, Roles(self.roles))
        got = []
        for f in self.facts:
            code = led.apply_fact(f)
            got.append(code)
        return led, got

    def head(self):
        return self.prev


def replay_text(title, log, asof, led=None):
    text = "# source: spec/ledger.md, built by derive.py: " + title + "\n"
    text += "asof\t" + str(asof) + "\n"
    if log.opening is not None:
        text += "opening\t" + str(log.opening) + "\n"
    for r in log.roles:
        text += "role\t" + "\t".join(str(x) for x in r) + "\n"
    for it in (led.items if led else []):
        if it.kind == "quarantine":
            for x in it.p["blocks"]:
                text += "block\t" + x + "\t" + str(it.idx) + "\t" + str(it.dead or 0) + "\n"
    for f in log.facts:
        text += "fact\t" + "\t".join([str(f["index"]), str(f["seal"]), str(f["counts"])]) + "\t" + cj(f["entry"]).decode() + "\n"
        if f["files"]:
            text += "files\t" + ",".join(f["files"]) + "\n"
    return text


CASES = []
EXPECT = {}


def case(name, rules, title, log, asof, checks=None):
    led, got = log.reduce(asof)
    if log.opening is not None:
        before = max(f["entry"]["time"] for f in log.facts if f["index"] < log.opening)
        for f in log.facts:
            e = f["entry"]
            if f["index"] > log.opening and "carried" in e:
                if not carryable(e) or e["carried"] < before or e["carried"] > e["time"]:
                    fail(name + ": carried outside its bounds at " + str(f["index"]))
    for f, code in zip(log.facts, got):
        if f["want"] != code and f["want"] != "-":
            fail("%s: entry at %d (%s %s) gave %r, wanted %r" % (name, f["index"], f["entry"]["kind"], f["entry"].get("op", ""), code, f["want"]))
    view = led.view(asof)
    if checks:
        try:
            checks(view, led)
        except AssertionError as err:
            fail("%s: check failed %s" % (name, err))
    emit("replay/" + name + ".replay", replay_text(title, log, asof, led))
    want = {"findings": led.findings, "view": view}
    emit("replay/" + name + ".want", json.dumps(want, sort_keys=True, indent=1) + "\n")
    CASES.append((name, rules, title))





def SUM(v):
    return H(("checksums " + v).encode())


K1, K2, K3, K4 = kid("k1"), kid("k2"), kid("k3"), kid("k4")
OWN = "owner/acme"
G = "acme/geo"
G2 = "acme/map"
REF = "https://example.org/notice"


def claim(L, t=T0, key=K1, who="ann"):
    L.add("owner", bylogin(who), t, owner="acme", key=key, want=None)


def bind(L, t, by, name=G, pub=None, op="add", want=None, sealed=None, skip=False):
    return L.add("bind", by, t, name=name, op=op, publisher=pub or bykey("k1"), want=want, sealed=sealed, skip=skip)


def pub_(L, t, by, ver, name=G, want=None, files=None):
    return L.add("publish", by, t, name=name, version=ver, manifest=H(("manifest " + ver).encode()), want=want, files=files)


def keyop(L, t, by, op, key, want=None, sealed=None, **kw):
    return L.add("key", by, t, owner="acme", op=op, key=key, want=want, sealed=sealed, **kw)


def base(L):
    claim(L)
    bind(L, T0 + 1, bykey("k1"), want=None)
    pub_(L, T0 + 2, bykey("k1"), "1.0.0", want=None)


def find(view, name):
    for p in view["packages"]:
        if p["name"] == name:
            return p
    raise AssertionError("no package " + name)


def again(L):
    LL = Log(L.chain, roles=L.roles)
    LL.facts, LL.idx, LL.n, LL.prev, LL.opening = list(L.facts), L.idx, L.n, L.prev, L.opening
    return LL


def build_cases():
    L = Log(OWN)
    claim(L)
    bind(L, T0 + 1, bykey("k1"), want=None)
    pub_(L, T0 + 2, bykey("k1"), "1.0.0", want=None)
    pub_(L, T0 + 3, bykey("k1"), "1.0.0", want="version_exists")
    pub_(L, T0 + 4, bykey("k2"), "1.1.0", want="no_right")
    pub_(L, T0 + 5, bykey("k1"), "1.1.0", name="acme/other", want="no_right")
    L.add("publish", bykey("k1"), T0 + 6, name="zed/geo", version="1.1.0", manifest=MAN, want="bad_target", skip=True)
    L.add("owner", bylogin("bob"), T0 + 7, owner="acme", key=K2, want="name_taken")
    case("claim_publish", "owner, bind, publish", "the first claim, a bind and a publish at once, and the refusals", L, T0 + 10,
         lambda v, led: [None for _ in [0] if find(v, G)["versions"][0]["state"] == "available" or (_ for _ in ()).throw(AssertionError("state"))])

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 100, bykey("k1"), "add", K2, want=None, sealed=(5, 0))
    keyop(L, T0 + 100 + 1, bykey("k1"), "add", K2, want="no_op")
    bind(L, T0 + 100 + ADD - 1, bykey("k2"), pub=bykey("k2"), want="no_right")
    bind(L, T0 + 100 + ADD, bykey("k2"), pub=bykey("k2"), want=None, sealed=(5, 0))
    keyop(L, T0 + 100 + ADD + 5, bykey("k2"), "add", K3, want=None, sealed=None)
    case("key_add_wait", "key add waits DELAY_ADD once a publish exists, counted from the seal", "a key added after a publish waits, and acts only once the wait has run", L, T0 + 100 + ADD + 10)

    L = Log(OWN)
    claim(L)
    keyop(L, T0 + 1, bykey("k1"), "add", K2, want=None)
    keyop(L, T0 + 2, bykey("k2"), "add", K3, want=None)
    bind(L, T0 + 3, bykey("k3"), pub=bykey("k3"), want=None)
    case("key_add_before_publish", "key add and bind add are at once while no publish exists", "before any publish every key act is at once", L, T0 + 10)

    L = Log(OWN)
    base(L)
    X = T0 + 10 + 2 * ADD
    keyop(L, T0 + 10, bykey("k1"), "add", K2, sealed=(2, 0))
    keyop(L, T0 + 11 + ADD, bykey("k1"), "add", K3, sealed=(2, 0))
    f = keyop(L, X + 5, bykey("k2"), "revoke", K3, want=None, sealed=(2, 0))
    L.add("cancel", bykey("k1"), X + 6, owner="acme", of="revoke", target=H(cj(f["entry"])), want=None)
    keyop(L, X + 7, bykey("k2"), "revoke", K2, want=None)
    keyop(L, X + 8, bykey("k1"), "revoke", K1, want=None)
    keyop(L, X + 9, bykey("k3"), "revoke", K3, want="no_op")
    keyop(L, X + 10, bykey("k3"), "add", K2, want="no_op")
    case("key_revoke", "key revoke: own key at once, another key waits and is cancelable, the last key stays", "revoking a key", L, X + 100)

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 10, bykey("k1"), "revoke", K1, want="no_op")
    keyop(L, T0 + 11, bylogin("ann"), "revoke", K1, want="no_op")
    keyop(L, T0 + 12, bylogin("ann"), "revoke", K3, want="bad_target")
    keyop(L, T0 + 13, bylogin("bob"), "revoke", K1, want="no_right")
    case("key_revoke_last", "the last account key is never revoked", "the last key stays", L, T0 + 20)

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 10, bykey("k1"), "add", K2, want=None, sealed=(2, 0))
    keyop(L, T0 + 11, bykey("k1"), "revoke", K1, want="no_op")
    keyop(L, T0 + 12, bylogin("ann"), "revoke", K1, want="no_op")
    case("key_last_waiting", "a waiting add whose asker is the target does not count as a key left", "a key cannot leave only an add that dies with it", L, T0 + 20)

    L = Log(OWN)
    claim(L)
    keyop(L, T0 + 1, bykey("k1"), "add", K2, want=None)
    bind(L, T0 + 2, bykey("k1"))
    pub_(L, T0 + 3, bykey("k1"), "1.0.0")
    f = keyop(L, T0 + 10, bykey("k2"), "revoke", K1, want=None, sealed=(2, 0))
    keyop(L, T0 + 11, bylogin("ann"), "revoke", K1, want=None)
    L.add("cancel", bykey("k2"), T0 + 12, owner="acme", of="revoke", target=H(cj(f["entry"])), want="bad_target")
    case("login_wins", "a login revoke ends the waiting revokes of that key", "a queued revoke does not block the login", L, T0 + 20)

    L = Log(OWN)
    base(L)
    pub_(L, T0 + 10, bykey("k1"), "1.1.0")
    keyop(L, T0 + 20, bylogin("ann"), "add", K2, want=None)
    keyop(L, T0 + 21, bylogin("ann"), "revoke", K1, want=None, sealed=(2, 0), **{"from": 110})
    pub_(L, T0 + 22, bykey("k2"), "1.2.0", want="no_right")
    bind(L, T0 + 23, bykey("k2"), pub=bykey("k2"), want=None)
    bind(L, T0 + 24, bylogin("ann"), pub=bykey("k2"), want="no_right")
    case("login_revoke", "login adds and revokes at once, the part of from below the entry waits", "the login ends a key at once and the older versions it covers wait as pending", L, T0 + 30,
         lambda v, led: [None for _ in [0] if [x["labels"] for x in find(v, G)["versions"]] == [["pending"], ["pending"]] and [w["of"] for w in v["waiting"]].count("retro") == 1 or (_ for _ in ()).throw(AssertionError("pending"))])
    LL = again(L)
    case("login_revoke_matured", "a retro wait that ends revokes the versions and the bindings the key added", "the covered versions become revoked", LL, T0 + 21 + REV,
         lambda v, led: [None for _ in [0] if [x["state"] for x in find(v, G)["versions"]] == ["revoked", "revoked"] and "retro" not in [w["of"] for w in v["waiting"]] or (_ for _ in ()).throw(AssertionError("matured"))])
    LL = again(L)
    case("login_revoke_edge", "the wait ends at the second Counts plus DELAY_REVOKE", "one second before it ends", LL, T0 + 21 + REV - 1,
         lambda v, led: [None for _ in [0] if "retro" in [w["of"] for w in v["waiting"]] or (_ for _ in ()).throw(AssertionError("edge"))])

    L = Log(OWN)
    claim(L)
    keyop(L, T0 + 1, bykey("k1"), "add", K2, want=None)
    bind(L, T0 + 2, bykey("k1"))
    pub_(L, T0 + 3, bykey("k1"), "1.0.0")
    f = keyop(L, T0 + 20, bylogin("ann"), "revoke", K1, want=None, sealed=(2, 0), **{"from": 120})
    L.add("cancel", bylogin("ann"), T0 + 21, owner="acme", of="revoke", target=H(cj(f["entry"])), want="no_right")
    L.add("cancel", bykey("k2"), T0 + 22, owner="acme", of="revoke", target=H(cj(f["entry"])), want=None)
    L.add("cancel", bykey("k2"), T0 + 23, owner="acme", of="revoke", target=H(cj(f["entry"])), want="bad_target")
    case("retro_cancel", "an own key in force cancels the retro wait, a login cannot", "a stolen login cannot revoke the past of a key that still has an owner", L, T0 + 30,
         lambda v, led: [None for _ in [0] if not v["waiting"] and find(v, G)["versions"][0]["labels"] == [] or (_ for _ in ()).throw(AssertionError("cancelled"))])

    L = Log(OWN)
    claim(L)
    keyop(L, T0 + 1, bykey("k1"), "add", K2, want=None)
    bind(L, T0 + 2, bykey("k1"))
    pub_(L, T0 + 3, bykey("k1"), "1.0.0")
    X = T0 + 10 + ADD
    bind(L, T0 + 10, bykey("k2"), pub=CI, want=None, sealed=(2, 0))
    pub_(L, X + 1, CI, "1.1.0", want=None)
    f = keyop(L, X + 2, bylogin("ann"), "revoke", K2, want=None, sealed=(2, 0), **{"from": 130})
    pub_(L, X + REV + 5, CI, "1.2.0", want="no_right")
    case("revoke_bindings", "a revoke with from ends the bindings the key added and covers their versions", "versions of a binding that a revoked key added are revoked with it", L, X + REV + 10,
         lambda v, led: [None for _ in [0] if [x["state"] for x in find(v, G)["versions"]] == ["available", "revoked"] or (_ for _ in ()).throw(AssertionError("covered"))])
    LL = Log(OWN)
    claim(LL)
    keyop(LL, T0 + 1, bykey("k1"), "add", K2, want=None)
    bind(LL, T0 + 2, bykey("k1"))
    keyop(LL, T0 + 3, bylogin("ann"), "add", K3, want=None)
    keyop(LL, T0 + 4, bylogin("ann"), "revoke", K1, want=None)
    pub_(LL, T0 + 5, bykey("k1"), "1.0.0", want="no_right")
    LL.add("policy", bylogin("ann"), T0 + 6, name=G, op="recover", value="key", want=None)
    pub_(LL, T0 + 7, bykey("k1"), "1.0.0", want="no_right")
    keyop(LL, T0 + 8, bylogin("ann"), "add", K1, want="no_right")
    keyop(LL, T0 + 9, bykey("k2"), "add", K1, want="no_op")
    case("revoked_never_returns", "a revoked key never publishes again, strict or not", "a strict name set after a revoke does not bring the key back", LL, T0 + 10)

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 20, bykey("k1"), "add", K2, sealed=(2, 0))
    keyop(L, T0 + 30, bylogin("ann"), "recover", K3, want=None, sealed=(2, 0))
    keyop(L, T0 + 31, bylogin("ann"), "recover", K3, want="no_op")
    keyop(L, T0 + 32, bylogin("bob"), "recover", K1, want="no_right")
    bind(L, T0 + 33, bykey("k3"), pub=bykey("k3"), want="no_right")
    keyop(L, T0 + 40, bykey("k1"), "add", K4, want=None, sealed=(2, 0))
    bind(L, T0 + 30 + ADD + 5, bykey("k3"), pub=bykey("k3"), want=None, sealed=(2, 0))
    bind(L, T0 + 30 + ADD + 6, bykey("k1"), pub=bykey("k1"), want="no_right")
    keyop(L, T0 + 30 + ADD + 7, bylogin("ann"), "recover", K3, want="no_op")
    case("recover", "key recover by login waits DELAY_ADD, then ends every key and cancels every wait", "recovery after a lost key: the new key acts after the wait, old keys end, waits asked before it end", L, T0 + 40 + 3 * ADD,
         lambda v, led: [None for _ in [0] if [(k["id"], k["state"]) for k in v["keys"]] == sorted([(K1, "revoked"), (K2, "revoked"), (K3, "in_force")]) or (_ for _ in ()).throw(AssertionError("recover keys"))])

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 20, bykey("k1"), "add", K2, sealed=(2, 0))
    keyop(L, T0 + 20 + ADD + 1, bylogin("ann"), "add", K4, want=None)
    f = keyop(L, T0 + 20 + ADD + 2, bylogin("ann"), "recover", K3, want=None, sealed=(3, 0))
    L.add("cancel", bylogin("ann"), T0 + 20 + ADD + 3, owner="acme", of="recover", target=H(cj(f["entry"])), want="no_right")
    L.add("cancel", bykey("k4"), T0 + 20 + ADD + 4, owner="acme", of="recover", target=H(cj(f["entry"])), want="no_right")
    L.add("cancel", bykey("k2"), T0 + 20 + ADD + 5, owner="acme", of="recover", target=H(cj(f["entry"])), want=None)
    L.add("cancel", bykey("k2"), T0 + 20 + ADD + 6, owner="acme", of="recover", target=H(cj(f["entry"])), want="bad_target")
    bind(L, T0 + 20 + 3 * ADD, bykey("k3"), pub=bykey("k3"), want="no_right")
    case("recover_cancel", "an own key in force cancels a recover, a login-origin key and the login cannot", "a recovery made with GitHub alone is vetoed by a key holder", L, T0 + 20 + 3 * ADD + 10,
         lambda v, led: [None for _ in [0] if [(k["id"], k["state"]) for k in v["keys"]] == sorted([(K1, "in_force"), (K2, "in_force"), (K4, "in_force")]) or (_ for _ in ()).throw(AssertionError("cancelled recover"))])

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 10, bykey("k1"), "add", K2, sealed=(2, 0))
    keyop(L, T0 + 10 + ADD + 1, bylogin("ann"), "recover", K3, want=None, sealed=(2, 0))
    M = T0 + 10 + 2 * ADD + 1
    L.add("policy", bykey("k3"), M + 1, name=G, op="recover", value="key", want=None)
    L.add("policy", bykey("k3"), M + 2, name=G, op="recover", value="key", want="no_right")
    L.add("policy", bykey("k3"), M + 3, name=G, op="recover", value="login", want="no_right")
    L.add("policy", bylogin("ann"), M + 4, name=G, op="recover", value="login", want=None, sealed=(2, 0))
    L.add("policy", bylogin("ann"), M + 5, name=G, op="recover", value="login", want="no_op")
    case("strict_recovered", "a recovered owner has only login keys, so only the login loosens and it waits DELAY_REGAIN", "strict mode on, a login key cannot loosen, the login can after 30 days", L, M + 4 + REGAIN,
         lambda v, led: [None for _ in [0] if find(v, G)["rule"] == "login" or (_ for _ in ()).throw(AssertionError("regain"))])
    LL = again(L)
    case("strict_recovered_edge", "the loosening has not run one second before", "a login-asked loosening waits to the second", LL, M + 4 + REGAIN - 1,
         lambda v, led: [None for _ in [0] if find(v, G)["rule"] == "key" or (_ for _ in ()).throw(AssertionError("early"))])

    L = Log(OWN)
    claim(L)
    keyop(L, T0 + 1, bykey("k1"), "add", K2, want=None)
    bind(L, T0 + 2, bykey("k1"))
    pub_(L, T0 + 3, bykey("k1"), "1.0.0")
    L.add("policy", bykey("k1"), T0 + 4, name=G, op="recover", value="key", want=None)
    f = L.add("policy", bylogin("ann"), T0 + 5, name=G, op="recover", value="login", want=None, sealed=(2, 0))
    L.add("cancel", bylogin("ann"), T0 + 6, owner="acme", of="rule", target=H(cj(f["entry"])), want="no_right")
    L.add("cancel", bykey("k2"), T0 + 7, owner="acme", of="rule", target=H(cj(f["entry"])), want=None)
    L.add("policy", bylogin("ann"), T0 + 8, name=G, op="recover", value="login", want=None, sealed=(2, 0))
    case("strict_regain_cancel", "an own key in force cancels a login-asked loosening", "a stolen login cannot loosen a strict name that still has an own key", L, T0 + REGAIN + 100,
         lambda v, led: [None for _ in [0] if find(v, G)["rule"] == "login" or (_ for _ in ()).throw(AssertionError("second"))])

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 3, bylogin("ann"), "add", K2, want=None)
    keyop(L, T0 + 4, bylogin("ann"), "add", K3, want=None)
    L.add("policy", bykey("k1"), T0 + 10, name=G, op="recover", value="key", want=None)
    bind(L, T0 + 13, bykey("k2"), pub=bykey("k2"), want="no_right")
    bind(L, T0 + 14, bykey("k1"), pub=bykey("k2"), want=None, sealed=(2, 0))
    L.add("withdraw", bykey("k2"), T0 + 15, name=G, version="1.0.0", roles=["output", "proof"], want="no_right")
    L.add("label", bykey("k2"), T0 + 16, name=G, version="1.0.0", label="yanked", op="set", reason="x", ref=REF, want="no_right")
    keyop(L, T0 + 17, bylogin("ann"), "revoke", K1, want="no_right")
    L.add("policy", bylogin("ann"), T0 + 19, name=G, op="recover", value="login", want=None)
    L.add("policy", bykey("k1"), T0 + 20, name=G, op="recover", value="login", want="no_op")
    case("strict_name", "strict name: only own keys count and a login-asked loosening waits", "a strict name ignores keys that login added", L, T0 + 30)

    L = Log(OWN)
    claim(L)
    keyop(L, T0 + 1, bykey("k1"), "add", K2, want=None)
    bind(L, T0 + 2, bykey("k1"))
    pub_(L, T0 + 3, bykey("k1"), "1.0.0")
    L.add("policy", bykey("k1"), T0 + 10, name=G, op="recover", value="key", want=None)
    keyop(L, T0 + 11, bylogin("ann"), "add", K3, want="no_right")
    keyop(L, T0 + 12, bylogin("ann"), "revoke", K1, want="no_right")
    keyop(L, T0 + 13, bylogin("ann"), "revoke", K2, want="no_right")
    keyop(L, T0 + 14, bylogin("ann"), "recover", K3, want="no_right")
    f = L.add("policy", bylogin("ann"), T0 + 15, name=G, op="recover", value="login", want=None, sealed=(2, 0))
    L.add("cancel", bykey("k2"), T0 + 16, owner="acme", of="rule", target=H(cj(f["entry"])), want=None)
    case("stolen_login", "on a strict name a login may ask only the loosening", "a stolen login cannot end own keys of a strict name and its loosening is cancelled", L, T0 + REGAIN + 100,
         lambda v, led: [None for _ in [0] if find(v, G)["rule"] == "key" and [k["state"] for k in v["keys"]] == ["in_force", "in_force"] or (_ for _ in ()).throw(AssertionError("stolen"))])

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 3, bylogin("ann"), "add", K2, want=None)
    keyop(L, T0 + 4, bylogin("ann"), "add", K3, want=None)
    bind(L, T0 + 5, bykey("k1"), name=G2, want=None)
    L.add("policy", bykey("k1"), T0 + 10, name=G, op="recover", value="key", want=None)
    bind(L, T0 + 11, bykey("k1"), name=G2, pub=bykey("k2"), want=None, sealed=(2, 0))
    keyop(L, T0 + 12, bylogin("ann"), "add", K3, want="no_right")
    L.add("policy", bylogin("ann"), T0 + 13, name=G2, op="recover", value="key", want="no_right")
    keyop(L, T0 + 14, bykey("k2"), "revoke", K1, want="no_right")
    keyop(L, T0 + 15, bykey("k2"), "add", K3, want="no_right")
    L.add("policy", bylogin("ann"), T0 + 15 + 0, name=G2, op="recover", value="login", want="no_right")
    L.add("policy", bylogin("ann"), T0 + 16 + 0, name="acme/none", op="recover", value="login", want="no_right")
    keyop(L, T0 + 17, bykey("k1"), "revoke", K2, want=None)
    case("strict_owner", "strict works per owner: once a name is strict, a login and its keys may only ask the loosening on every name and key of the owner", "a loose name of the owner does not free the login or its keys", L, T0 + 30)

    L = Log(OWN)
    base(L)
    f = L.add("policy", bykey("k1"), T0 + 10, name=G, op="recover", value="key", want=None)
    keyop(L, T0 + 11, bykey("k1"), "add", K2, sealed=(2, 0))
    L.add("policy", bykey("k2"), T0 + 12 + ADD, name=G, op="recover", value="login", want=None, sealed=(2, 0))
    L.add("policy", bykey("k2"), T0 + 13 + ADD, name=G, op="recover", value="login", want="no_op")
    case("strict_loosen", "loosening strict waits DELAY_ADD and is asked by an own key", "turning strict off waits", L, T0 + 20 + 3 * ADD)

    L = Log(OWN)
    base(L)
    bind(L, T0 + 10, bykey("k1"), pub=CI, sealed=(2, 0))
    pub_(L, T0 + 10 + ADD + 1, CI, "1.1.0", want=None)
    pub_(L, T0 + 10 + ADD + 2, CI, "1.2.0", want=None)
    bind(L, T0 + 10 + ADD + 3, bykey("k1"), pub=CI, op="remove", want=None)
    pub_(L, T0 + 10 + ADD + 4, CI, "1.3.0", want="no_right")
    bind(L, T0 + 10 + ADD + 5, bykey("k1"), pub=CI, op="remove", want="no_op")
    bind(L, T0 + 10 + ADD + 6, bykey("k1"), pub=bykey("k9"), want="bad_target")
    case("bind_ci", "bind add waits once a publish exists, remove is at once", "a CI publisher bound, used and removed", L, T0 + 10 + 2 * ADD)

    L = Log(OWN)
    base(L)
    f = L.add("withdraw", bykey("k1"), T0 + 10, name=G, version="1.0.0", roles=["output"], want=None, sealed=(2, 0))
    L.add("withdraw", bykey("k1"), T0 + 11, name=G, version="1.0.0", roles=["output"], want="no_op")
    L.add("withdraw", bykey("k1"), T0 + 12, name=G, version="9.0.0", roles=["output", "proof"], want="bad_target")
    g = L.add("withdraw", bykey("k1"), T0 + 13, name=G, version="1.0.0", roles=["proof"], want=None, sealed=(2, 0))
    L.add("cancel", bykey("k1"), T0 + 14, owner="acme", of="withdraw", target=H(cj(g["entry"])), want=None)
    L.add("cancel", bykey("k1"), T0 + 15, owner="acme", of="withdraw", target=H(cj(g["entry"])), want="bad_target")
    L.add("cancel", bykey("k1"), T0 + 16, owner="acme", of="add", target=H(cj(f["entry"])), want="bad_target")
    case("withdraw", "withdraw waits DELAY_WITHDRAW per role and is cancelable", "a withdraw of the output role matures, one of the proof role is cancelled", L, T0 + 10 + WDR + 5,
         lambda v, led: [None for _ in [0] if find(v, G)["versions"][0]["withdrawn"] is True or (_ for _ in ()).throw(AssertionError("withdrawn"))])

    L = Log(OWN)
    base(L)
    L.add("label", bykey("k1"), T0 + 10, name=G, version="1.0.0", label="yanked", op="set", reason="bad", ref=REF, want=None)
    L.add("label", bykey("k1"), T0 + 11, name=G, version="1.0.0", label="yanked", op="set", reason="bad", ref=REF, want="no_op")
    L.add("label", bykey("k1"), T0 + 12, name=G, version="2.0.0", label="yanked", op="set", reason="bad", ref=REF, want="bad_target")
    L.add("label", bykey("k1"), T0 + 13, name=G, version="1.0.0", label="yanked", op="clear", reason="ok", ref=REF, want=None)
    L.add("label", bykey("k1"), T0 + 14, name=G, version="1.0.0", label="yanked", op="clear", reason="ok", ref=REF, want="no_op")
    L.add("label", bykey("k1"), T0 + 15, name=G, version="1.0.0", label="disputed", op="set", reason="ok", ref=REF, want="later")
    L.add("label", bykey("k1"), T0 + 16, name=G, version="1.0.0", label="yanked", op="set", reason="bad", ref=REF, want=None)
    case("yank", "yanked label set and cleared by an account key", "yank and unyank", L, T0 + 20,
         lambda v, led: [None for _ in [0] if find(v, G)["versions"][0]["labels"] == ["yanked"] or (_ for _ in ()).throw(AssertionError("labels"))])

    L = Log(OWN)
    claim(L)
    keyop(L, T0 + 1, bykey("k1"), "add", K2, want=None)
    bind(L, T0 + 2, bykey("k1"), pub=bykey("k1"))
    bind(L, T0 + 3, bykey("k1"), pub=bykey("k2"))
    pub_(L, T0 + 4, bykey("k1"), "1.0.0")
    pub_(L, T0 + 5, bykey("k2"), "1.1.0")
    f = keyop(L, T0 + 10, bykey("k1"), "revoke", K2, want=None, sealed=(2, 0), **{"from": 160})
    pub_(L, T0 + 12, bykey("k2"), "1.2.0", want=None)
    case("revoke_pending", "versions of a revoking key carry pending, then revoked", "versions published while a revoke waits are pending", L, T0 + 11 + REV - 100,
         lambda v, led: [None for _ in [0] if [x["labels"] for x in find(v, G)["versions"]] == [[], [], ["pending"]] or (_ for _ in ()).throw(AssertionError("labels %r" % [x["labels"] for x in find(v, G)["versions"]]))])
    asof = T0 + 10 + REV + 50
    LL = Log(OWN)
    LL.facts, LL.idx, LL.n, LL.prev, LL.roles = L.facts, L.idx, L.n, L.prev, L.roles
    case("revoke_matured", "a matured revoke makes the versions revoked", "the wait ends and the versions become revoked", LL, asof,
         lambda v, led: [None for _ in [0] if [(x["state"], x["labels"]) for x in find(v, G)["versions"]] == [("available", []), ("available", []), ("revoked", ["revoked"])] or (_ for _ in ()).throw(AssertionError("state %r" % [(x["state"], x["labels"]) for x in find(v, G)["versions"]]))])

    L = Log(OWN)
    base(L)
    pub_(L, T0 + 3, bykey("k1"), "1.1.0")
    q = L.add("quarantine", bykey("k1"), T0 + 5, name=G, version="1.0.0", reason="malware", ref=REF, blocks=[H(b"bad file")], want="no_right")
    q = L.add("quarantine", OPERATOR, T0 + 6, name=G, version="1.0.0", reason="malware", ref=REF, blocks=[H(b"bad file")], want=None)
    L.add("quarantine", OPERATOR, T0 + 7, name=G, version="1.0.0", reason="malware", ref=REF, blocks=[], want="no_op")
    L.add("publish", bykey("k1"), T0 + 8, name=G, version="1.2.0", manifest=MAN, want="blocked", files=[H(b"good"), H(b"bad file")], skip=True)
    pub_(L, T0 + 9, bykey("k1"), "1.2.0", want=None, files=[H(b"good")])
    L.add("advisory", OPERATOR, T0 + 10, name=G, versions=["1.1.0"], ref=REF, want=None)
    L.add("advisory", OPERATOR, T0 + 11, name=G, versions=["7.7.7"], ref=REF, want="bad_target")
    L.add("advisory", bykey("k1"), T0 + 12, name=G, versions=["1.1.0"], ref=REF, want="no_right")
    L.add("cancel", bykey("k1"), T0 + 13, owner="acme", of="quarantine", target=H(cj(q["entry"])), want="no_right")
    case("quarantine", "quarantine and advisory by the operator, blocked hashes", "an operator quarantine blocks its files, an advisory labels a version", L, T0 + 20,
         lambda v, led: [None for _ in [0] if [x["state"] for x in find(v, G)["versions"]] == ["quarantined", "available", "available"] or (_ for _ in ()).throw(AssertionError("states"))])
    LL = Log(OWN)
    LL.facts, LL.idx, LL.n, LL.prev, LL.roles = list(L.facts), L.idx, L.n, L.prev, L.roles
    LL.add("cancel", OPERATOR, T0 + 14, owner="acme", of="quarantine", target=H(cj(q["entry"])), want=None)
    pub_(LL, T0 + 15, bykey("k1"), "1.3.0", want=None, files=[H(b"bad file")])
    case("quarantine_cancel", "the operator cancels a quarantine, the blocks go", "a lifted quarantine frees its files", LL, T0 + 20,
         lambda v, led: [None for _ in [0] if [x["state"] for x in find(v, G)["versions"]][0] == "available" or (_ for _ in ()).throw(AssertionError("lifted"))])

    L = Log(OWN)
    base(L)
    L.add("quarantine", OPERATOR, T0 + 5, owner="acme", reason="legal", ref=REF, want=None)
    case("quarantine_owner", "an owner quarantine covers every version so far", "a whole owner quarantined", L, T0 + 20,
         lambda v, led: [None for _ in [0] if find(v, G)["versions"][0]["state"] == "quarantined" or (_ for _ in ()).throw(AssertionError("owner"))])

    L = Log(OWN)
    claim(L)
    case("lapse_open", "an unpublished claim holds for LAPSE_CLAIM", "before the lapse the name is taken", L, T0 + LAPSE - 1,
         lambda v, led: [None for _ in [0] if not v["released"] or (_ for _ in ()).throw(AssertionError("released"))])
    L2 = Log(OWN)
    claim(L2)
    L2.add("owner", bylogin("bob"), T0 + LAPSE + 10, owner="acme", key=K2, want=None)
    bind(L2, T0 + LAPSE + 11, bykey("k2"), pub=bykey("k2"), name=G, want=None)
    keyop(L2, T0 + LAPSE + 12, bykey("k1"), "add", K3, want="no_right")
    case("lapse_restart", "a lapsed claim is released and a new owner entry restarts the chain", "a claim with no publish lapses and a new claim starts clean", L2, T0 + LAPSE + 20,
         lambda v, led: [None for _ in [0] if v["tag"] == tag("bob") and led.lapsed[0]["tag"] == tag("ann") or (_ for _ in ()).throw(AssertionError("restart"))])
    L3 = Log(OWN)
    base(L3)
    L3.add("owner", bylogin("bob"), T0 + LAPSE + 10, owner="acme", key=K2, want="name_taken")
    case("lapse_never_published", "a chain with a publish never lapses", "a published name is never handed out again", L3, T0 + LAPSE + 20)

    L = Log(OWN)
    L.add("owner", OPERATOR, T0, owner="acme", want=None)
    keyop(L, T0 + 1, bylogin("ann"), "add", K1, want="no_right")
    keyop(L, T0 + 2, OPERATOR, "add", K1, want=None, sealed=(2, 0))
    keyop(L, T0 + 3 + ADD, OPERATOR, "add", K2, want="no_right")
    bind(L, T0 + 4 + ADD, bykey("k1"), want=None)
    case("reserved_owner", "an operator reservation has no tag, the operator adds the first key with a wait", "a reserved owner is released to a key after DELAY_ADD", L, T0 + 3 * ADD)

    L = Log(OWN)
    L.add("owner", bylogin("ann"), T0, owner="acme", want="no_right")
    L.add("owner", bykey("k1"), T0 + 1, owner="acme", key=K1, want="no_right")
    L.add("owner", OPERATOR, T0 + 2, owner="acme", key=K1, want="no_right")
    L.add("owner", OPERATOR, T0 + 3, owner="acme", want=None)
    L.add("owner", OPERATOR, T0 + 4, owner="acme", want="name_taken")
    case("owner_forms", "which by may open an owner chain", "who may claim", L, T0 + 10)

    L = Log(OWN)
    base(L)
    L.add("recheck", OPERATOR, T0 + 5, name=G, version="1.0.0", manifest=MAN, result="match", job=kid("job")[:32], builder="b1", want="later")
    L.add("policy", OPERATOR, T0 + 6, name=G, op="hold", want="later")
    L.add("cancel", bykey("k1"), T0 + 8, owner="acme", of="unhold", target=H(b"x"), want="later")
    L.add("label", bykey("k1"), T0 + 9, name=G, version="1.0.0", label="impersonation", op="set", reason="x", ref=REF, want="later")
    L.add("release", RELEASE, T0 + 10, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want="bad_target", skip=True)
    case("later_kinds", "kinds with no effect yet give later and still chain", "kinds that have no effect in this release", L, T0 + 20)

    L = Log(OWN)
    claim(L)
    keep = L.prev
    L.add("bind", bykey("k1"), T0 + 1, name=G, op="add", publisher=bykey("k1"), want="bad_link", prev=H(b"wrong"))
    L.prev = keep
    L.add("bind", bykey("k1"), T0 + 2, name=G, op="add", publisher=bykey("k1"), want=None, evidence=H(b"same"))
    L.add("bind", bykey("k1"), T0 + 3, name=G, op="remove", publisher=bykey("k1"), want="replayed", evidence=H(b"same"))
    case("chain_link", "prev must be the head, evidence is used once", "a broken link and a repeated statement", L, T0 + 10)

    L = Log(OWN)
    base(L)
    f = keyop(L, T0 + 10, bykey("k1"), "add", K2, want=None)
    bind(L, T0 + 10 + 2 * ADD, bykey("k2"), pub=bykey("k2"), want="no_right")
    case("never_sealed", "a wait with no covering seal never counts", "a delayed entry with no seal does not mature", L, T0 + 10 + 5 * ADD)

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 10, bykey("k1"), "add", K2, want=None, sealed=(15, 0))
    bind(L, T0 + ADD + 20, bykey("k2"), pub=bykey("k2"), want="no_right")
    bind(L, T0 + ADD + 21, bykey("k2"), pub=bykey("k2"), want=None)
    case("late_seal", "a seal counts only for entries logged after it", "validity looks only at seals below the entry", L, T0 + ADD + 200)

    L = Log(OWN)
    claim(L)
    keyop(L, T0 + 1, bykey("k1"), "add", K2, want=None)
    bind(L, T0 + 50, bykey("k1"), want=None)
    L.open()
    L.add("bind", bykey("k1"), T0 + 100, name=G, op="remove", publisher=bykey("k1"), want=None, carried=T0 + 55)
    keyop(L, T0 + 101, bylogin("ann"), "revoke", K1, want=None, carried=T0 + 60)
    L.add("bind", bykey("k1"), T0 + 102, name=G, op="remove", publisher=bykey("k1"), want="no_right", carried=T0 + 70)
    case("carried_stop", "a carried stop is judged in index order at its carried time, inside an opening", "a stop carried at 55 is judged before the revoke carried at 60 and one carried at 70 finds the key ended", L, T0 + 200)

    P = Log("product/rtly")
    P.add("release", RELEASE, T0, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want=None)
    P.add("release", RELEASE, T0 + 1, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want="bad_version")
    P.add("release", RELEASE, T0 + 2, product="rtly", version="0.9.0", commit="a" * 40, checksums=SUM("0.9.0"), want="bad_version")
    P.add("release", RELEASE, T0 + 3, product="rtly", version="3.0.0", commit="a" * 40, checksums=SUM("3.0.0"), want="bad_version")
    P.add("release", RELEASE, T0 + 4, product="rtly", version="1.1.0-rc.1", commit="b" * 40, checksums=SUM("1.1.0-rc.1"), want=None)
    P.add("release", RELEASE, T0 + 4, product="rtly", version="1.1.0-rc.2", commit="b" * 40, checksums=SUM("1.1.0-rc.2"), want=None)
    P.add("release", RELEASE, T0 + 4, product="rtly", version="1.1.0-rc.10", commit="b" * 40, checksums=SUM("1.1.0-rc.10"), want=None)
    P.add("release", RELEASE, T0 + 4, product="rtly", version="1.1.0-rc.9", commit="b" * 40, checksums=SUM("1.1.0-rc.9"), want="bad_version")
    P.add("release", RELEASE, T0 + 5, product="rtly", version="1.1.0", commit="b" * 40, checksums=SUM("1.1.0"), want=None)
    P.add("release", RELEASE, T0 + 6, product="rtly", version="2.0.0", commit="c" * 40, checksums=SUM("2.0.0"), want=None)
    P.add("release", OPERATOR, T0 + 7, product="rtly", version="2.1.0", commit="c" * 40, checksums=SUM("2.1.0"), want="no_right")
    P.add("advisory", OPERATOR, T0 + 8, product="rtly", versions=["1.0.0"], ref=REF, want=None)
    P.add("advisory", OPERATOR, T0 + 9, product="rtly", versions=["8.0.0"], ref=REF, want="bad_target")
    P.add("release", "release:" + kid("old"), T0 + 10, product="rtly", version="2.1.0", commit="c" * 40, checksums=SUM("2.1.0"), want="no_right")
    case("product_release", "a release is above all earlier ones and at most one major up", "release order on a product chain", P, T0 + 20)

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 20, bylogin("ann"), "add", K2, want=None)
    bind(L, T0 + 21, bykey("k2"), pub="ci:github:4401122/812345678:.github/workflows/release.yml@refs/tags/v*", want=None, sealed=(2, 0))
    pub_(L, T0 + 22 + ADD, "ci:github:4401122/812345678:.github/workflows/release.yml@refs/tags/v*", "1.1.0", want=None)
    keyop(L, T0 + 23 + ADD, bylogin("ann"), "recover", K3, want=None, sealed=(2, 0))
    pub_(L, T0 + 24 + ADD, "ci:github:4401122/812345678:.github/workflows/release.yml@refs/tags/v*", "1.2.0", want=None)
    pub_(L, T0 + 30 + 2 * ADD, "ci:github:4401122/812345678:.github/workflows/release.yml@refs/tags/v*", "1.3.0", want="no_right")
    case("recover_bindings", "a key recover also ends every binding added by a key it ends", "a binding of an ended key goes with it when the recovery acts", L, T0 + 40 + 2 * ADD,
         lambda v, led: [None for _ in [0] if find(v, G)["publishers"] == [] or (_ for _ in ()).throw(AssertionError("bindings"))])

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 3, bylogin("ann"), "add", K2, want=None)
    bind(L, T0 + 10, bykey("k2"), pub=bykey("k2"), want=None, sealed=(3, 0))
    keyop(L, T0 + 11, bykey("k2"), "add", K4, want=None, sealed=(2, 0))
    L.add("policy", bykey("k1"), T0 + 20, name=G, op="recover", value="key", want=None)
    case("strict_wait", "a wait asked by a login-origin key fails when the owner is strict as it acts", "strict set during a wait stops what a login-origin key asked", L, T0 + 11 + ADD + 100,
         lambda v, led: [None for _ in [0] if sorted(k["id"] for k in v["keys"]) == sorted([K1, K2]) or (_ for _ in ()).throw(AssertionError("strict wait keys"))])

    L = Log(OWN)
    base(L)
    keyop(L, T0 + 3, bykey("k1"), "add", K2, want=None)
    keyop(L, T0 + 4, bylogin("ann"), "recover", K3, want=None, sealed=(2, 0))
    keyop(L, T0 + 5, bykey("k1"), "add", K3, want="no_op")
    keyop(L, T0 + 6, bykey("k1"), "add", K4, want=None, sealed=(2, 0))
    keyop(L, T0 + 7, bylogin("ann"), "recover", K4, want="no_op")
    case("recover_vs_add", "a key add of a key that has a waiting recover is no_op, and so is the reverse", "one key id has one wait at a time", L, T0 + 20)

    L = Log(OWN)
    base(L)
    bad1, bad2 = H(b"bad one"), H(b"bad two")
    q = L.add("quarantine", OPERATOR, T0 + 5, name=G, version="1.0.0", reason="malware", ref=REF, blocks=[bad1], want=None)
    L.add("quarantine", OPERATOR, T0 + 6, name=G, version="1.0.0", reason="malware", ref=REF, blocks=[bad1], want="no_op")
    L.add("quarantine", OPERATOR, T0 + 7, name=G, version="1.0.0", reason="malware", ref=REF, blocks=[bad2], want=None)
    L.add("publish", bykey("k1"), T0 + 8, name=G, version="1.1.0", manifest=MAN, want="blocked", files=[bad2], skip=True)
    L.add("cancel", OPERATOR, T0 + 9, owner="acme", of="quarantine", target=H(cj(q["entry"])), want=None)
    pub_(L, T0 + 10, bykey("k1"), "1.1.0", want=None, files=[bad1])
    L.add("publish", bykey("k1"), T0 + 11, name=G, version="1.2.0", manifest=MAN, want="blocked", files=[bad2], skip=True)
    case("quarantine_merge", "a second quarantine of a quarantined version adds its blocks, and one cancel lifts only its own", "blocks of a second quarantine are kept", L, T0 + 20,
         lambda v, led: [None for _ in [0] if [x["state"] for x in find(v, G)["versions"]][0] == "quarantined" or (_ for _ in ()).throw(AssertionError("merge"))])

    P = Log("product/rtly")
    P.add("release", RELEASE, T0, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want=None)
    P.add("release", RELEASE, T0 + 1, product="rtly", version="2.0.0", commit="a" * 40, checksums=SUM("2.0.0"), want=None)
    P.add("advisory", OPERATOR, T0 + 2, product="rtly", versions=["1.0.0", "2.0.0"], ref=REF, want=None)
    P.add("release", RELEASE, T0 + 3, product="rtly", version="99.0.0", commit="b" * 40, checksums=SUM("99.0.0"), want=None)
    P.add("release", RELEASE, T0 + 4, product="rtly", version="1.5.0", commit="b" * 40, checksums=SUM("1.5.0"), want="bad_version")
    case("release_all_advised", "a product with every release advised has no major limit", "the release after an all-advised product is not limited like the first", P, T0 + 20)

    L = Log(OWN)
    claim(L)
    L.add("order", "hub", T0 + 1, op="freeze", reason="x", ref=REF, since=0, want="bad_target", prev=None, skip=True)
    L.add("seal", "hub", T0 + 2, size=1, at=T0, heads=MAN, want="bad_target", prev=None, skip=True)
    L.add("bind", bykey("k1"), T0 + 3, name="zed/geo", op="add", publisher=bykey("k1"), want="bad_target", prev=H(b"foreign head"), skip=True)
    L.add("release", RELEASE, T0 + 4, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want="bad_target", prev=H(b"foreign head"), skip=True)
    L.add("key", bykey("k1"), T0 + 5, owner="zed", op="add", key=K2, want="bad_target", prev=H(b"foreign head"), skip=True)
    bind(L, T0 + 6, bykey("k1"), want=None)
    case("other_chain", "an entry of another chain, an order and a seal are not chain entries", "facts that belong to no part of this chain change nothing and keep the head", L, T0 + 10)

    L = Log(OWN)
    claim(L)
    L.add("owner", bylogin("bob"), T0 + LAPSE - 1, owner="acme", key=K2, want="name_taken")
    L.add("owner", bylogin("bob"), T0 + LAPSE, owner="acme", key=K2, want=None)
    case("lapse_boundary", "a claim lapses at LAPSE_CLAIM to the second", "one second before and on the second", L, T0 + LAPSE + 5,
         lambda v, led: [None for _ in [0] if v["tag"] == tag("bob") and led.lapsed == [{"tag": tag("ann"), "at": T0 + LAPSE}] or (_ for _ in ()).throw(AssertionError("lapse"))])

    L = Log(OWN, roles=[("operator", kid("operator"), 0, 115), ("release", kid("release"), 0, 0)])
    L.add("owner", OPERATOR, T0, owner="acme", want=None)
    keyop(L, T0 + 1, OPERATOR, "add", K1, want=None, sealed=(2, 0))
    bind(L, T0 + 1 + ADD + 5, bykey("k1"), want="no_right")
    case("operator_void", "an operator add is void when the operator range ended before it matured", "a key added by an operator whose range ended never acts", L, T0 + 2 * ADD)

    L = Log(OWN, roles=[("operator", kid("operator"), 0, 130), ("release", kid("release"), 0, 0)])
    L.add("owner", OPERATOR, T0, owner="acme", want=None)
    keyop(L, T0 + 1, OPERATOR, "add", K1, want=None, sealed=(2, 0))
    bind(L, T0 + 1 + ADD + 5, bykey("k1"), want=None)
    pub_(L, T0 + 1 + ADD + 6, bykey("k1"), "1.0.0", want=None)
    case("operator_rotation", "an operator add acts when its operator held the role at the add and at the first entry at or after the wait", "a key added by an operator survives a rotation of the operator key", L, T0 + 2 * ADD)

    P = Log("product/rtly")
    P.add("release", RELEASE, T0, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want=None)
    P.add("release", RELEASE, T0 + 1, product="rtly", version="1.1.0", commit="a" * 40, checksums=SUM("1.0.0"), want="bad_version")
    P.add("advisory", OPERATOR, T0 + 2, product="rtly", hashes=[H(b"unknown")], ref=REF, want="bad_target")
    P.add("advisory", OPERATOR, T0 + 3, product="rtly", hashes=[SUM("1.0.0")], ref=REF, want=None)
    P.add("release", RELEASE, T0 + 4, product="rtly", version="1.2.0", commit="a" * 40, checksums=SUM("1.0.0"), want="bad_version")
    P.add("release", RELEASE, T0 + 5, product="rtly", version="1.2.0", commit="a" * 40, checksums=SUM("1.2.0"), want=None)
    case("release_hash", "a release may not re-name the checksums of an earlier release or of an advisory", "advisories name hashes as well as versions", P, T0 + 10)

    P = Log("product/rtly")
    P.add("release", RELEASE, T0, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want=None)
    P.add("release", RELEASE, T0 + 1, product="rtly", version="2.0.0", commit="a" * 40, checksums=SUM("2.0.0"), want=None)
    P.add("release", RELEASE, T0 + 2, product="rtly", version="1.1.0", commit="a" * 40, checksums=SUM("1.1.0"), want="bad_version")
    P.add("advisory", OPERATOR, T0 + 3, product="rtly", versions=["2.0.0"], ref=REF, want=None)
    P.add("release", RELEASE, T0 + 4, product="rtly", version="1.1.0", commit="a" * 40, checksums=SUM("1.1.0"), want=None)
    P.add("release", RELEASE, T0 + 5, product="rtly", version="3.0.0", commit="a" * 40, checksums=SUM("3.0.0"), want="bad_version")
    case("release_advised", "an advised release is not counted when a release is ordered", "a release that was advised no longer blocks the honest ones", P, T0 + 10)

    P = Log("product/rtly", roles=[("release", kid("release"), 0, 0), ("job", kid("job"), 0, 0)])
    P.add("release", RELEASE, T0, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want=None)
    P.add("recheck", "job:" + kid("job"), T0 + 1, product="rtly", version="1.0.0", manifest=SUM("1.0.0"), result="match", job=kid("job")[:32], builder="b1", want=None)
    P.add("recheck", OPERATOR, T0 + 2, product="rtly", version="1.0.0", manifest=SUM("1.0.0"), result="match", job=kid("job")[:32], builder="b1", want="no_right")
    P.add("recheck", "job:" + kid("job"), T0 + 4, product="rtly", version="1.0.0", manifest=H(b"other sums"), result="match", job=kid("job")[:32], builder="b1", want="bad_target")
    P.add("recheck", "job:" + kid("job"), T0 + 5, product="rtly", version="9.9.9", manifest=SUM("9.9.9"), result="match", job=kid("job")[:32], builder="b1", want="bad_target")
    P.add("recheck", "job:" + kid("other"), T0 + 3, product="rtly", version="1.0.0", manifest=SUM("1.0.0"), result="match", job=kid("job")[:32], builder="b1", want="no_right")
    case("product_recheck", "a product chain holds rechecks of a job key and they change no view", "only a job key with the role logs a recheck on a product chain", P, T0 + 10)

    P = Log("product/rtly", roles=[("release", kid("release"), 0, 115)])
    P.add("release", RELEASE, T0, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want=None)
    P.add("release", RELEASE, T0 + 1, product="rtly", version="1.1.0", commit="a" * 40, checksums=SUM("1.1.0"), want=None)
    P.add("release", RELEASE, T0 + 2, product="rtly", version="1.2.0", commit="a" * 40, checksums=SUM("1.2.0"), want="no_right")
    case("role_window", "a role holds for an index range", "a release key replaced at index 150", P, T0 + 20)


NAMES = []


def admit(owner, who, state, now):
    live, reserved_list, released = state
    sk = skeleton(owner)
    if who["form"] == "operator":
        return "name_taken" if owner in live else None
    if owner in reserved_list or sk in {skeleton(r) for r in reserved_list}:
        return "name_taken"
    if owner in live or sk in {skeleton(x) for x in live}:
        return "name_taken"
    if owner in released:
        at, tg, gh = released[owner]
        if who["tag"] == tg:
            return "no_right"
        if now < at + RECLAIM and who["login"].lower() != gh.lower():
            return "no_right"
    return None


def reserved_names():
    text = (HERE.parent.parent / "spec" / "reserved.txt").read_text()
    names = text.split("\n")
    if names.pop() != "":
        fail("reserved.txt does not end in a line feed")
    if names != sorted(names) or len(set(names)) != len(names):
        fail("reserved.txt is not sorted and unique")
    if len({skeleton(n) for n in names}) != len(names):
        fail("reserved.txt holds two names with one skeleton")
    for n in names:
        ok = 1 <= len(n) <= 39 and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in n)
        ok = ok and not n.startswith("-") and not n.endswith("-") and "--" not in n
        if not ok:
            fail("reserved.txt holds an invalid name: " + n)
    return set(names)


def build_names():
    state = ({"acme", "big-corp", "num1"}, reserved_names(), {"oldco": (T0, tag("old"), "oldco")})
    rows = [
        ("free", "newco", "newco", "new", T0, None),
        ("live", "acme", "acme", "new", T0, None),
        ("skeleton hyphen", "bigcorp", "bigcorp", "new", T0, None),
        ("skeleton hyphen moved", "b-igcorp", "x", "new", T0, None),
        ("skeleton zero", "acme0", "acme0", "new", T0, None),
        ("skeleton zero swap", "num1", "num1", "new", T0, None),
        ("skeleton one for l", "numl", "numl", "new", T0, None),
        ("skeleton rn", "bigcorp", "x", "new", T0, None),
        ("skeleton vv", "vvhat", "vvhat", "new", T0, None),
        ("reserved", "core", "core", "new", T0, None),
        ("reserved skeleton", "c0re", "c0re", "new", T0, None),
        ("released other login in wait", "oldco", "other", "new", T0 + RECLAIM - 1, None),
        ("released same login in wait", "oldco", "oldco", "new", T0 + 5, None),
        ("released other login after wait", "oldco", "other", "new", T0 + RECLAIM, None),
        ("released barred tag", "oldco", "oldco", "old", T0 + RECLAIM + 1, None),
        ("released barred tag in wait", "oldco", "oldco", "old", T0 + 5, None),
        ("released same login other case", "oldco", "OldCo", "new", T0 + 5, None),
        ("operator reserves a reserved name", "core", "-", "operator", T0, None),
        ("operator reserves a live name", "acme", "-", "operator", T0, None),
        ("operator reserves a skeleton twin", "c0re", "-", "operator", T0, None),
    ]
    out = []
    for label, owner, gh, tg, now, _ in rows:
        who = {"login": gh, "tag": tag(tg), "form": "operator" if tg == "operator" else "login"}
        res = admit(owner, who, state, now)
        out.append((label, owner, gh, tg, now, res or "ok"))
    return out


def build_fold():
    O = Log(OWN, start=100, step=20)
    claim(O)
    bind(O, T0 + 1, bykey("k1"), want=None)
    pub_(O, T0 + 2, bykey("k1"), "1.0.0", want=None)
    pub_(O, T0 + 3, bykey("k2"), "1.1.0", want="no_right")
    P = Log("product/rtly", start=110, step=20)
    P.add("release", RELEASE, T0, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want=None)
    P.add("release", RELEASE, T0 + 1, product="rtly", version="1.0.0", commit="a" * 40, checksums=SUM("1.0.0"), want="bad_version")
    asof = T0 + 100
    chains, views, found = {}, {}, {}
    for L in (O, P):
        led, got = L.reduce(asof)
        for f, code in zip(L.facts, got):
            if f["want"] != code:
                fail("fold: " + L.chain + " at " + str(f["index"]) + " gave " + repr(code))
        chains[L.chain] = [{"counts": f["counts"], "entry": f["entry"], "files": f["files"], "index": f["index"], "seal": f["seal"]} for f in L.facts]
        views[L.chain] = led.view(asof)
        found[L.chain] = led.findings
    last = max(f["index"] for L in (O, P) for f in L.facts)
    fold = {"chains": chains, "format": 1, "index": last, "root": H(b"root of the roundtrip fold")}
    emit("fold/roundtrip.fold", cj(fold).decode() + "\n")
    emit("fold/roundtrip.want", json.dumps({"asof": asof, "findings": found, "views": views}, sort_keys=True, indent=1) + "\n")


def main():
    build_fold()
    tsv("constants.tsv", "the Constants table of spec/ledger.md, the rows that ledger owns. Durations are whole seconds", ["name", "value"], [(k, v) for k, v in C.items()])
    build_cases()
    names = build_names()
    tsv("names.tsv", "spec/ledger.md, section Hub: Hub.Check on an owner entry. state is live acme, big-corp, num1. reserved is spec/reserved.txt. released oldco with the tag of old and the login oldco, lapsed at 1797811200. tag is the label of a login, hashed as in derive.py", ["row", "owner", "github_login", "tag", "now", "result"], names)
    tsv("skeleton.tsv", "spec/ledger.md, section Hub: the skeleton of an owner name, as manifest.Skeleton gives it", ["owner", "skeleton"], [(n, skeleton(n)) for n in ["acme", "big-corp", "bigcorp", "b-igcorp", "num1", "numl", "acme0", "acmeo", "vvhat", "what", "c0re", "core", "rnail", "mail", "il1", "lll", "a1b", "a-b", "x-0-1"]])
    findings = [
        ("no_right", "claim_publish", "the publish by key k2"), ("no_op", "key_add_wait", "the second add of k2"),
        ("name_taken", "claim_publish", "the second owner entry"), ("version_exists", "claim_publish", "the second publish of 1.0.0"),
        ("blocked", "quarantine", "the publish with a blocked file"), ("bad_target", "claim_publish", "a name of another owner"),
        ("bad_link", "chain_link", "the wrong prev"), ("replayed", "chain_link", "the repeated evidence"),
        ("later", "later_kinds", "a recheck"), ("bad_version", "product_release", "a release not above the highest"),
    ]
    tsv("findings.tsv", "spec/ledger.md, section Findings: one case and entry for each code", ["code", "case", "entry"], findings)
    seen = set()
    for name, rules, title in CASES:
        pass
    tsv("cases.tsv", "spec/ledger.md, section Vectors: each replay case, the rule it holds and what it shows", ["case", "rule", "shows"], [(n, r, t) for n, r, t in CASES])
    for code, cs, _ in findings:
        text = OUT["replay/" + cs + ".want"].decode()
        if '"code": "' + code + '"' not in text:
            fail("finding " + code + " not shown in " + cs)
    allcodes = {f[0] for f in findings}
    for path, data in list(OUT.items()):
        if path.endswith(".want"):
            for line in data.decode().splitlines():
                if '"code": "' in line:
                    code = line.split('"code": "')[1].split('"')[0]
                    if code not in allcodes:
                        fail("code outside the list: " + code)
    if FAILS:
        for f in FAILS:
            print("FAIL", f)
        sys.exit(1)
    bad = 0
    for path, data in sorted(OUT.items()):
        target = HERE / path
        if WRITE:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        elif not target.exists() or target.read_bytes() != data:
            print("differs", path)
            bad += 1
    if not WRITE:
        for p in HERE.rglob("*"):
            if p.is_file() and p.name != "derive.py":
                rel = p.relative_to(HERE).as_posix()
                if rel not in OUT and rel != "constants.tsv":
                    print("extra", rel)
                    bad += 1
    if bad:
        sys.exit(1)
    print("ok", len(OUT), "files")


main()
