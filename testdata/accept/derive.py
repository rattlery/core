"""Checks and writes the accept vectors of testdata/accept from the rule of spec/accept.md.

python -I derive.py          check every file against an independent evaluation
python -I derive.py --write  write cases.tsv, frames.tsv, the exchange and the lock files first
"""

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE.parent
MAX_CHECK_LINE = 512
MAX_MANIFEST = 65536
MAX_TEXT = 200
MAX_TREE_PACKAGES = 2048
CANON_MAX_NUMBER = 9007199254740991

HARD = ["held", "quarantined", "revoked"]
SOFT = ["advisory", "disputed", "impersonation", "pending", "stale", "yanked"]
LABELS = sorted(HARD + SOFT)
EVIDENCE = ["ci", "key", "none"]
KINDS = ["any", "ci", "key", "none"]
TIERS = ["signed", "re-checked"]
MANIFEST_CODES = [
    "MANIFEST_SIZE", "NOT_CANONICAL", "NOT_OBJECT", "FORMAT", "UNKNOWN_FIELD", "MISSING_FIELD",
    "CACHE_KEY", "DEPS", "DESCRIPTION", "FILES", "LICENSE", "NAME", "TOOLCHAIN", "VERSION",
]
TOP_FIELDS = ["cache_key", "deps", "description", "files", "format", "license", "name", "toolchain", "version"]
MINIMAL = "manifest/valid/minimal.json"


def line(evidence="key", rechecked=False, labels=(), lowest="signed", publisher="any", refuse=()):
    doc = {
        "evidence": evidence, "format": 1, "labels": list(labels), "lowest": lowest,
        "publisher": publisher, "rechecked": rechecked, "refuse": list(refuse),
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


def evaluate(code1, evidence, rechecked, labels, lowest, publisher, refuse):
    """Rules 1 to 9 of the spec, written again from the table. code1 is the manifest code or empty."""
    if code1:
        return "reject " + code1
    for label, code in (("quarantined", "QUARANTINED"), ("revoked", "REVOKED"), ("held", "HELD")):
        if label in labels:
            return "reject " + code
    if evidence == "none":
        return "reject UNSIGNED"
    if publisher == "none" or (publisher != "any" and publisher != evidence):
        return "reject PUBLISHER_KIND"
    tier = "re-checked" if rechecked and "disputed" not in labels else "signed"
    if TIERS.index(tier) < TIERS.index(lowest):
        return "reject TIER_TOO_LOW"
    hit = sorted(set(labels) & set(refuse))
    if hit:
        return "reject " + hit[0].upper()
    soft = sorted(set(labels) & set(SOFT))
    out = "accept " + tier + " " + evidence
    return out + (" warn " + ",".join(soft) if soft else "")


def read_tsv(name):
    text = (HERE / name).read_bytes().decode() if (HERE / name).exists() else (DATA / name).read_bytes().decode()
    assert text.endswith("\n"), name
    lines = text[:-1].split("\n")
    assert lines[0].startswith("# source: ") and lines[1].startswith("# columns: "), name
    return [row.split("\t") for row in lines[2:]]


def refuse_rows():
    return read_tsv("manifest/refuse.tsv")


def first_per_code():
    chosen = {}
    for name, code, also, _ in refuse_rows():
        if code not in chosen and also == "-":
            chosen[code] = name
    return chosen


def case_list():
    mini = MINIMAL
    bad = "manifest/refuse/format-0.json"
    rows = []

    def add(cid, manifest, facts, want, rule, also, note):
        rows.append((cid, manifest, facts, want, rule, also, note))

    add("accept-key", mini, line(), "accept signed key", "9", "-", "the default policy takes key evidence")
    add("accept-ci", mini, line(evidence="ci"), "accept signed ci", "9", "-", "the default policy takes ci evidence")
    add("accept-rechecked", mini, line(rechecked=True, lowest="re-checked"), "accept re-checked key", "9", "-", "a logged re-check meets the lowest tier re-checked")
    add("accept-rechecked-ci", mini, line(evidence="ci", rechecked=True, lowest="re-checked"), "accept re-checked ci", "9", "-", "the tier does not depend on the evidence kind")
    add("accept-rechecked-lowest-signed", mini, line(rechecked=True), "accept re-checked key", "9", "-", "the result names the tier reached, not the lowest")
    add("accept-publisher-key", mini, line(publisher="key"), "accept signed key", "9", "-", "kind key takes key evidence")
    add("accept-publisher-ci", mini, line(evidence="ci", publisher="ci"), "accept signed ci", "9", "-", "kind ci takes ci evidence")
    add("accept-warn-one", mini, line(labels=["yanked"]), "accept signed key warn yanked", "9", "-", "a soft label the policy does not refuse is a warning")
    add("accept-warn-all-soft", mini, line(labels=SOFT), "accept signed key warn " + ",".join(SOFT), "9", "-", "every soft label, bytewise")
    add("accept-warn-other-refused", mini, line(labels=["yanked"], refuse=["stale"]), "accept signed key warn yanked", "9", "-", "a refused label that is not set refuses nothing")
    add("accept-disputed-rechecked", mini, line(rechecked=True, labels=["disputed"]), "accept signed key warn disputed", "9", "-", "a disputed version is never re-checked")
    add("accept-size-at-cap", "manifest/valid/size-at-cap.json", line(), "accept signed key", "9", "-", "a manifest of exactly MAX_MANIFEST bytes")
    add("accept-deps-at-cap", "manifest/valid/deps-at-cap.json", line(), "accept signed key", "9", "-", "MAX_DEPS dependencies")
    add("accept-longest-fields", "manifest/valid/longest-fields.json", line(), "accept signed key", "9", "-", "owner, name and description at their caps")

    chosen = first_per_code()
    for code in MANIFEST_CODES:
        add("manifest-" + code.lower().replace("_", "-"), "manifest/refuse/" + chosen[code] + ".json", line(), "reject " + code, "1", "-", "the first single-fault refuse vector of manifest.md for this code")
    add("manifest-empty-input", "canon/refuse/empty.json", line(), "reject NOT_CANONICAL", "1", "-", "no bytes: canon EMPTY")
    add("manifest-size-over-cap", "manifest/refuse/size-over-cap.json", line(), "reject MANIFEST_SIZE", "1", "-", "MAX_MANIFEST plus one byte")
    add("manifest-size-over-and-syntax", "manifest/refuse/size-over-and-syntax.json", line(), "reject MANIFEST_SIZE", "1", "-", "size is judged before syntax")

    add("hard-quarantined", mini, line(labels=["quarantined"]), "reject QUARANTINED", "2", "-", "")
    add("hard-revoked", mini, line(labels=["revoked"]), "reject REVOKED", "3", "-", "")
    add("hard-held", mini, line(labels=["held"]), "reject HELD", "4", "-", "")
    add("unsigned", mini, line(evidence="none"), "reject UNSIGNED", "5", "-", "")
    add("publisher-none", mini, line(publisher="none"), "reject PUBLISHER_KIND", "6", "-", "kind none refuses every package")
    add("publisher-key-ci", mini, line(evidence="ci", publisher="key"), "reject PUBLISHER_KIND", "6", "-", "kind key refuses ci evidence")
    add("publisher-ci-key", mini, line(publisher="ci"), "reject PUBLISHER_KIND", "6", "-", "kind ci refuses key evidence")
    add("tier-low", mini, line(lowest="re-checked"), "reject TIER_TOO_LOW", "7", "-", "signed is below re-checked")
    add("tier-low-disputed", mini, line(rechecked=True, labels=["disputed"], lowest="re-checked"), "reject TIER_TOO_LOW", "7", "-", "re-checked and disputed counts as signed")
    for label in SOFT:
        add("refuse-" + label, mini, line(labels=[label], refuse=[label]), "reject " + label.upper(), "8", "-", "a refused soft label")
    add("refuse-first-bytewise", mini, line(labels=["stale", "yanked"], refuse=["stale", "yanked"]), "reject STALE", "8", "-", "two refused labels: the first in bytewise order")
    add("refuse-only-listed", mini, line(labels=["advisory", "yanked"], refuse=["yanked"]), "reject YANKED", "8", "-", "a label that is set and not refused does not decide")
    add("refuse-all-soft", mini, line(labels=SOFT, refuse=SOFT), "reject ADVISORY", "8", "-", "all six set and refused")

    add("order-1-over-2", bad, line(labels=["quarantined"]), "reject FORMAT", "1", "2", "a bad manifest is judged before a hard label")
    add("order-2-over-3", mini, line(labels=["quarantined", "revoked"]), "reject QUARANTINED", "2", "3", "")
    add("order-3-over-4", mini, line(labels=["held", "revoked"]), "reject REVOKED", "3", "4", "held comes first bytewise and is still second in the rules")
    add("order-4-over-5", mini, line(evidence="none", labels=["held"]), "reject HELD", "4", "5", "")
    add("order-5-over-6", mini, line(evidence="none", publisher="none"), "reject UNSIGNED", "5", "6", "")
    add("order-6-over-7", mini, line(evidence="ci", lowest="re-checked", publisher="key"), "reject PUBLISHER_KIND", "6", "7", "")
    add("order-7-over-8", mini, line(rechecked=True, labels=["disputed"], lowest="re-checked", refuse=["disputed"]), "reject TIER_TOO_LOW", "7", "8", "the tier test comes before the label test")
    add("order-hard-over-refused", mini, line(labels=["quarantined", "yanked"], refuse=["yanked"]), "reject QUARANTINED", "2", "8", "a hard label beats a refused soft label")
    add("order-all-rules", bad, line(evidence="none", labels=LABELS, lowest="re-checked", publisher="none", refuse=SOFT), "reject FORMAT", "1", "2,3,4,5,6,7,8", "every rule applies: rule 1 decides")
    add("order-all-but-1", mini, line(evidence="none", labels=LABELS, lowest="re-checked", publisher="none", refuse=SOFT), "reject QUARANTINED", "2", "3,4,5,6,7,8", "every rule but 1 applies, and this is the longest legal input line")

    errors = [
        ("error-evidence-unknown", line().replace('"key"', '"sig"'), "evidence outside its list"),
        ("error-evidence-capital", line().replace('"key"', '"Key"'), "evidence is case-sensitive"),
        ("error-labels-unsorted", line().replace('"labels":[]', '"labels":["yanked","stale"]'), "labels out of bytewise order"),
        ("error-labels-repeated", line().replace('"labels":[]', '"labels":["stale","stale"]'), "a label twice"),
        ("error-labels-unknown", line().replace('"labels":[]', '"labels":["sticky"]'), "a label outside the nine"),
        ("error-labels-not-array", line().replace('"labels":[]', '"labels":"stale"'), "labels is not an array"),
        ("error-refuse-hard", line().replace('"refuse":[]', '"refuse":["revoked"]'), "a hard label cannot be in the refuse list"),
        ("error-refuse-unsorted", line().replace('"refuse":[]', '"refuse":["yanked","stale"]'), "refuse out of bytewise order"),
        ("error-refuse-repeated", line().replace('"refuse":[]', '"refuse":["stale","stale"]'), "a label twice"),
        ("error-lowest-unknown", line().replace('"signed"', '"unsigned"'), "lowest outside its list"),
        ("error-lowest-capital", line().replace('"signed"', '"Signed"'), "lowest is case-sensitive"),
        ("error-publisher-unknown", line().replace('"any"', '"all"'), "publisher outside its list"),
        ("error-rechecked-string", line().replace('"rechecked":false', '"rechecked":"false"'), "rechecked is not a boolean"),
        ("error-format-2", line().replace('"format":1', '"format":2'), "format is not 1"),
        ("error-format-string", line().replace('"format":1', '"format":"1"'), "format is not a number"),
        ("error-extra-field", line()[:-1] + ',"zone":1}', "a field beyond the seven"),
        ("error-missing-field", line().replace(',"rechecked":false', ""), "a field of the seven missing"),
        ("error-space", line().replace('"evidence":', '"evidence": '), "not canonical: a space"),
        ("error-key-order", '{"format":1,' + line()[1:].replace('"format":1,', ""), "not canonical: keys out of order"),
        ("error-not-object", "[]", "not an object"),
        ("error-empty-line", "", "an empty line"),
        ("error-line-over-cap", "x" * (MAX_CHECK_LINE + 1), "one byte over MAX_CHECK_LINE"),
    ]
    for cid, text, note in errors:
        add(cid, mini, text, "error", "-", "-", note)
    return rows


def hash_of(label):
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


def pin(name, version, pub="key:77b2"):
    return "pkg " + name + " " + version + " " + hash_of("manifest-" + name + "-" + version) + " " + pub


DEFAULT = "policy signed any -"
FORMAT = "rattlery.dev/lock/v1"


def lock_text(lines, final=True):
    return "\n".join(lines) + ("\n" if final else "")


def generated_locks():
    names = ["acme/p%04d" % i for i in range(MAX_TREE_PACKAGES + 1)]
    return {
        "valid/pins-at-cap.lock": lock_text([FORMAT, DEFAULT] + [pin(n, "1.0.0", "ci:x") for n in names[:MAX_TREE_PACKAGES]]),
        "refuse/pins-over-cap.lock": lock_text([FORMAT, DEFAULT] + [pin(n, "1.0.0", "ci:x") for n in names]),
    }


def small_locks():
    f = {}
    one = pin("acme/algebra", "2.1.0")
    f["valid/empty.lock"] = lock_text([FORMAT, DEFAULT])
    f["valid/one.lock"] = lock_text([FORMAT, DEFAULT, one])
    f["valid/two-versions.lock"] = lock_text([FORMAT, DEFAULT, pin("acme/algebra", "1.9.0"), pin("acme/algebra", "1.10.0"), pin("acme/algebra", "2.0.0-rc.1"), pin("acme/algebra", "2.0.0")])
    f["valid/name-order.lock"] = lock_text([FORMAT, DEFAULT, pin("acme-b/x", "1.0.0"), pin("acme/x", "1.0.0"), pin("acme/y", "0.0.1")])
    f["valid/strict-policy.lock"] = lock_text([FORMAT, "policy re-checked key advisory,yanked", one])
    f["valid/none-policy.lock"] = lock_text([FORMAT, "policy signed none -", one])
    f["valid/publisher-at-cap.lock"] = lock_text([FORMAT, DEFAULT, pin("acme/algebra", "2.1.0", "k" * MAX_TEXT)])
    f["refuse/empty-file.lock"] = ""
    f["refuse/no-final-lf.lock"] = lock_text([FORMAT, DEFAULT, one], final=False)
    f["refuse/format-only.lock"] = lock_text([FORMAT])
    f["refuse/wrong-format.lock"] = lock_text(["rattlery.dev/lock/v2", DEFAULT])
    f["refuse/crlf.lock"] = FORMAT + "\r\n" + DEFAULT + "\r\n"
    f["refuse/bad-policy.lock"] = lock_text([FORMAT, "policy signed any yanked,advisory"])
    f["refuse/policy-trailing-space.lock"] = lock_text([FORMAT, DEFAULT + " "])
    f["refuse/unknown-keyword.lock"] = lock_text([FORMAT, DEFAULT, one.replace("pkg", "dep", 1)])
    f["refuse/missing-publisher.lock"] = lock_text([FORMAT, DEFAULT, one.rsplit(" ", 1)[0]])
    f["refuse/extra-field.lock"] = lock_text([FORMAT, DEFAULT, one + " extra"])
    f["refuse/double-space.lock"] = lock_text([FORMAT, DEFAULT, one.replace(" ", "  ", 1)])
    f["refuse/tab.lock"] = lock_text([FORMAT, DEFAULT, one.replace(" ", "\t", 1)])
    f["refuse/blank-line.lock"] = lock_text([FORMAT, DEFAULT, "", one])
    f["refuse/trailing-blank-line.lock"] = lock_text([FORMAT, DEFAULT, one, ""])
    f["refuse/name-capital.lock"] = lock_text([FORMAT, DEFAULT, pin("Acme/algebra", "2.1.0")])
    f["refuse/name-no-slash.lock"] = lock_text([FORMAT, DEFAULT, pin("acme", "2.1.0")])
    f["refuse/version-leading-zero.lock"] = lock_text([FORMAT, DEFAULT, pin("acme/algebra", "2.01.0")])
    f["refuse/version-build.lock"] = lock_text([FORMAT, DEFAULT, pin("acme/algebra", "2.1.0+b")])
    digest = hash_of("manifest-acme/algebra-2.1.0")
    f["refuse/hash-upper.lock"] = lock_text([FORMAT, DEFAULT, one.replace(digest, "sha256:" + digest[7:].upper())])
    f["refuse/hash-short.lock"] = lock_text([FORMAT, DEFAULT, one.replace(digest, "sha256:abcd")])
    f["refuse/publisher-over-cap.lock"] = lock_text([FORMAT, DEFAULT, pin("acme/algebra", "2.1.0", "k" * (MAX_TEXT + 1))])
    f["refuse/publisher-non-ascii.lock"] = lock_text([FORMAT, DEFAULT, pin("acme/algebra", "2.1.0", "k\xe9")])
    f["refuse/names-unsorted.lock"] = lock_text([FORMAT, DEFAULT, pin("acme/y", "1.0.0"), pin("acme/x", "1.0.0")])
    f["refuse/name-order-hyphen.lock"] = lock_text([FORMAT, DEFAULT, pin("acme/x", "1.0.0"), pin("acme-b/x", "1.0.0")])
    f["refuse/versions-unsorted.lock"] = lock_text([FORMAT, DEFAULT, pin("acme/algebra", "1.10.0"), pin("acme/algebra", "1.9.0")])
    f["refuse/prerelease-after-release.lock"] = lock_text([FORMAT, DEFAULT, pin("acme/algebra", "2.0.0"), pin("acme/algebra", "2.0.0-rc.1")])
    f["refuse/pin-repeated.lock"] = lock_text([FORMAT, DEFAULT, one, one])
    f["refuse/pin-repeated-other-publisher.lock"] = lock_text([FORMAT, DEFAULT, one, one.replace("key:77b2", "ci:x")])
    return f


LOCK_FAULT_LINE = {
    "empty-file": 1, "no-final-lf": 3, "format-only": 2, "wrong-format": 1, "crlf": 1, "bad-policy": 2,
    "policy-trailing-space": 2, "unknown-keyword": 3, "missing-publisher": 3, "extra-field": 3, "double-space": 3,
    "tab": 3, "blank-line": 3, "trailing-blank-line": 4, "name-capital": 3, "name-no-slash": 3,
    "version-leading-zero": 3, "version-build": 3, "hash-upper": 3, "hash-short": 3, "publisher-over-cap": 3,
    "publisher-non-ascii": 3, "names-unsorted": 4, "name-order-hyphen": 4, "versions-unsorted": 4,
    "prerelease-after-release": 4, "pin-repeated": 4, "pin-repeated-other-publisher": 4, "pins-over-cap": MAX_TREE_PACKAGES + 3,
}
LOCK_NOTES = {
    "empty-file": "no bytes: the format line is missing", "no-final-lf": "the last line has no line feed",
    "format-only": "the policy line is missing", "wrong-format": "another format number",
    "crlf": "a carriage return", "bad-policy": "ParsePolicy refuses the line",
    "policy-trailing-space": "a space at the end of the policy line", "unknown-keyword": "a line that does not start with pkg",
    "missing-publisher": "four fields", "extra-field": "six fields", "double-space": "two spaces between fields",
    "tab": "a tab between fields", "blank-line": "an empty line", "trailing-blank-line": "an empty line at the end",
    "name-capital": "ParseName refuses it", "name-no-slash": "ParseName refuses it",
    "version-leading-zero": "the version rule of manifest.md", "version-build": "build metadata is not allowed",
    "hash-upper": "the hash form of manifest.md", "hash-short": "fewer than 64 digits",
    "publisher-over-cap": "MAX_TEXT plus one byte", "publisher-non-ascii": "not printable ASCII",
    "names-unsorted": "names must ascend", "name-order-hyphen": "ascending by the whole name text, slash included",
    "versions-unsorted": "1.10.0 is above 1.9.0 by number", "prerelease-after-release": "a pre-release is below its release",
    "pin-repeated": "one name and version twice", "pin-repeated-other-publisher": "the same pair with another publisher",
    "pins-over-cap": "MAX_TREE_PACKAGES plus one pins: the fault is the first pin over",
}
LOCK_VALID_NOTES = {
    "empty": "no pins", "one": "one pin", "two-versions": "one name at four versions: numbers, then a pre-release below its release",
    "name-order": "acme-b/x sorts before acme/x", "strict-policy": "a policy line that is not the default",
    "none-policy": "the policy that a merge of key and ci gives", "publisher-at-cap": "a publisher of MAX_TEXT bytes",
    "pins-at-cap": "MAX_TREE_PACKAGES pins",
}


def merged_kind(a, b):
    if "none" in (a, b):
        return "none"
    if a == "any":
        return b
    if b == "any":
        return a
    return a if a == b else "none"


def merge_rows():
    rows = []
    for a in KINDS:
        for b in KINDS:
            rows.append(("policy signed %s -" % a, "policy signed %s -" % b, "policy signed %s -" % merged_kind(a, b), "publisher kinds %s and %s" % (a, b)))
    for a in TIERS:
        for b in TIERS:
            top = a if TIERS.index(a) >= TIERS.index(b) else b
            rows.append(("policy %s any -" % a, "policy %s any -" % b, "policy %s any -" % top, "tiers %s and %s: the higher" % (a, b)))
    rows.append(("policy signed any advisory,stale", "policy signed any stale,yanked", "policy signed any advisory,stale,yanked", "two refuse lists that overlap"))
    rows.append(("policy signed any -", "policy signed any yanked", "policy signed any yanked", "a list and no list"))
    rows.append(("policy signed any impersonation,pending", "policy signed any advisory,disputed", "policy signed any advisory,disputed,impersonation,pending", "lists that do not overlap, in bytewise order"))
    rows.append(("policy re-checked key yanked", "policy signed ci stale", "policy re-checked none stale,yanked", "every part stricter at once"))
    return rows


POLICY_OK = [
    ("policy signed any -", "the default"),
    ("policy re-checked key advisory,yanked", "every part set"),
    ("policy signed none -", "the kind none can be written"),
    ("policy signed ci stale", "one label"),
    ("policy re-checked any advisory,disputed,impersonation,pending,stale,yanked", "all six soft labels"),
]
POLICY_ERR = [
    ("policy signed any", "the labels field is missing"),
    ("policy  signed any -", "two spaces"),
    ("policy signed any - ", "a space at the end"),
    ("policy signed any -\n", "a line feed is no part of the line"),
    ("policy signed any - extra", "a fifth field"),
    ("Policy signed any -", "the keyword is lower case"),
    ("policy Signed any -", "the tier is lower case"),
    ("policy rechecked any -", "the tier is re-checked, with a hyphen"),
    ("policy signed all -", "no such kind"),
    ("policy signed any yanked,advisory", "labels out of bytewise order"),
    ("policy signed any yanked,yanked", "a label twice"),
    ("policy signed any revoked", "a hard label cannot be refused"),
    ("policy signed any held", "a hard label cannot be refused"),
    ("policy signed any YANKED", "labels are lower case"),
    ("policy signed any sticky", "no such label"),
    ("policy signed any yanked,", "an empty label"),
    ("policy signed any ,", "empty labels"),
    ("policy signed any -,yanked", "a hyphen is the whole field"),
    ("policy signed any yanked advisory", "labels are joined by commas"),
    ("", "an empty line"),
]


def stdin_of(facts_line, manifest):
    return facts_line.encode() + b"\n" + str(len(manifest)).encode() + b"\n" + manifest


def frame_rows():
    f = line().encode()
    mini = (DATA / MINIMAL).read_bytes()
    rows = []

    def add(cid, data, want, note):
        rows.append((cid, data.hex(), want, note))

    add("frame-empty-object", stdin_of(line(), b"{}"), "reject MISSING_FIELD", "a two-byte manifest")
    add("frame-minimal", stdin_of(line(), mini), "accept signed key", "a whole manifest")
    add("frame-zero-length", stdin_of(line(), b""), "reject NOT_CANONICAL", "length 0 and nothing after it")
    add("frame-size-over-cap", stdin_of(line(), b" " * (MAX_MANIFEST + 1)), "reject MANIFEST_SIZE", "MAX_MANIFEST plus one bytes")
    add("frame-empty-stdin", b"", "error", "no bytes")
    add("frame-facts-only", f + b"\n", "error", "no length line")
    add("frame-no-lf-after-facts", f + b"2\n{}", "error", "the facts line runs into the length")
    add("frame-empty-facts-line", b"\n2\n{}", "error", "an empty facts line")
    add("frame-crlf-facts", f + b"\r\n2\n{}", "error", "a carriage return")
    add("frame-crlf-length", f + b"\n2\r\n{}", "error", "a carriage return")
    add("frame-no-lf-after-length", f + b"\n2", "error", "the length line has no line feed")
    add("frame-no-length-digits", f + b"\n\n{}", "error", "an empty length line")
    add("frame-length-leading-zero", f + b"\n02\n{}", "error", "a leading zero")
    add("frame-length-zero-zero", f + b"\n00\n", "error", "a leading zero on zero")
    add("frame-length-plus", f + b"\n+2\n{}", "error", "a sign")
    add("frame-length-space", f + b"\n 2\n{}", "error", "a space")
    add("frame-length-hex", f + b"\n0x2\n{}", "error", "not decimal")
    add("frame-length-unit", f + b"\n2b\n{}", "error", "a letter")
    add("frame-length-over-max-number", f + b"\n9007199254740992\n{}", "error", "above canon.MaxNumber")
    add("frame-length-17-digits", f + b"\n10000000000000000\n{}", "error", "17 digits")
    add("frame-length-short", f + b"\n3\n{}", "error", "one byte fewer than stated")
    add("frame-length-long", f + b"\n1\n{}", "error", "one byte more than stated")
    add("frame-trailing-lf", f + b"\n2\n{}\n", "error", "a line feed after the manifest")
    add("frame-trailing-byte", f + b"\n2\n{}x", "error", "nothing may follow the manifest")
    add("frame-facts-over-cap", b"x" * (MAX_CHECK_LINE + 1) + b"\n2\n{}", "error", "the facts line is over MAX_CHECK_LINE")
    add("frame-facts-as-manifest", stdin_of(line(), f), "reject UNKNOWN_FIELD", "the facts bytes sent as a manifest: canonical, an object, format 1, then a field format 1 does not have")
    return rows


def write_tsv(path, source, columns, rows):
    text = "# source: " + source + "\n# columns: " + columns + "\n" + "\n".join("\t".join(r) for r in rows) + "\n"
    path.write_bytes(text.encode())


def write_all():
    write_tsv(HERE / "cases.tsv",
              "written by hand from the rule table of spec/accept.md, each want worked out from the table; manifest files are vectors of testdata/manifest and testdata/canon, and derive.py evaluates every row again from its own copy of the table",
              "id, manifest file under testdata, the input line (facts and policy) exactly as sent, the one line of output or error, the rule that decides or -, the later rules that also apply or -, note",
              case_list())
    write_tsv(HERE / "frames.tsv",
              "written by hand from the byte layout of spec/accept.md; derive.py builds each standard input from the facts line, the decimal length and the manifest bytes",
              "id, the whole standard input in hex, the one line of output or error, note", frame_rows())
    write_tsv(HERE / "policy.tsv",
              "written by hand from the policy line grammar of spec/accept.md; derive.py parses each line again",
              "the line with a line feed written as backslash n, ok when ParsePolicy takes it and String gives the same line back or error, note",
              [(t, "ok", n) for t, n in POLICY_OK] + [(t.replace("\n", "\\n"), "error", n) for t, n in POLICY_ERR])
    write_tsv(HERE / "merge.tsv",
              "worked out by hand from the merge table of spec/accept.md: the higher tier, the stricter kind, the union of the lists; derive.py computes each row again in both orders",
              "policy line a, policy line b, the policy line Merge gives, note", merge_rows())
    mini = (DATA / MINIMAL).read_bytes()
    (HERE / "stdin.bin").write_bytes(stdin_of(line(labels=["stale", "yanked"]), mini))
    (HERE / "stdout.txt").write_bytes(b"accept signed key warn stale,yanked\n")
    locks = small_locks()
    locks.update(generated_locks())
    rows = []
    for rel in sorted(locks):
        path = HERE / "lock" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(locks[rel].encode("utf-8"))
        kind, name = rel.split("/")
        stem = name[:-5]
        if kind == "valid":
            rows.append((rel, "ok", "-", LOCK_VALID_NOTES[stem]))
        else:
            rows.append((rel, "refuse", str(LOCK_FAULT_LINE[stem]), LOCK_NOTES[stem]))
    write_tsv(HERE / "lock.tsv",
              "written by hand from the lock grammar of spec/accept.md; derive.py writes the two files at the pin cap and reads every file again with its own parser",
              "file under lock/, ok or refuse, the 1-based line of the first fault or -, note", rows)


def manifest_code(path):
    parts = Path(path).parts
    if parts[:2] == ("manifest", "refuse"):
        for name, code, _, _ in refuse_rows():
            if name == Path(path).stem:
                return code
        raise SystemExit("no refuse row for " + path)
    if path == "canon/refuse/empty.json":
        return "NOT_CANONICAL"
    return ""


def parse_facts(text):
    if len(text.encode()) > MAX_CHECK_LINE:
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    if json.dumps(doc, sort_keys=True, separators=(",", ":")) != text:
        return None
    keys = ["evidence", "format", "labels", "lowest", "publisher", "rechecked", "refuse"]
    if not isinstance(doc, dict) or sorted(doc) != keys:
        return None
    if type(doc["format"]) is not int or doc["format"] != 1 or type(doc["rechecked"]) is not bool:
        return None
    if doc["evidence"] not in EVIDENCE or doc["lowest"] not in TIERS or doc["publisher"] not in KINDS:
        return None
    labels, refuse = doc["labels"], doc["refuse"]
    if not isinstance(labels, list) or not isinstance(refuse, list):
        return None
    if any(l not in LABELS for l in labels) or labels != sorted(set(labels)):
        return None
    if any(l not in SOFT for l in refuse) or refuse != sorted(set(refuse)):
        return None
    return doc


def tiny_manifest_code(data, path=""):
    if len(data) > MAX_MANIFEST:
        return "MANIFEST_SIZE"
    if path:
        return manifest_code(path)
    if data == (DATA / MINIMAL).read_bytes():
        return ""
    try:
        doc = json.loads(data)
    except ValueError:
        return "NOT_CANONICAL"
    if json.dumps(doc, sort_keys=True, separators=(",", ":")).encode() != data:
        return "NOT_CANONICAL"
    if not isinstance(doc, dict):
        return "NOT_OBJECT"
    if "format" not in doc:
        return "MISSING_FIELD"
    if type(doc["format"]) is not int or doc["format"] != 1:
        return "FORMAT"
    if any(k not in TOP_FIELDS for k in doc):
        return "UNKNOWN_FIELD"
    raise SystemExit("manifest not covered by derive.py")


def run(facts_text, data, path=""):
    doc = parse_facts(facts_text)
    if doc is None:
        return "error"
    code = tiny_manifest_code(data, path)
    return evaluate(code, doc["evidence"], doc["rechecked"], doc["labels"], doc["lowest"], doc["publisher"], doc["refuse"])


def frame_result(data):
    first, sep, rest = data.partition(b"\n")
    if not sep or len(first) > MAX_CHECK_LINE:
        return "error"
    second, sep, body = rest.partition(b"\n")
    if not sep or not re.fullmatch(rb"0|[1-9][0-9]*", second) or len(second) > 16 or int(second) > CANON_MAX_NUMBER:
        return "error"
    if int(second) != len(body):
        return "error"
    try:
        text = first.decode()
    except UnicodeDecodeError:
        return "error"
    return run(text, body)


def check_cases():
    rows = read_tsv("accept/cases.tsv")
    for cid, manifest, facts, want, rule, also, note in rows:
        doc = parse_facts(facts)
        if doc is None:
            got = "error"
        else:
            data = (DATA / manifest).read_bytes()
            code = "MANIFEST_SIZE" if len(data) > MAX_MANIFEST else manifest_code(manifest)
            got = evaluate(code, doc["evidence"], doc["rechecked"], doc["labels"], doc["lowest"], doc["publisher"], doc["refuse"])
        assert got == want, (cid, got, want)
    longest = [r for r in rows if r[0] == "order-all-but-1"][0]
    assert max(len(r[2]) for r in rows if r[3] != "error") == len(longest[2]) < MAX_CHECK_LINE
    print("cases", len(rows), "longest legal line", len(longest[2]))


def check_frames():
    for cid, hexed, want, note in read_tsv("accept/frames.tsv"):
        got = frame_result(bytes.fromhex(hexed))
        assert got == want, (cid, got, want)
    print("frames ok")


def parse_policy(text):
    parts = text.split(" ")
    if len(parts) != 4 or parts[0] != "policy" or parts[1] not in TIERS or parts[2] not in KINDS:
        return None
    labels = [] if parts[3] == "-" else parts[3].split(",")
    if any(l not in SOFT for l in labels) or labels != sorted(set(labels)) or parts[3] == "":
        return None
    return parts[1], parts[2], labels


def fmt_policy(p):
    return "policy %s %s %s" % (p[0], p[1], ",".join(p[2]) or "-")


def merge_policy(a, b):
    tier = a[0] if TIERS.index(a[0]) >= TIERS.index(b[0]) else b[0]
    return tier, merged_kind(a[1], b[1]), sorted(set(a[2]) | set(b[2]))


def check_policy_and_merge():
    for text, want, _ in read_tsv("accept/policy.tsv"):
        text = text.replace("\\n", "\n")
        p = parse_policy(text)
        assert (p is not None) == (want == "ok"), text
        if p:
            assert fmt_policy(p) == text, text
    for a, b, want, _ in read_tsv("accept/merge.tsv"):
        pa, pb = parse_policy(a), parse_policy(b)
        assert fmt_policy(merge_policy(pa, pb)) == want, (a, b)
        assert fmt_policy(merge_policy(pb, pa)) == want, (b, a)
    print("policy and merge ok")


NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*/[a-z][a-z0-9]*(-[a-z0-9]+)*$")
NUM = r"(0|[1-9][0-9]*)"
VERSION = re.compile("^" + NUM + r"\." + NUM + r"\." + NUM + r"(-[0-9a-z]+(\.[0-9a-z]+)*)?$")


def version_key(v):
    core, _, pre = v.partition("-")
    nums = tuple(int(x) for x in core.split("."))
    if not pre:
        return nums, (1,)
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return nums, (0, parts)


def lock_fault(data):
    if not data:
        return 1
    lines = data.split(b"\n")
    ends = data.endswith(b"\n")
    body = lines[:-1] if ends else lines
    for n, raw in enumerate(body, 1):
        if b"\r" in raw:
            return n
    if not ends:
        return len(lines)
    text = [b.decode("utf-8", "replace") for b in body]
    if text[0] != "rattlery.dev/lock/v1":
        return 1
    if len(text) < 2 or parse_policy(text[1]) is None:
        return 2
    prev = None
    for n, t in enumerate(text[2:], 3):
        if n - 2 > MAX_TREE_PACKAGES:
            return n
        f = t.split(" ")
        if len(f) != 5 or f[0] != "pkg":
            return n
        name, version, digest, pub = f[1:]
        if not NAME.fullmatch(name) or len(name.split("/")[0]) > 39 or len(name.split("/")[1]) > 64:
            return n
        if not VERSION.fullmatch(version) or len(version) > 64:
            return n
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            return n
        if not pub or len(pub) > MAX_TEXT or not all(0x21 <= ord(c) <= 0x7E for c in pub):
            return n
        key = (name.encode(), version_key(version))
        if prev is not None and not prev < key:
            return n
        prev = key
    return 0


def check_locks():
    rows = read_tsv("accept/lock.tsv")
    for rel, kind, fault, _ in rows:
        got = lock_fault((HERE / "lock" / rel).read_bytes())
        assert got == (0 if kind == "ok" else int(fault)), (rel, got, fault)
    listed = {r[0] for r in rows}
    on_disk = {str(p.relative_to(HERE / "lock")).replace("\\", "/") for p in (HERE / "lock").rglob("*.lock")}
    assert listed == on_disk, listed ^ on_disk
    print("locks ok", len(rows))


def check_exchange():
    data = (HERE / "stdin.bin").read_bytes()
    assert frame_result(data).encode() + b"\n" == (HERE / "stdout.txt").read_bytes()
    print("exchange ok")


def check_generated():
    for rel, text in {**generated_locks(), **small_locks()}.items():
        assert (HERE / "lock" / rel).read_bytes() == text.encode("utf-8"), rel
    print("lock files match their generator")


if __name__ == "__main__":
    if "--write" in sys.argv:
        write_all()
    check_cases()
    check_frames()
    check_policy_and_merge()
    check_exchange()
    check_generated()
    check_locks()
