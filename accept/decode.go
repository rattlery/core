package accept

import (
	"slices"
	"strconv"
	"strings"
)

type field struct {
	name string
	kind kind
}

func topFields() []field {
	return []field{
		{"cache_key", kindString},
		{"deps", kindArray},
		{"format", kindNumber},
		{"name", kindString},
		{"proof", kindString},
		{"size", kindNumber},
		{"source", kindString},
		{"tier", kindString},
		{"toolchain", kindString},
		{"version", kindString},
	}
}

func depFields() []field {
	return []field{{"hash", kindString}, {"name", kindString}, {"version", kindString}}
}

func decode(raw []byte) (manifest, Code) {
	var out manifest

	if len(raw) == 0 || len(raw) > maxManifestBytes {
		return out, CodeManifestSize
	}

	res := parse(raw)
	root := res.root

	switch {
	case !res.ok:
		return out, CodeSyntax
	case root.kind != kindObject:
		return out, CodeNotObject
	case res.dup:
		return out, CodeDuplicateKey
	}

	if code := checkShapes(root); code != CodeNone {
		return out, code
	}

	code := fill(&out, root)

	return out, code
}

func checkShapes(root value) Code {
	if code := checkShape(root, topFields()); code != CodeNone {
		return code
	}

	deps := get(root, "deps")

	for _, item := range deps.items {
		if item.kind != kindObject {
			return CodeFieldType
		}
	}

	for _, item := range deps.items {
		if code := checkShape(item, depFields()); code != CodeNone {
			return code
		}
	}

	return CodeNone
}

func checkShape(obj value, fields []field) Code {
	for _, mem := range obj.members {
		if !slices.ContainsFunc(fields, func(f field) bool { return f.name == mem.key }) {
			return CodeUnknownField
		}
	}

	if len(obj.members) < len(fields) {
		return CodeMissingField
	}

	for _, f := range fields {
		if get(obj, f.name).kind != f.kind {
			return CodeFieldType
		}
	}

	return CodeNone
}

func get(obj value, name string) value {
	for _, mem := range obj.members {
		if mem.key == name {
			return mem.val
		}
	}

	return none()
}

func fill(out *manifest, root value) Code {
	out.cacheKey = get(root, "cache_key").raw
	out.name = get(root, "name").raw
	out.proof = get(root, "proof").raw
	out.source = get(root, "source").raw
	out.toolchain = get(root, "toolchain").raw
	out.version = get(root, "version").raw
	out.tier = Tier(get(root, "tier").raw)

	var valid bool

	out.size, valid = parseSize(get(root, "size").raw)

	checks := []struct {
		code Code
		ok   bool
	}{
		{CodeHash, validHash(out.cacheKey)},
	}

	if code := firstFailure(checks); code != CodeNone {
		return code
	}

	if code := fillDeps(out, get(root, "deps")); code != CodeNone {
		return code
	}

	checks = []struct {
		code Code
		ok   bool
	}{
		{CodeFormat, get(root, "format").raw == manifestFormatVersion},
		{CodeName, validName(out.name)},
		{CodeHash, validHash(out.proof)},
		{CodeArtifactSize, valid},
		{CodeHash, validHash(out.source)},
		{CodeTier, out.tier.rank() != 0},
		{CodeHash, validHash(out.toolchain)},
		{CodeVersion, validVersion(out.version)},
	}

	return firstFailure(checks)
}

func firstFailure(checks []struct {
	code Code
	ok   bool
},
) Code {
	for _, c := range checks {
		if !c.ok {
			return c.code
		}
	}

	return CodeNone
}

func fillDeps(out *manifest, deps value) Code {
	if len(deps.items) > maxDeps {
		return CodeDepsLimit
	}

	for _, item := range deps.items {
		item := dep{
			hash:    get(item, "hash").raw,
			name:    get(item, "name").raw,
			version: get(item, "version").raw,
		}

		switch {
		case !validHash(item.hash):
			return CodeHash
		case !validName(item.name):
			return CodeName
		case !validVersion(item.version):
			return CodeVersion
		}

		out.deps = append(out.deps, item)
	}

	for i := 1; i < len(out.deps); i++ {
		if out.deps[i-1].name >= out.deps[i].name {
			return CodeDepsOrder
		}
	}

	return CodeNone
}

func parseSize(text string) (uint64, bool) {
	if text == "" || text[0] == '0' || len(text) > len(strconv.Itoa(maxArtifactBytes)) {
		return 0, false
	}

	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			return 0, false
		}
	}

	n, err := strconv.ParseUint(text, 10, 64)

	return n, err == nil && n <= maxArtifactBytes
}

func validHash(text string) bool {
	if len(text) != hashHexLen {
		return false
	}

	for i := range len(text) {
		if c := text[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

func validName(text string) bool {
	if text == "" || len(text) > maxNameBytes || text[0] < 'a' || text[0] > 'z' {
		return false
	}

	for i := 1; i < len(text); i++ {
		if !validNameByte(text, i) {
			return false
		}
	}

	return true
}

func validNameByte(s string, i int) bool {
	client := s[i]

	if client == '-' {
		return s[i-1] != '-' && i != len(s)-1
	}

	return (client >= 'a' && client <= 'z') || (client >= '0' && client <= '9')
}

func validVersion(s string) bool {
	parts := strings.Split(s, ".")

	return len(parts) == versionParts && slices.IndexFunc(parts, func(part string) bool {
		return !validNumberPart(part)
	}) < 0
}

func validNumberPart(text string) bool {
	if text == "" || len(text) > maxVersionDigits || (len(text) > 1 && text[0] == '0') {
		return false
	}

	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}

	return true
}
