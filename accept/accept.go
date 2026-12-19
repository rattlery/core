package accept

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
)

// Tier is a trust tier, ordered from signed up to pinned.
type Tier string

// The four tiers, lowest first.
const (
	TierSigned    Tier = "signed"
	TierCIBuilt   Tier = "ci-built"
	TierRechecked Tier = "re-checked"
	TierPinned    Tier = "pinned"
)

func (t Tier) rank() int {
	tiers := []Tier{TierSigned, TierCIBuilt, TierRechecked, TierPinned}

	return slices.Index(tiers, t) + 1
}

// Code is a stable reject code.
type Code string

// The reject codes, and the spec limits.
const (
	CodeNone              Code = ""
	CodePolicy            Code = "POLICY"
	CodeManifestSize      Code = "MANIFEST_SIZE"
	CodeSyntax            Code = "SYNTAX"
	CodeNotObject         Code = "NOT_OBJECT"
	CodeDuplicateKey      Code = "DUPLICATE_KEY"
	CodeUnknownField      Code = "UNKNOWN_FIELD"
	CodeMissingField      Code = "MISSING_FIELD"
	CodeFieldType         Code = "FIELD_TYPE"
	CodeFormat            Code = "FORMAT"
	CodeName              Code = "NAME"
	CodeVersion           Code = "VERSION"
	CodeHash              Code = "HASH"
	CodeArtifactSize      Code = "ARTIFACT_SIZE"
	CodeTier              Code = "TIER"
	CodeDepsLimit         Code = "DEPS_LIMIT"
	CodeDepsOrder         Code = "DEPS_ORDER"
	CodeNotCanonical      Code = "NOT_CANONICAL"
	CodeCacheKey          Code = "CACHE_KEY"
	CodeTierTooLow        Code = "TIER_TOO_LOW"
	maxManifestBytes           = 65536
	maxArtifactBytes           = 1 << 32
	versionParts               = 3
	maxDeps                    = 256
	maxNameBytes               = 64
	maxVersionDigits           = 9
	hashHexLen                 = 64
	cacheKeyDomain             = "rattlery-cache-v1\n"
	manifestFormatVersion      = "1"
)

// Result is the verdict: accepted, or one reject code.
type Result struct {
	Code     Code
	Accepted bool
}

type dep struct {
	hash    string
	name    string
	version string
}

type manifest struct {
	cacheKey  string
	name      string
	proof     string
	source    string
	toolchain string
	version   string
	tier      Tier
	deps      []dep
	size      uint64
}

// Accept applies the spec to the manifest bytes under the policy tier.
func Accept(raw []byte, minTier Tier) Result {
	if minTier.rank() == 0 {
		return Result{Accepted: false, Code: CodePolicy}
	}

	mfst, code := decode(raw)
	if code != CodeNone {
		return Result{Accepted: false, Code: code}
	}

	switch {
	case !bytes.Equal(mfst.canonical(), raw):
		code = CodeNotCanonical
	case mfst.cacheKey != mfst.deriveKey():
		code = CodeCacheKey
	case mfst.tier.rank() < minTier.rank():
		code = CodeTierTooLow
	default:
		code = CodeNone
	}

	return Result{Accepted: code == CodeNone, Code: code}
}

func (m *manifest) deriveKey() string {
	const fixedParts, depParts = 6, 7

	parts := make([]string, 0, fixedParts+depParts*len(m.deps))
	parts = append(parts, cacheKeyDomain, "toolchain=", m.toolchain, "\nsource=", m.source, "\n")

	for _, d := range m.deps {
		parts = append(parts, "dep=", d.name, " ", d.version, " ", d.hash, "\n")
	}

	sum := sha256.Sum256([]byte(strings.Join(parts, "")))

	return hex.EncodeToString(sum[:])
}

func (m *manifest) canonical() []byte {
	entries := make([]string, 0, len(m.deps))

	for _, d := range m.deps {
		entries = append(entries,
			`{"hash":"`+d.hash+`","name":"`+d.name+`","version":"`+d.version+`"}`)
	}

	return []byte(`{"cache_key":"` + m.cacheKey + `","deps":[` + strings.Join(entries, ",") +
		`],"format":` + manifestFormatVersion + `,"name":"` + m.name + `","proof":"` + m.proof +
		`","size":` + strconv.FormatUint(m.size, 10) + `,"source":"` + m.source +
		`","tier":"` + string(m.tier) + `","toolchain":"` + m.toolchain +
		`","version":"` + m.version + `"}`)
}
