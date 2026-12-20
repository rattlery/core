// Package accept decides whether a version may be used.
package accept

import (
	"errors"
	"slices"
	"strings"

	"github.com/rattlery/core/manifest"
)

const (
	maxFactsLine    = 512
	maxManifest     = 65536
	maxCount        = maxManifest + 1
	maxCheckOut     = 256
	maxCheckMS      = 10000
	maxPinPublisher = 320
	maxLockPins     = 2048
	maxLock         = 2097152
	plainWords      = 3
	warnWords       = 5
)

//nolint:errname // the alias is the contract
type Code = manifest.Code

type Tier string

const (
	Signed    Tier = "signed"
	Rechecked Tier = "re-checked"
)

const (
	EvidenceNone = "none"
	EvidenceKey  = "key"
	EvidenceCI   = "ci"
)

const (
	KindAny  = "any"
	KindKey  = "key"
	KindCI   = "ci"
	KindNone = "none"
)

const (
	LabelHeld          = "held"
	LabelQuarantined   = "quarantined"
	LabelRevoked       = "revoked"
	LabelAdvisory      = "advisory"
	LabelDisputed      = "disputed"
	LabelImpersonation = "impersonation"
	LabelPending       = "pending"
	LabelStale         = "stale"
	LabelYanked        = "yanked"
)

//nolint:errname // the codes are values of the contract type
const (
	Quarantined   Code = "QUARANTINED"
	Revoked       Code = "REVOKED"
	Held          Code = "HELD"
	Unsigned      Code = "UNSIGNED"
	PublisherKind Code = "PUBLISHER_KIND"
	TierTooLow    Code = "TIER_TOO_LOW"
	Advisory      Code = "ADVISORY"
	Disputed      Code = "DISPUTED"
	Impersonation Code = "IMPERSONATION"
	Pending       Code = "PENDING"
	Stale         Code = "STALE"
	Yanked        Code = "YANKED"
)

//nolint:govet // the field order is the contract
type Facts struct {
	Evidence  string
	Rechecked bool
	Labels    []string
}

//nolint:govet // the field order is the contract
type Result struct {
	Accepted bool
	Tier     Tier
	Evidence string
	Code     Code
	Warnings []string
}

var (
	errInvalid = errors.New("accept: facts or policy not valid")
	errResult  = errors.New("accept: bad result line")
)

func softLabels() []string {
	return []string{
		LabelAdvisory, LabelDisputed, LabelImpersonation, LabelPending, LabelStale, LabelYanked,
	}
}

type hardLabel struct {
	label string
	code  Code
}

func hardLabels() []hardLabel {
	return []hardLabel{
		{label: LabelQuarantined, code: Quarantined},
		{label: LabelRevoked, code: Revoked},
		{label: LabelHeld, code: Held},
	}
}

func allLabels() []string {
	labels := softLabels()

	for _, hard := range hardLabels() {
		labels = append(labels, hard.label)
	}

	return labels
}

func allCodes() []Code {
	return []Code{
		manifest.CodeManifestSize, manifest.CodeNotCanonical, manifest.CodeNotObject,
		manifest.CodeFormat, manifest.CodeUnknownField, manifest.CodeMissingField,
		manifest.CodeCacheKey, manifest.CodeDeps, manifest.CodeDescription, manifest.CodeFiles,
		manifest.CodeLicense, manifest.CodeName, manifest.CodeToolchain, manifest.CodeVersion,
		Quarantined, Revoked, Held, Unsigned, PublisherKind, TierTooLow,
		Advisory, Disputed, Impersonation, Pending, Stale, Yanked,
	}
}

func tierRank(tier Tier) int {
	if tier == Rechecked {
		return 1
	}

	return 0
}

func listOK(list, allowed []string) bool {
	for i, item := range list {
		if !slices.Contains(allowed, item) || i > 0 && list[i-1] >= item {
			return false
		}
	}

	return true
}

func factsOK(facts Facts) bool {
	return slices.Contains([]string{EvidenceNone, EvidenceKey, EvidenceCI}, facts.Evidence) &&
		listOK(facts.Labels, allLabels())
}

func reject(code Code) Result {
	return Result{Accepted: false, Tier: "", Evidence: "", Code: code, Warnings: nil}
}

func Check(data []byte, facts Facts, policy Policy) (Result, error) {
	if !factsOK(facts) || !policyOK(policy) {
		return reject(""), errInvalid
	}

	_, code := manifest.Parse(data)
	if code != "" {
		return reject(code), nil
	}

	for _, hard := range hardLabels() {
		if slices.Contains(facts.Labels, hard.label) {
			return reject(hard.code), nil
		}
	}

	return judge(facts, policy), nil
}

func tierOf(facts Facts) Tier {
	if facts.Rechecked && !slices.Contains(facts.Labels, LabelDisputed) {
		return Rechecked
	}

	return Signed
}

func judge(facts Facts, policy Policy) Result {
	switch {
	case facts.Evidence == EvidenceNone:
		return reject(Unsigned)
	case policy.Publisher == KindNone ||
		policy.Publisher != KindAny && policy.Publisher != facts.Evidence:
		return reject(PublisherKind)
	}

	tier := tierOf(facts)
	if tierRank(tier) < tierRank(policy.Lowest) {
		return reject(TierTooLow)
	}

	var warnings []string

	for _, label := range facts.Labels {
		if !slices.Contains(softLabels(), label) {
			continue
		}

		if slices.Contains(policy.Refuse, label) {
			return reject(Code(strings.ToUpper(label)))
		}

		warnings = append(warnings, label)
	}

	return Result{
		Accepted: true,
		Tier:     tier,
		Evidence: facts.Evidence,
		Code:     "",
		Warnings: warnings,
	}
}

func (r Result) String() string {
	if !r.Accepted {
		return "reject " + string(r.Code)
	}

	line := "accept " + string(r.Tier) + " " + r.Evidence
	if len(r.Warnings) > 0 {
		line += " warn " + strings.Join(r.Warnings, ",")
	}

	return line
}

func ParseResult(line string) (Result, error) {
	words := strings.Split(line, " ")

	switch {
	case len(words) == 2 && words[0] == "reject" && slices.Contains(allCodes(), Code(words[1])):
		return reject(Code(words[1])), nil
	case words[0] == "accept" && len(words) == plainWords:
		return parseAccept(words, nil)
	case words[0] == "accept" && len(words) == warnWords && words[3] == "warn":
		return parseAccept(words, strings.Split(words[4], ","))
	default:
		return reject(""), errResult
	}
}

func parseAccept(words, warnings []string) (Result, error) {
	tier, evidence := Tier(words[1]), words[2]
	validTier := tier == Signed || tier == Rechecked
	validEvidence := evidence == EvidenceKey || evidence == EvidenceCI

	if !validTier || !validEvidence || !listOK(warnings, softLabels()) {
		return reject(""), errResult
	}

	return Result{Accepted: true, Tier: tier, Evidence: evidence, Code: "", Warnings: warnings}, nil
}
