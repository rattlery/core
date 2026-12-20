package accept

import (
	"errors"
	"slices"
	"strings"
)

type Policy struct {
	Lowest    Tier
	Publisher string
	Refuse    []string
}

var errPolicy = errors.New("accept: bad policy line")

func policyOK(policy Policy) bool {
	return (policy.Lowest == Signed || policy.Lowest == Rechecked) &&
		slices.Contains([]string{KindAny, KindKey, KindCI, KindNone}, policy.Publisher) &&
		listOK(policy.Refuse, softLabels())
}

func ParsePolicy(line string) (Policy, error) {
	words := strings.Split(line, " ")
	if len(words) != 4 || words[0] != "policy" {
		return Policy{Lowest: "", Publisher: "", Refuse: nil}, errPolicy
	}

	var refuse []string

	if words[3] != "-" {
		refuse = strings.Split(words[3], ",")
	}

	policy := Policy{Lowest: Tier(words[1]), Publisher: words[2], Refuse: refuse}
	if !policyOK(policy) {
		return Policy{Lowest: "", Publisher: "", Refuse: nil}, errPolicy
	}

	return policy, nil
}

func (p Policy) String() string {
	refuse := "-"
	if len(p.Refuse) > 0 {
		refuse = strings.Join(p.Refuse, ",")
	}

	return "policy " + string(p.Lowest) + " " + p.Publisher + " " + refuse
}

func (p Policy) Merge(other Policy) Policy {
	lowest := p.Lowest
	if tierRank(other.Lowest) > tierRank(p.Lowest) {
		lowest = other.Lowest
	}

	refuse := slices.Concat(p.Refuse, other.Refuse)
	slices.Sort(refuse)

	return Policy{
		Lowest:    lowest,
		Publisher: mergeKind(p.Publisher, other.Publisher),
		Refuse:    slices.Compact(refuse),
	}
}

func mergeKind(left, right string) string {
	switch {
	case left == right || right == KindAny:
		return left
	case left == KindAny:
		return right
	}

	return KindNone
}
