package claims

import (
	"slices"
	"strconv"
	"strings"
)

const mostUncovered = 10

// Uncovered says which libraries of the workspace a property with this covers leaves out when that
// is the whole library, or nothing. Bazel reads one BUILD file, so its plans never say.
func (plan *Plan) Uncovered(covers string) string {
	if covers != plan.Library && covers != clip(plan.Library, maxName) {
		return ""
	}

	return plan.uncovered
}

// OwnName is the name a property had before its module was put in front, when the two together are
// too long to be claimed, and otherwise nothing.
func (plan *Plan) OwnName(name string) string { return plan.own[name] }

func uncovered(missing []string) string {
	parts := slices.Sorted(slices.Values(missing))
	if len(parts) == 0 {
		return ""
	}

	if more := len(parts) - mostUncovered; more > 0 {
		parts = append(parts[:mostUncovered], strconv.Itoa(more)+" more")
	}

	last := len(parts) - 1
	if last == 0 {
		return "does not cover " + parts[0]
	}

	return "does not cover " + strings.Join(parts[:last], ", ") + " or " + parts[last]
}
