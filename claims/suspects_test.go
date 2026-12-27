package claims_test

import (
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
)

func crateScope(t *testing.T, attrs, source string) string {
	t.Helper()

	bundle, err := claims.Package(files(t, map[string]string{
		aBuild:  featured(attrs),
		aSource: source + featureFunc("plain"),
	}))
	if err != nil {
		t.Fatal(err)
	}

	for _, prop := range bundle.Properties {
		if strings.HasPrefix(prop.Name, "crate") {
			return prop.Scope
		}
	}

	t.Fatalf("no crate claim: %v", bundle.Properties)

	return ""
}

func TestPackageSeesAClauseUnderACfgAttr(t *testing.T) {
	t.Parallel()

	const weak = `crate_features = ["weak"]`

	for _, mark := range []string{"total", "never_panics"} {
		for _, clause := range []string{"total_if { x > 0 }", "panics_only_if { x > 0 }", "spec other { true }"} {
			for attrs, under := range map[string]string{``: "unix", weak: `feature = "weak"`} {
				source := "#![" + mark + "]\n#[cfg_attr(" + under + ", " + clause + ")]\n" + featureFunc(
					"marked",
				)
				if got := crateScope(t, attrs, source); got != unreadCode {
					t.Errorf("%s under %s with %s: got %q", clause, under, mark, got)
				}
			}
		}
	}

	off := "#![total]\n#[cfg_attr(feature = \"weak\", total_if { x > 0 })]\n" + featureFunc(
		"marked",
	)
	if got := crateScope(t, "", off); got != "" {
		t.Errorf("without the feature: got %q", got)
	}
}
