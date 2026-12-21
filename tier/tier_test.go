package tier_test

import (
	"errors"
	"testing"

	"github.com/rattlery/core/tier"
)

func TestOf(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct { //nolint:varnamelen // a short test name
		want  tier.Name
		facts tier.Facts
	}{
		{tier.Signed, tier.Facts{Kind: tier.KindLogin, Rechecked: false, Disputed: false}},
		{tier.CIBuilt, tier.Facts{Kind: tier.KindCI, Rechecked: false, Disputed: false}},
		{tier.Imported, tier.Facts{Kind: tier.KindImport, Rechecked: false, Disputed: false}},
		{tier.Rechecked, tier.Facts{Kind: tier.KindLogin, Rechecked: true, Disputed: false}},
		{tier.Rechecked, tier.Facts{Kind: tier.KindCI, Rechecked: true, Disputed: false}},
		{tier.Rechecked, tier.Facts{Kind: tier.KindImport, Rechecked: true, Disputed: false}},
		{tier.CIBuilt, tier.Facts{Kind: tier.KindCI, Rechecked: true, Disputed: true}},
		{tier.Signed, tier.Facts{Kind: tier.KindLogin, Rechecked: true, Disputed: true}},
		{tier.Imported, tier.Facts{Kind: tier.KindImport, Rechecked: true, Disputed: true}},
		{tier.CIBuilt, tier.Facts{Kind: tier.KindCI, Rechecked: false, Disputed: true}},
	} {
		got, err := tier.Of(tc.facts)
		if err != nil || got != tc.want {
			t.Errorf("%+v: %q, %v", tc.facts, got, err)
		}
	}
}

func TestOfRefusesAnUnknownKind(t *testing.T) {
	t.Parallel()

	for _, kind := range []tier.Kind{"", "key", "CI"} {
		got, err := tier.Of(tier.Facts{Kind: kind, Rechecked: true, Disputed: false})
		if !errors.Is(err, tier.ErrKind) || got != "" {
			t.Errorf("%q: %q, %v", kind, got, err)
		}
	}
}

func TestOrder(t *testing.T) {
	t.Parallel()

	order := []tier.Name{tier.Imported, tier.Signed, tier.CIBuilt, tier.Rechecked, tier.Pinned}

	for i, low := range order {
		for j, high := range order {
			if high.Meets(low) != (j >= i) {
				t.Errorf("%s meets %s: %v", high, low, high.Meets(low))
			}
		}
	}

	if tier.Name("proved").Meets(tier.Imported) || tier.Pinned.Meets("proved") {
		t.Error("an unknown name meets or is met")
	}

	name, ok := tier.Parse("ci-built") //nolint:varnamelen // a short test name
	if !ok || name != tier.CIBuilt {
		t.Errorf("parse: %q, %v", name, ok)
	}

	_, ok = tier.Parse("proved")
	if ok {
		t.Error("parse accepted proved")
	}
}
