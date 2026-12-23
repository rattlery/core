package recheck_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/recheck"
)

func TestLongNamesAreClaimedAndProved(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("é", recheck.MaxName)
	statuses := []recheck.Status{
		{Name: long + "a", Status: admitted, Says: "", Scope: "", Covers: "", Statement: ""},
		{Name: long + "b", Status: holeStatus, Says: "", Scope: "", Covers: "", Statement: ""},
	}
	report := `{"antt":"1","declarations":[{"name":"` + statuses[0].Name +
		`","status":"admitted"},{"name":"` + statuses[1].Name + `","status":"admitted"}],` +
		`"modules":[{"name":"` + long + `","verdict":"rejected"}]}`

	raw, err := claims.Convert([]byte(report), "sha256:ab")
	if err != nil {
		t.Fatal(err)
	}

	var got claims.Claims

	err = json.Unmarshal(raw, &got)
	if err != nil {
		t.Fatal(err)
	}

	first, second := got.Properties[0].Name, got.Properties[1].Name
	if first == second || len(first) > recheck.MaxName ||
		len(got.UnprovedModules[0]) > recheck.MaxName {
		t.Fatalf("names %q, %q, module %q", first, second, got.UnprovedModules[0])
	}

	props, shared, err := recheck.Judge(got.Properties, statuses)
	if err != nil || len(shared) != 0 || !props[0].Proved || props[1].Proved {
		t.Errorf("props %v, shared %v, err %v", props, shared, err)
	}
}

func TestAShortNameNeverStandsInForACutOne(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("a", recheck.MaxName+1)
	declared := func(name, status string) recheck.Status {
		return recheck.Status{
			Name: name, Status: status, Says: "", Scope: "", Covers: "", Statement: "",
		}
	}
	hole, planted := declared(long, holeStatus), declared(claims.Name(long), admitted)
	claimed := []claims.Property{{
		Name: planted.Name, Status: provedStatus, Says: "", Scope: "", Covers: "", Statement: "",
	}}

	for _, statuses := range [][]recheck.Status{{hole, planted}, {planted, hole}} {
		props, _, err := recheck.Judge(claimed, statuses)
		if !errors.Is(err, recheck.ErrDuplicate) || len(props) != 0 {
			t.Errorf("props %v, err %v", props, err)
		}
	}
}
