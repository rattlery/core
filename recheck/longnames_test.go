package recheck_test

import (
	"encoding/json"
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
