package claims_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/rattlery/core/claims"
)

type golden struct {
	Files map[string]string `json:"files"`
	Name  string            `json:"name"`
	Code  json.RawMessage   `json:"code"`
}

func TestBuildRulesRiseWithTheReading(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/buildcode/readings.json")
	if err != nil {
		t.Fatal(err)
	}

	var stored struct {
		Readings []golden `json:"readings"`
		Rules    int      `json:"rules"`
	}

	err = json.Unmarshal(raw, &stored)
	if err != nil {
		t.Fatal(err)
	}

	if stored.Rules != claims.BuildRules {
		t.Fatalf("the readings are for rules %d, BuildRules is %d", stored.Rules, claims.BuildRules)
	}

	for _, reading := range stored.Readings {
		got, err := json.Marshal(claims.BuildCode(files(t, reading.Files)))
		if err != nil {
			t.Fatal(err)
		}

		var want bytes.Buffer

		err = json.Compact(&want, reading.Code)
		if err != nil {
			t.Fatal(err)
		}

		var plain bytes.Buffer

		json.HTMLEscape(&plain, want.Bytes())

		if !bytes.Equal(got, plain.Bytes()) {
			t.Errorf("%s: new reading, raise claims.BuildRules:\n%s", reading.Name, got)
		}
	}
}
