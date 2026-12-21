package publish_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/rattlery/core/publish"
)

type fields struct {
	Name    string `json:"name"`
	Package string `json:"package"`
	Version string `json:"version"`
	Archive string `json:"archiveSha256"`
	Claims  string `json:"claimsSha256"`
	Form1   string `json:"form1"`
	Form1X  string `json:"form1Hex"`
	Form2   string `json:"form2"`
	Form2X  string `json:"form2Hex"`
}

type hashCase struct {
	Claims string `json:"claims"`
	SHA256 string `json:"sha256"`
}

type vectors struct {
	Cases  []fields   `json:"cases"`
	Refuse []fields   `json:"refuse"`
	Claims []hashCase `json:"claimsHash"`
}

func load(t *testing.T) vectors {
	t.Helper()

	raw, err := os.ReadFile("../testdata/publish/message.json")
	if err != nil {
		t.Fatal(err)
	}

	var out vectors

	err = json.Unmarshal(raw, &out)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

func TestMessages(t *testing.T) {
	t.Parallel()

	for _, vec := range load(t).Cases {
		one, err := publish.LegacyMessage(vec.Package, vec.Version, vec.Archive)
		if err != nil || string(one) != vec.Form1 || hex.EncodeToString(one) != vec.Form1X {
			t.Errorf("%s: form 1 = %q, %v", vec.Name, one, err)
		}

		two, err := publish.ClaimsMessage(vec.Package, vec.Version, vec.Archive, vec.Claims)
		if err != nil || string(two) != vec.Form2 || hex.EncodeToString(two) != vec.Form2X {
			t.Errorf("%s: form 2 = %q, %v", vec.Name, two, err)
		}
	}
}

func TestRefuse(t *testing.T) {
	t.Parallel()

	for _, vec := range load(t).Refuse {
		_, err := publish.ClaimsMessage(vec.Package, vec.Version, vec.Archive, vec.Claims)
		if !errors.Is(err, publish.ErrInvalid) {
			t.Errorf("%s: form 2 err = %v", vec.Name, err)
		}

		_, err = publish.LegacyMessage(vec.Package, vec.Version, vec.Archive)
		if vec.Name != "claims-short" && !errors.Is(err, publish.ErrInvalid) {
			t.Errorf("%s: form 1 err = %v", vec.Name, err)
		}
	}
}

func TestClaimsHash(t *testing.T) {
	t.Parallel()

	for _, vec := range load(t).Claims {
		if got := publish.ClaimsHash([]byte(vec.Claims)); got != vec.SHA256 {
			t.Errorf("ClaimsHash(%q) = %s, want %s", vec.Claims, got, vec.SHA256)
		}
	}
}

func TestFormsDiffer(t *testing.T) {
	t.Parallel()

	for _, vec := range load(t).Cases {
		first, err := publish.ClaimsMessage(vec.Package, vec.Version, vec.Archive, vec.Claims)
		if err != nil {
			t.Fatal(err)
		}

		other, err := publish.ClaimsMessage(
			vec.Package,
			vec.Version,
			vec.Archive,
			publish.ClaimsHash([]byte("x")),
		)
		if err != nil {
			t.Fatal(err)
		}

		if bytes.Equal(first, other) {
			t.Errorf("%s: claims hash not covered", vec.Name)
		}
	}
}
