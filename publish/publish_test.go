package publish_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/publish"
)

type fields struct {
	Name       string `json:"name"`
	Package    string `json:"package"`
	PackageHex string `json:"packageHex"`
	Version    string `json:"version"`
	Archive    string `json:"archiveSha256"`
	Claims     string `json:"claimsSha256"`
	Form1      string `json:"form1"`
	Form1X     string `json:"form1Hex"`
	Form2      string `json:"form2"`
	Form2X     string `json:"form2Hex"`
	Forms      []int  `json:"forms"`
}

type hashCase struct {
	Name        string `json:"name"`
	ClaimsHex   string `json:"claimsHex"`
	SHA256      string `json:"sha256"`
	DiffersFrom string `json:"differsFrom"`
}

type signed struct {
	SeedHex   string `json:"seedHex"`
	PublicHex string `json:"publicKeyHex"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Archive   string `json:"archiveSha256"`
	Claims    string `json:"claimsSha256"`
	Signature string `json:"signatureHex"`
}

type vectors struct {
	Signature signed     `json:"signature"`
	Cases     []fields   `json:"cases"`
	Refuse    []fields   `json:"refuse"`
	Claims    []hashCase `json:"claimsHash"`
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

func unhex(t *testing.T, text string) []byte {
	t.Helper()

	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}

	return raw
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

		if bytes.Count(one, []byte("\n")) != 4 || bytes.Count(two, []byte("\n")) != 5 {
			t.Errorf("%s: line counts are not 4 and 5", vec.Name)
		}
	}
}

func TestRefuse(t *testing.T) {
	t.Parallel()

	for _, vec := range load(t).Refuse {
		pkg := vec.Package
		if vec.PackageHex != "" {
			pkg = string(unhex(t, vec.PackageHex))
		}

		_, err := publish.ClaimsMessage(pkg, vec.Version, vec.Archive, vec.Claims)
		if !errors.Is(err, publish.ErrInvalid) {
			t.Errorf("%s: form 2 err = %v", vec.Name, err)
		}

		if vec.Forms != nil && !slices.Contains(vec.Forms, 1) {
			continue
		}

		_, err = publish.LegacyMessage(pkg, vec.Version, vec.Archive)
		if !errors.Is(err, publish.ErrInvalid) {
			t.Errorf("%s: form 1 err = %v", vec.Name, err)
		}
	}
}

func TestClaimsHash(t *testing.T) {
	t.Parallel()

	byName := map[string]string{}

	for _, vec := range load(t).Claims {
		got := publish.ClaimsHash(unhex(t, vec.ClaimsHex))
		if got != vec.SHA256 {
			t.Errorf("%s: ClaimsHash = %s, want %s", vec.Name, got, vec.SHA256)
		}

		byName[vec.Name] = got
	}

	for _, vec := range load(t).Claims {
		if vec.DiffersFrom != "" && byName[vec.Name] == byName[vec.DiffersFrom] {
			t.Errorf("%s hashes like %s", vec.Name, vec.DiffersFrom)
		}
	}
}

func TestSignature(t *testing.T) {
	t.Parallel()

	vec := load(t).Signature

	signer, err := hybrid.FromSeed(unhex(t, vec.SeedHex))
	if err != nil {
		t.Fatal(err)
	}

	if hex.EncodeToString(signer.Public().Bytes()) != vec.PublicHex {
		t.Fatal("public key differs from the vector")
	}

	sig := unhex(t, vec.Signature)

	two, err := publish.ClaimsMessage(vec.Package, vec.Version, vec.Archive, vec.Claims)
	if err != nil {
		t.Fatal(err)
	}

	one, err := publish.LegacyMessage(vec.Package, vec.Version, vec.Archive)
	if err != nil {
		t.Fatal(err)
	}

	other, err := publish.ClaimsMessage(
		vec.Package, vec.Version, vec.Archive, publish.ClaimsHash([]byte("x")),
	)
	if err != nil {
		t.Fatal(err)
	}

	pub := signer.Public()

	err = hybrid.Verify(pub, hybrid.ContextStatement, two, sig)
	if err != nil {
		t.Errorf("form 2 signature does not verify: %v", err)
	}

	if hybrid.Verify(pub, hybrid.ContextStatement, one, sig) == nil {
		t.Error("form 2 signature verifies as form 1")
	}

	if hybrid.Verify(pub, hybrid.ContextStatement, other, sig) == nil {
		t.Error("signature verifies under a changed claims hash")
	}
}
