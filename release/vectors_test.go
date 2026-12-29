package release_test

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/release"
)

type messageVector struct {
	Product    release.Product `json:"product"`
	Version    string          `json:"version"`
	Checksums  string          `json:"checksums"`
	Message    string          `json:"message"`
	MessageHex string          `json:"messageHex"`
}

type refusedVector struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type chainVector struct {
	SeedHex      string `json:"seedHex"`
	PublicKeyHex string `json:"publicKeyHex"`
	Version      string `json:"version"`
	Checksums    string `json:"checksums"`
	Envelope     string `json:"envelope"`
}

type vectors struct {
	Signature chainVector     `json:"signature"`
	Cases     []messageVector `json:"cases"`
	Refuse    []refusedVector `json:"refuse"`
}

func load(t *testing.T) vectors {
	t.Helper()

	raw, err := os.ReadFile("../testdata/release/message.json")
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

func TestMessageVectors(t *testing.T) {
	t.Parallel()

	vec := load(t)

	for _, one := range vec.Cases {
		product := cmp.Or(one.Product, release.Rtly)

		got, err := product.Message(one.Version, []byte(one.Checksums))
		if err != nil || string(got) != one.Message || hex.EncodeToString(got) != one.MessageHex {
			t.Errorf("%s: %q, %v", one.Version, got, err)
		}
	}

	for _, one := range vec.Refuse {
		_, err := release.Message(one.Version, nil)
		if !errors.Is(err, release.ErrInvalid) {
			t.Errorf("%s: %v", one.Name, err)
		}
	}
}

func TestSignatureVector(t *testing.T) {
	t.Parallel()

	vec := load(t).Signature

	seed, err := hex.DecodeString(vec.SeedHex)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := hybrid.FromSeed(seed)
	if err != nil || hex.EncodeToString(signer.Public().Bytes()) != vec.PublicKeyHex {
		t.Fatalf("public key differs from the vector: %v", err)
	}

	keys := rootWith(signer.Public())

	_, err = release.Verify(keys, vec.Version, []byte(vec.Checksums), []byte(vec.Envelope))
	if err != nil {
		t.Fatal(err)
	}

	_, err = release.Verify(keys, "v1.2.4", []byte(vec.Checksums), []byte(vec.Envelope))
	if !errors.Is(err, release.ErrInvalid) {
		t.Fatalf("another version: %v", err)
	}
}
