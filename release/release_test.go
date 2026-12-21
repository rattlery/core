package release_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/release"
)

func sumLine(name, data string) string {
	sum := sha256.Sum256([]byte(data))

	return hex.EncodeToString(sum[:]) + "  " + name + "\n"
}

func signer(t *testing.T) hybrid.Signer { //nolint:ireturn // the signer type is an interface
	t.Helper()

	_, key, err := hybrid.Generate()
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func envelope(t *testing.T, key hybrid.Signer, context hybrid.Context, sums string) []byte {
	t.Helper()

	env, err := hybrid.Seal(key, context, []byte(sums))
	if err != nil {
		t.Fatal(err)
	}

	return env
}

func rootWith(keys ...hybrid.PublicKey) []hybrid.PublicKey {
	return keys
}

func TestVerifyAcceptsTheReleaseKeysSignature(t *testing.T) {
	t.Parallel()

	key := signer(t)
	sums := sumLine("rtly_linux_amd64.tar.gz", "one") + sumLine("rtly_windows_amd64.zip", "two")

	got, err := release.Verify(
		rootWith(key.Public()),
		[]byte(sums),
		envelope(t, key, hybrid.ContextRelease, sums),
	)
	if err != nil {
		t.Fatal(err)
	}

	err = got.Check("rtly_linux_amd64.tar.gz", []byte("one"))
	if err != nil {
		t.Fatal(err)
	}

	for name, data := range map[string]string{"rtly_linux_amd64.tar.gz": "other", "missing": "one"} {
		if !errors.Is(got.Check(name, []byte(data)), release.ErrInvalid) {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestVerifyRefusals(t *testing.T) {
	t.Parallel()

	key, other := signer(t), signer(t)
	sums := sumLine("a", "one")
	env := envelope(t, key, hybrid.ContextRelease, sums)

	cases := map[string]struct {
		root []hybrid.PublicKey
		sums string
		env  []byte
	}{
		"no release key":      {rootWith(), sums, env},
		"another release key": {rootWith(other.Public()), sums, env},
		"signed under the root context": {
			rootWith(key.Public()),
			sums,
			envelope(t, key, hybrid.ContextRoot, sums),
		},
		"checksums changed": {rootWith(key.Public()), sumLine("a", "two"), env},
		"no envelope":       {rootWith(key.Public()), sums, nil},
	}

	for name, tc := range cases {
		_, err := release.Verify(tc.root, []byte(tc.sums), tc.env)
		if !errors.Is(err, release.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseSumsRefusals(t *testing.T) {
	t.Parallel()

	good := sumLine("a", "one")
	hash, _, _ := strings.Cut(good, " ")

	for name, text := range map[string]string{
		"empty":             "",
		"no final new line": strings.TrimSuffix(good, "\n"),
		"one space":         hash + " a\n",
		"upper case":        strings.ToUpper(hash) + "  a\n",
		"short hash":        hash[:10] + "  a\n",
		"binary marker":     hash + "  *a\n",
		"a path":            hash + "  dir/a\n",
		"parent":            hash + "  ..\n",
		"listed twice":      good + good,
		"blank line":        good + "\n",
		"no name":           hash + "  \n",
	} {
		_, err := release.ParseSums([]byte(text))
		if !errors.Is(err, release.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
