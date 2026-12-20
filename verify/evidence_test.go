package verify_test

import (
	"crypto/sha512"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/trust"
	"github.com/rattlery/core/verify"
)

const (
	advisoryTime = "1797812200"
	operatorBy   = "operator:023339c00924a41860fc27295cd4c6c8d402d6b28d7f11fc51066f01da500b03"
)

//nolint:gochecknoglobals // the zero bundle stands in for a literal of another package
var emptyBundle trust.Bundle

type keylessFunc func() (translog.Parts, error)

func (f keylessFunc) Verify([]byte, [32]byte, []byte) (translog.Parts, error) { return f() }

func fixture(tb testing.TB, name string) string {
	tb.Helper()

	raw, err := fs.ReadFile(os.DirFS("../testdata/log/statement"), name)
	if err != nil {
		tb.Fatal(err)
	}

	return string(raw)
}

func publicOf(tb testing.TB, name string) hybrid.PublicKey {
	tb.Helper()

	seed := sha512.Sum512([]byte("rattlery hybrid test vector key " + name))

	signer, err := hybrid.FromSeed(seed[:])
	if err != nil {
		tb.Fatal(err)
	}

	return signer.Public()
}

func entryOf(tb testing.TB, text string) translog.Entry {
	tb.Helper()

	entry, err := translog.ParseEntry([]byte(text))
	if err != nil {
		tb.Fatal(err)
	}

	return entry
}

func advisory(tb testing.TB, entryText, wrapper, signer, want string) {
	tb.Helper()

	err := verify.Evidence(
		entryOf(tb, entryText), []byte(wrapper), publicOf(tb, signer), emptyBundle, nil,
	)
	if got := code(err); got != want {
		tb.Errorf("got %s, want %s", got, want)
	}
}

func TestEvidenceKeyed(t *testing.T) {
	t.Parallel()

	wrapper := fixture(t, "advisory.json")
	entryText := fixture(t, "advisory.entry.json")

	advisory(t, entryText, wrapper, "operator", "ok")
	advisory(t, entryText, wrapper, "acct1", verify.CodeBadEvidence)
	advisory(t, entryText, "{}", "operator", verify.CodeBadEvidence)
	advisory(t, entryText, fixture(t, "label-yanked.json"), "operator", verify.CodeBadEvidence)
}

func TestEvidenceLifeWindow(t *testing.T) {
	t.Parallel()

	wrapper := fixture(t, "advisory.json")
	entryText := fixture(t, "advisory.entry.json")

	advisory(t, strings.Replace(entryText, advisoryTime, "1797811000", 1), wrapper, "operator",
		verify.CodeBadEvidence)
	advisory(t, strings.Replace(entryText, advisoryTime, "1797819999", 1), wrapper, "operator",
		verify.CodeBadEvidence)
}

func TestEvidenceBoundToTheEntry(t *testing.T) {
	t.Parallel()

	entryText := strings.Replace(fixture(t, "advisory.entry.json"), "sha256:74a2", "sha256:74a3", 1)

	advisory(t, entryText, fixture(t, "advisory.json"), "operator", verify.CodeBadEvidence)
}

func TestEvidenceWithoutSignerKinds(t *testing.T) {
	t.Parallel()

	err := verify.Evidence(
		entryOf(t, fixture(t, "owner.entry.json")),
		[]byte(fixture(t, "owner.json")),
		publicOf(t, "acct1"),
		emptyBundle,
		nil,
	)
	if err != nil {
		t.Errorf("login entry: %v", err)
	}

	hub := strings.Replace(fixture(t, "advisory.entry.json"), operatorBy, "hub", 1)

	advisory(t, hub, fixture(t, "advisory.json"), "acct1", "ok")

	_, err = translog.ParseEntry(
		[]byte(strings.Replace(fixture(t, "advisory.entry.json"), operatorBy, "anon", 1)),
	)
	if err == nil {
		t.Error("an unknown by parses")
	}
}

func TestEvidenceBundle(t *testing.T) {
	t.Parallel()

	entry := entryOf(t, fixture(t, "publish-ci.entry.json"))
	wrapper := []byte(fixture(t, "publish-ci.json"))
	pub := publicOf(t, "publisher")

	failing := keylessFunc(func() (translog.Parts, error) {
		return translog.Parts{}, verify.ErrNotFound
	})
	foreign := keylessFunc(func() (translog.Parts, error) {
		var parts translog.Parts

		parts.Issuer = "issuer"

		return parts, nil
	})

	for name, bound := range map[string]verify.Keyless{
		"no verifier": nil, "verifier fails": failing, "wrong signer": foreign,
	} {
		err := verify.Evidence(entry, wrapper, pub, emptyBundle, bound)
		if code(err) != verify.CodeBadEvidence {
			t.Errorf("%s: got %s", name, code(err))
		}
	}
}
