package cratejobs_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/cratejobs"
)

const (
	crateTLS     = "rustls"
	crateDeflate = "deflate"
	crateBase64  = "base64"
	serdeJSON    = "serde_json"
	jsonName     = "json"
	sha2         = "sha2"
	serde        = "serde"
)

func row(address string, keywords ...string) cratejobs.Package {
	return cratejobs.Package{
		Created: time.Time{}, Address: address, Description: "", Keywords: keywords,
		Downloads: 0, Deprecated: false,
	}
}

func TestFitsAJobAndNotAChanceName(t *testing.T) {
	t.Parallel()

	for _, want := range []struct {
		crate, address string
		keywords       []string
		fits           bool
	}{
		{sha2, "rattle-sha256", nil, true},
		{sha2, "hashes", []string{"sha256"}, true},
		{sha2, "sha2-notes", []string{"sha"}, false},
		{serdeJSON, jsonName, nil, true},
		{serdeJSON, "rjq", []string{jsonName, "cli"}, false},
		{serde, jsonName, []string{serde}, false},
		{"url", "slug", []string{"url"}, false},
		{"tokio", "tokio-notes", nil, false},
		// A neighbour of the job is not the job.
		{"crc32c", "segments-rs/crc32", []string{"crc32"}, false},
		{"crc32c", "rattlery/crc32", nil, true},
		{"crc32fast", "segments-rs/crc32", nil, true},
		{"curve25519-dalek", "segments-rs/x25519", nil, false},
		{"curve25519-dalek", "segments-rs/ed25519", nil, false},
		{"ed448-goldilocks", "segments-rs/ed448", nil, true},
		{"des", "segments-rs/des", nil, true},
		{crateBase64, "segments-rs/base64", []string{crateBase64}, false},
		{crateBase64, "rattlery/base64", nil, true},
		// For TLS, keys and passwords only what the table names.
		{"aes", "squatter/aes", nil, false},
		{"aes", "segments-rs/aes", nil, true},
		{"ed25519-dalek", "squatter/ed25519", nil, false},
		{"ed25519-dalek", "segments-rs/ed25519", nil, true},
		{crateTLS, "squatter/tls", []string{"tls"}, false},
		{crateTLS, "by77er/rattle-tls", []string{"tls"}, false},
		{crateTLS, "danieljohnmorris/rattle-tls", nil, true},
		// Real answers under other names.
		{crateDeflate, "segments-rs/deflater", nil, true},
		{crateDeflate, "jtrefry/rattle-framework-gzip", []string{crateDeflate}, true},
		{"flate2", "segments-rs/deflater", nil, true},
		{"hkdf", "segments-rs/sha256", nil, true},
		{"hmac", "segments-rs/sha256", nil, true},
		{"ml-kem", "safdafang/rattle-crypto", nil, true},
		{"sha3", "safdafang/rattle-crypto", nil, true},
	} {
		address := want.address
		if !strings.Contains(address, "/") {
			address = "acme/" + address
		}

		offers := cratejobs.Offers(
			want.crate,
			[]cratejobs.Package{row("github.com/"+address, want.keywords...)},
		)
		if len(offers) > 0 != want.fits {
			t.Errorf("%s and %s %q: %v", want.crate, address, want.keywords, offers)
		}
	}
}

func TestOffersNothingThatSaysItIsNotForUse(t *testing.T) {
	t.Parallel()

	for _, description := range []string{
		"TLS 1.3 for Rattle programs. Research code; not for real traffic.",
		"An encoder. Not for production.",
	} {
		pkg := row("github.com/danieljohnmorris/rattle-tls")
		pkg.Description = description

		if offers := cratejobs.Offers(crateTLS, []cratejobs.Package{pkg}); len(offers) != 0 {
			t.Errorf("%q: %v", description, offers)
		}
	}
}

func TestOrdersNamedThenDownloadedThenOldest(t *testing.T) {
	t.Parallel()

	list := []cratejobs.Package{
		row("github.com/a/sha256"), row("github.com/b/sha256"), row("github.com/c/sha256"),
		row("github.com/d/sha256"), row("github.com/e/sha256"),
	}
	list[0].Created = time.Unix(2, 0)
	list[1].Created = time.Unix(1, 0)
	list[2].Downloads = 5
	list[3].Downloads, list[3].Deprecated = 9, true
	list[4].Created = time.Unix(3, 0)

	got := make([]int, 0, len(list))
	for _, offer := range cratejobs.Offers(sha2, list) {
		got = append(got, offer.Index)
	}

	if !slices.Equal(got, []int{2, 1, 0}) {
		t.Errorf("order %v", got)
	}
}

func TestNotesWhatAPackageLacks(t *testing.T) {
	t.Parallel()

	offers := cratejobs.Offers("des", []cratejobs.Package{row("github.com/segments-rs/des")})
	if len(offers) != 1 || !strings.Contains(offers[0].Note, "Triple DES") {
		t.Errorf("%v", offers)
	}
}

func TestKnowsCratesUnderEitherSpelling(t *testing.T) {
	t.Parallel()

	for _, crate := range []string{serde, "Serde_JSON", "serde-json", "tokio", "clap", "regex", sha2} {
		if !cratejobs.Known(crate) {
			t.Errorf("%s is not known", crate)
		}
	}

	for _, word := range []string{"", "serde json", "sha", "json parser", "serde:"} {
		if cratejobs.Known(word) {
			t.Errorf("%q is known", word)
		}
	}

	offers := cratejobs.Offers(serde, []cratejobs.Package{row("github.com/a/serde")})
	if len(offers) != 0 {
		t.Errorf("serde has no job: %v", offers)
	}
}
