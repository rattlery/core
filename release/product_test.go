package release_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/rattlery/core/release"
)

func TestASignatureForOneProductNeverPassesForTheOther(t *testing.T) {
	t.Parallel()

	key := signer(t)
	keys := rootWith(key.Public())
	sums := []byte(sumLine("a.tar.gz", "one"))
	pairs := [][2]release.Product{{release.Rtly, release.Editors}, {release.Editors, release.Rtly}}

	for _, pair := range pairs {
		envelope, err := pair[0].Sign(key, "v1.2.3", sums)
		if err != nil {
			t.Fatal(err)
		}

		_, err = pair[0].Verify(keys, "v1.2.3", sums, envelope)
		if err != nil {
			t.Errorf("%s as itself: %v", pair[0], err)
		}

		_, err = pair[1].Verify(keys, "v1.2.3", sums, envelope)
		if !errors.Is(err, release.ErrInvalid) {
			t.Errorf("%s as %s: %v", pair[0], pair[1], err)
		}
	}
}

func TestEachProductHasItsOwnRepositoryAndFiles(t *testing.T) {
	t.Parallel()

	if release.Rtly.Repo() != "rattlery/rtly" || release.Editors.Repo() != "rattlery/editors" {
		t.Error(release.Rtly.Repo(), release.Editors.Repo())
	}

	want := []string{
		"rattlery-1.2.3.vsix",
		"rattlery-linux-x64-1.2.3.vsix",
		"rattlery-linux-arm64-1.2.3.vsix",
		"rattlery-darwin-arm64-1.2.3.vsix",
		"rattlery-win32-x64-1.2.3.vsix",
		"rattlery-win32-arm64-1.2.3.vsix",
		"editors.spdx.json",
	}
	if got := release.Editors.Listed("v1.2.3"); !slices.Equal(got, want) {
		t.Error(got)
	}

	files := slices.Concat(want, []string{"checksums.txt"})
	if got := release.Editors.Files("v1.2.3"); !slices.Equal(got, files) {
		t.Error(got)
	}

	shared := slices.DeleteFunc(release.Rtly.Files("v1.2.3"), func(name string) bool {
		return !slices.Contains(release.Editors.Files("v1.2.3"), name)
	})
	if !slices.Equal(shared, []string{"checksums.txt"}) {
		t.Error("both products carry", shared)
	}

	other := release.Product("seeds")
	if other.Repo() != "" || other.Files("v1.2.3") != nil || release.Editors.Files("1.2.3") != nil {
		t.Error("a release that does not exist has a repository or files")
	}

	_, err := other.Message("v1.2.3", nil)
	if !errors.Is(err, release.ErrInvalid) {
		t.Error(err)
	}
}
