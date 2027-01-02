package cargolist_test

import (
	"strings"
	"testing"

	"github.com/rattlery/core/cargolist"
	"github.com/rattlery/core/manifest"
)

const firstVersion = "1.0.0"

func TestNoOlderWhileTheNewestIsHeld(t *testing.T) {
	t.Parallel()

	signed := archives{}
	item := sample("github.com/someone/thing")
	release := func(version string, deps ...manifest.Dep) cargolist.Release {
		item.Version = version

		return signed.release(t, &item, deps...)
	}
	dep := manifest.Dep{
		Name:     "github.com/someone/other",
		Version:  firstVersion,
		Manifest: "sha256:" + strings.Repeat("0", 64),
	}
	old, held := release(firstVersion), release("2.0.0", dep)
	served := &store{files: map[string][]byte{}, fail: ""}
	list := lister(served, signed)

	out := run(t, list, packageOf(item.Name, "", old, held))[0]
	if out.Added != "" || out.Hold == nil || out.Err != nil {
		t.Fatalf("an older version while the newest is held: %+v", out)
	}

	// A yanked version does not count as the newest.
	held.Yanked = true

	out = run(t, list, packageOf(item.Name, "", old, held))[0]
	if out.Added != firstVersion || out.Hold != nil || out.Err != nil {
		t.Fatalf("the newest that is not yanked: %+v %v", out, out.Hold)
	}

	list.First = false

	out = run(t, list, packageOf(item.Name, "", old, release("3.0.0", dep)))[0]
	if out.Added != "" || out.Hold == nil || out.Err != nil {
		t.Fatalf("a listed version stays and nothing is added: %+v", out)
	}
}
