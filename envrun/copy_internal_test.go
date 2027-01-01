package envrun

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func swap(t *testing.T, name, to string) {
	t.Helper()

	err := os.Rename(name, name+".old")
	if err == nil {
		err = os.Symlink(to, name)
	}

	if err != nil {
		t.Skip("this host swaps no links: ", err)
	}
}

type folders struct{ root, outside string }

func tree(t *testing.T) folders {
	t.Helper()

	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	root, outside := filepath.Join(base, "root"), filepath.Join(base, "outside")

	for name, body := range map[string]string{
		filepath.Join(root, "dir", "file"): "mine", filepath.Join(outside, "file"): "secret",
	} {
		err = os.MkdirAll(filepath.Dir(name), 0o750)
		if err == nil {
			err = os.WriteFile(name, []byte(body), 0o600)
		}

		if err != nil {
			t.Fatal(err)
		}
	}

	return folders{root: root, outside: outside}
}

func TestCopyOpensNothingSwappedOut(t *testing.T) {
	t.Parallel()

	for _, part := range []string{filepath.Join("dir", "file"), "dir"} {
		made := tree(t)
		root, outside := made.root, made.outside
		checked := filepath.Join(root, "dir", "file")
		target := outside

		if part != "dir" {
			target = filepath.Join(outside, "file")
		}

		swap(t, filepath.Join(root, part), target)

		var out bytes.Buffer

		one := &copier{out: tar.NewWriter(&out), roots: []string{root}, sent: map[string]string{}}

		err := one.file(checked, "file")
		if err == nil || bytes.Contains(out.Bytes(), []byte("secret")) {
			t.Errorf("%s: got %v", part, err)
		}
	}
}

// swapper swaps a folder once its header is written, between the check and the listing.
type swapper struct {
	*bytes.Buffer

	then func()
}

func (s *swapper) Write(block []byte) (int, error) {
	if s.then != nil {
		s.then()
		s.then = nil
	}

	return s.Buffer.Write(block) //nolint:wrapcheck // a buffer
}

func TestCopyListsNothingSwappedOut(t *testing.T) {
	t.Parallel()

	made := tree(t)
	root, outside := made.root, made.outside

	err := os.WriteFile(filepath.Join(outside, "0unlisted"), nil, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	move := func() { swap(t, filepath.Join(root, "dir"), outside) }
	to := &swapper{Buffer: &bytes.Buffer{}, then: move}
	one := &copier{out: tar.NewWriter(to), roots: []string{root}, sent: map[string]string{}}

	err = one.add(context.Background(), filepath.Join(root, "dir"), "dir", nil)
	if err == nil || strings.Contains(err.Error(), "0unlisted") ||
		bytes.Contains(to.Bytes(), []byte("secret")) {
		t.Errorf("got %v", err)
	}
}
