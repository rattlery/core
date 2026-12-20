//nolint:varnamelen,wrapcheck // test fakes: short names and raw errors keep them readable
package archive_test

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/archive"
)

const (
	overSize = 8192
	fileBits = 0o644
	execBits = 0o755
)

type node struct {
	err      error
	text     string
	size     int64
	extra    int64
	mode     fs.FileMode
	openMode fs.FileMode
	fill     byte
}

type tree struct {
	nodes map[string]node
	kids  map[string][]string
}

func newTree() *tree {
	return &tree{
		nodes: map[string]node{".": dirNode()},
		kids:  map[string][]string{},
	}
}

func (t *tree) Open(name string) (fs.File, error) {
	n, ok := t.nodes[name]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}

	return &handle{t: t, name: name, n: n, off: 0, next: 0}, nil
}

func (t *tree) add(name string, n node) {
	t.nodes[name] = n

	for child := name; child != "."; {
		parent := path.Dir(child)
		t.kids[parent] = append(t.kids[parent], path.Base(child))

		if _, ok := t.nodes[parent]; ok {
			return
		}

		t.nodes[parent] = dirNode()
		child = parent
	}
}

type info struct {
	name string
	n    node
}

func (i *info) Name() string      { return i.name }
func (i *info) Size() int64       { return i.n.size }
func (i *info) Mode() fs.FileMode { return i.n.mode }
func (*info) ModTime() time.Time  { return time.Time{} }
func (i *info) IsDir() bool       { return i.n.mode.IsDir() }
func (*info) Sys() any            { return nil }

type handle struct {
	t    *tree
	name string
	n    node
	off  int64
	next int
}

func (h *handle) Stat() (fs.FileInfo, error) {
	n := h.n
	if n.openMode != 0 {
		n.mode = n.openMode
	}

	return &info{n: n, name: path.Base(h.name)}, nil
}

func (*handle) Close() error { return nil }

func (h *handle) Read(p []byte) (int, error) {
	length := h.n.size + h.n.extra
	if h.off >= length {
		if h.n.err != nil {
			return 0, h.n.err
		}

		return 0, io.EOF
	}

	n := int(min(int64(len(p)), length-h.off))
	for i := range n {
		p[i] = h.n.fill
		if at := h.off + int64(i); at < int64(len(h.n.text)) {
			p[i] = h.n.text[at]
		}
	}

	h.off += int64(n)

	return n, nil
}

func (h *handle) ReadDir(count int) ([]fs.DirEntry, error) {
	names := slices.Clone(h.t.kids[h.name])
	slices.Sort(names)

	rest := names[min(h.next, len(names)):]
	if count > 0 && len(rest) > count {
		rest = rest[:count]
	}

	h.next += len(rest)

	out := make([]fs.DirEntry, 0, len(rest))
	for _, name := range rest {
		out = append(
			out,
			fs.FileInfoToDirEntry(&info{n: h.t.nodes[path.Join(h.name, name)], name: name}),
		)
	}

	if count > 0 && len(out) == 0 {
		return nil, io.EOF
	}

	return out, nil
}

func fileNode(
	text string,
	mode fs.FileMode,
) node {
	return node{
		mode: mode, size: int64(len(text)), text: text,
		fill: 0, extra: 0, openMode: 0, err: nil,
	}
}

func sizedNode(size int64) node {
	return node{mode: fileBits, size: size, text: "", fill: 'a', extra: 0, openMode: 0, err: nil}
}

func dirNode() node {
	return node{
		mode:     fs.ModeDir | execBits,
		size:     0,
		text:     "",
		fill:     0,
		extra:    0,
		openMode: 0,
		err:      nil,
	}
}

func chainPath(i int) string {
	return fmt.Sprintf("c%05d", i) + strings.Repeat("/p", 30) + "/f"
}

func generate(tb testing.TB, recipe string) []byte {
	tb.Helper()

	m := recipeForm.FindStringSubmatch(recipe)
	if len(m) != recipeGroups {
		tb.Fatalf("bad recipe %q", recipe)
	}

	n, err := strconv.Atoi(m[2])
	if err != nil {
		tb.Fatal(err)
	}

	var out bytes.Buffer

	for i := range n {
		head := archive.Block(fmt.Sprintf("d%06d", i), "d", 0)

		if m[1] == "chains" {
			size := int64(0)
			if m[3] == recipeOver && i == n-1 {
				size = overSize
			}

			head = archive.Block(chainPath(i), "f", size)
		}

		_, _ = out.Write(head[:])
	}

	if m[3] == recipeJunk {
		_, _ = out.Write(bytes.Repeat([]byte{1}, block))
	}

	_, _ = out.Write(make([]byte, 2*block))

	return out.Bytes()
}

func recipeTree(tb testing.TB, recipe string) *tree {
	tb.Helper()

	kindName, count, _ := strings.Cut(recipe, ":")

	n, err := strconv.Atoi(count)
	if err != nil {
		tb.Fatalf("bad recipe %q", recipe)
	}

	t := newTree()

	for i := range n {
		if kindName == "dirs" {
			t.add(fmt.Sprintf("d%06d", i), dirNode())
		} else {
			t.add(chainPath(i), fileNode("", fileBits))
		}
	}

	return t
}

type want struct {
	data      string
	dir, exec bool
}

func withParents(entries map[string]want) {
	for name := range entries {
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			entries[dir] = want{dir: true, exec: false, data: ""}
		}
	}
}

func tarEntries(tb testing.TB, raw []byte) map[string]want {
	tb.Helper()

	out := map[string]want{}
	reader := tar.NewReader(bytes.NewReader(raw))

	for {
		head, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			tb.Fatalf("tar reads what archive accepted: %v", err)
		}

		if head.Typeflag == tar.TypeDir {
			out[head.Name] = want{dir: true, exec: false, data: ""}

			continue
		}

		data, err := io.ReadAll(reader)
		if err != nil {
			tb.Fatal(err)
		}

		out[head.Name] = want{dir: false, exec: head.Mode&0o100 != 0, data: string(data)}
	}

	withParents(out)

	return out
}

func tarTree(tb testing.TB, raw []byte) *tree {
	tb.Helper()

	t := newTree()

	for name, w := range tarEntries(tb, raw) {
		if _, ok := t.nodes[name]; ok {
			continue
		}

		if w.dir {
			t.add(name, dirNode())

			continue
		}

		mode := fs.FileMode(fileBits)
		if w.exec {
			mode = execBits
		}

		t.add(name, fileNode(w.data, mode))
	}

	return t
}

func diskEntries(tb testing.TB, root string) map[string]want {
	tb.Helper()

	out := map[string]want{}
	files := os.DirFS(root)

	err := fs.WalkDir(files, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}

		if d.IsDir() {
			out[name] = want{dir: true, exec: false, data: ""}

			return nil
		}

		data, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}

		fi, err := d.Info()
		out[name] = want{
			dir:  false,
			exec: fi.Mode()&0o100 != 0 && runtime.GOOS != windowsOS,
			data: string(data),
		}

		return err
	})
	if err != nil {
		tb.Fatal(err)
	}

	return out
}

func codeIs(err error, code string) bool {
	return errors.Is(err, archive.Code(code))
}

func isCode(err error) bool {
	var c archive.Code

	return errors.As(err, &c)
}
