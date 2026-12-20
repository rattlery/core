package verify

import (
	"strconv"

	"github.com/rattlery/core/accept"
	"github.com/rattlery/core/ledger"
	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/trust"
)

//nolint:gochecknoglobals // zero values stand in for literals of other packages
var (
	noBundle trust.Bundle
	noPolicy accept.Policy
)

const firstVersion = "1.0.0"

type Shape struct {
	Edges           [][2]string
	Packages, Depth int
	Bytes, Entries  int64
	Mismatch        bool
}

func WalkShape(shape Shape, limits Limits) error {
	nodes := chainShape(shape)

	if shape.Edges != nil {
		nodes = map[string]node{}

		for _, edge := range shape.Edges {
			parent := nodes[edge[0]]
			parent.deps = append(
				parent.deps,
				ref{name: edge[1], version: firstVersion, manifest: edge[1]},
			)
			nodes[edge[0]] = parent
		}

		root := nodes["r"]
		root.bytes, root.entries = shape.Bytes, shape.Entries
		nodes["r"] = root
	}

	load := func(dep ref) (string, node, error) {
		if shape.Mismatch && dep.manifest == "n1" {
			return "", node{}, fail(CodeDepMismatch, dep.name)
		}

		return dep.manifest, nodes[dep.manifest], nil
	}

	_, err := traverse(ref{name: "r", version: firstVersion, manifest: "r"}, load, limits)

	return err
}

func chainShape(shape Shape) map[string]node {
	nodes := map[string]node{}
	root := node{deps: nil, bytes: shape.Bytes, entries: shape.Entries}
	previous, made := "r", 1

	for level := 1; level < shape.Depth && made < shape.Packages; level++ {
		name := "n" + strconv.Itoa(level)

		if previous == "r" {
			root.deps = append(root.deps, ref{name: name, version: firstVersion, manifest: name})
		} else {
			parent := nodes[previous]
			parent.deps = append(
				parent.deps,
				ref{name: name, version: firstVersion, manifest: name},
			)
			nodes[previous] = parent
		}

		nodes[name] = node{deps: nil, bytes: 0, entries: 0}
		previous = name
		made++
	}

	for ; made < shape.Packages; made++ {
		name := "x" + strconv.Itoa(made)
		root.deps = append(root.deps, ref{name: name, version: firstVersion, manifest: name})
	}

	nodes["r"] = root

	return nodes
}

func Tombstone(source verifyFiles, name string, list []translog.Entry) error {
	read := newReader(filesOnly{source}, noBundle, nil, noPolicy, 0)

	return read.tombstone(name, func() ([]translog.Entry, error) { return list, nil })
}

func Backs(stone translog.Tombstone, list []translog.Entry, file string) bool {
	return tombstoneBacked(stone, list, file)
}

func Blob(source verifyFiles, hash string) ([]byte, error) {
	read := newReader(filesOnly{source}, noBundle, nil, noPolicy, 0)

	return read.blob(hash, func() ([]translog.Entry, error) { return nil, nil })
}

func FetchFile(source verifyFiles, file manifest.File) error {
	read := newReader(filesOnly{source}, noBundle, nil, noPolicy, 0)

	_, err := read.fetchFile(file, func() ([]translog.Entry, error) { return nil, nil })

	return err
}

//nolint:gocritic // other packages' values are passed whole
func Stops(
	source Source,
	heads, owner string,
	version ledger.VersionView,
	man manifest.Manifest,
) ([]string, error) {
	read := newReader(filesOnly{source}, noBundle, nil, noPolicy, 0)
	read.status.Heads.Hash = heads

	return read.stops(owner, version, "acme/geometry", man)
}

func Lookup(source Source, root, chain string) (translog.Head, bool, error) {
	return lookupHead(tiles{source: source}, root, chain)
}

type verifyFiles interface {
	File(path string) ([]byte, error)
}

type filesOnly struct{ verifyFiles }

func (filesOnly) Chain(string) (*ledger.Chain, error) { return nil, ErrNotFound }
