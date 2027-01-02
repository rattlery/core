package cargolist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

const thing = "github.com/someone/thing"

func sumHex(data []byte) string {
	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:])
}

func smallArchive(t *testing.T) []byte {
	t.Helper()

	return SignedArchive(t, thing, version, "A sample.", nil, map[string]string{
		buildFile: "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n" +
			"rattle_library(\n    name = \"thing\",\n    deps = [\"@rattle//library/std\"],\n)\n",
		libRattle: "pub fn f() {}\n",
	})
}

func proposed(t *testing.T) *proposal {
	t.Helper()

	prop, err := proposalOf(t, smallArchive(t))
	if err != nil {
		t.Fatal(err)
	}

	return prop
}

func proposalOf(t *testing.T, data []byte) (*proposal, error) {
	t.Helper()

	release := &Release{
		Version: version,
		SHA256:  sumHex(data),
		Reason:  "",
		Entry:   nil,
		Yanked:  false,
	}

	src, err := readSource(data, thing, "someone__thing", release)
	if err != nil {
		t.Fatal(err)
	}

	made, err := translate(src)
	if err != nil {
		return nil, err
	}

	return proposalWith(t, data, src, made), nil
}

func proposalWith(t *testing.T, data []byte, src *source, made translation) *proposal {
	t.Helper()

	lister := &Lister{Store: nil, Archive: nil, Base: "https://files.example/", First: false}

	built, err := lister.pack(
		&Package{Name: thing, Repository: "", Releases: nil, Quarantined: false},
		"someone__thing",
		&Release{Version: version, SHA256: src.checksum, Reason: "", Entry: nil, Yanked: false},
		src,
		made,
	)
	if err != nil {
		t.Fatal(err)
	}

	owners := []byte(`{"t":"owners","github":[{"id":371225965,"login":"rattlery"}]}` + "\n")
	description := describe(src.meta.Description, thing)

	search, _, err := searchText(map[string]found{"someone__thing": {
		Name: "someone__thing", Version: version, Description: description, From: "", Yanked: false,
	}})
	if err != nil {
		t.Fatal(err)
	}

	return &proposal{
		full:        thing,
		base:        lister.Base,
		old:         nil,
		updated:     append(owners, built.Line...),
		oldSearch:   nil,
		newSearch:   search,
		zip:         built.Zip,
		archive:     data,
		quarantined: false,
		entry: []byte(
			`{"kind":"publish","name":"` + thing + `","version":"` + version + `","sha256":"` + src.checksum + `"}`,
		),
	}
}

func replaced(data []byte, from, to string) []byte {
	return bytes.Replace(data, []byte(from), []byte(to), 1)
}

func TestCheck(t *testing.T) {
	t.Parallel()

	err := check(proposed(t))
	if err != nil {
		t.Fatal(err)
	}

	for name, change := range map[string]func(*proposal){
		"changed byte in the zip": func(bad *proposal) { bad.zip = replaced(bad.zip, "pub fn", "pub Fn") },
		"changed byte in the archive": func(bad *proposal) {
			bad.archive = replaced(bad.archive, "pub fn", "pub Fn")
		},
		"other address": func(bad *proposal) { bad.full = "github.com/else/thing" },
		"look-alike": func(bad *proposal) {
			bad.oldSearch = []byte(`[{"name":"someone__th1ng"},{"name":"someone__thlng"}]`)
			bad.full = "github.com/someone/th1ng"
		},
		"lost line": func(bad *proposal) { bad.old = []byte("{\"t\":\"owners\"}\n") },
		"lost name": func(bad *proposal) { bad.oldSearch = []byte(`[{"name":"other__one"}]`) },
		"extra key": func(bad *proposal) {
			bad.updated = replaced(bad.updated, `"requires":{}`, `"requires":{},"from":"x"`)
		},
		"key twice": func(bad *proposal) {
			bad.updated = replaced(bad.updated, `"requires":{}`, `"requires":{},"requires":{}`)
		},
		"no imported mark":   func(bad *proposal) { bad.updated = replaced(bad.updated, `,"imported":true`, "") },
		"quarantined":        func(bad *proposal) { bad.quarantined = true },
		"another log entry":  func(bad *proposal) { bad.entry = replaced(bad.entry, version, "1.0.1") },
		"file not found":     func(bad *proposal) { bad.oldSearch = bad.newSearch },
		"line without a zip": func(bad *proposal) { bad.zip = nil },
	} {
		broken := proposed(t)
		change(broken)

		err := check(broken)
		if !errors.Is(err, errCheck) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
