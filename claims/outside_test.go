package claims_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/claims"
	"github.com/rattlery/core/manifest"
)

const (
	bobName = "bob/lib"
	onBob   = "app: rests on bob/lib 1.0.0"
	bobLib  = "@rtly_bob_lib//:lib"
)

func manifestOf(t *testing.T, deps ...string) string {
	t.Helper()

	man := manifest.Manifest{
		Name: "ann/app", Version: "0.1.0", Description: "App", License: "MIT",
		Toolchain: manifest.Hash([]byte("tc")), Keywords: nil, Deps: []manifest.Dep{},
		Files:    []manifest.File{{Role: "source", Hash: hash, Size: 1}},
		CacheKey: "",
	}
	for _, name := range deps {
		man.Deps = append(man.Deps, manifest.Dep{Name: name, Version: "1.0.0", Manifest: hash})
	}

	key, code := manifest.CacheKey(man)
	if code != "" {
		t.Fatal(code)
	}

	man.CacheKey = key

	raw, err := manifest.Encode(man)
	if err != nil {
		t.Fatal(err)
	}

	return string(raw)
}

func using(t *testing.T, listed []string, deps string) string {
	t.Helper()

	return files(t, map[string]string{
		"rattlery.json": manifestOf(t, listed...),
		rootBuild:       rulesLoad + `rattle_library(name = "app", deps = [` + deps + "])\n",
		"src/lib.rt":    source,
	})
}

func scopes(t *testing.T, dir string, opts ...claims.Options) []string {
	t.Helper()

	bundle, err := claims.Package(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}

	out := make([]string, 0, len(bundle.Properties))

	for _, prop := range bundle.Properties {
		library, _, _ := strings.Cut(prop.Covers, "::")
		out = append(out, library+": "+prop.Scope)
	}

	slices.Sort(out)

	return slices.Compact(out)
}

func TestDeclaredDependencyIsRestedOn(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		deps, want string
		listed     []string
	}{
		"used": {
			listed: []string{bobName}, deps: `"` + bobLib + `"`,
			want: onBob,
		},
		"listed, not used": {listed: []string{bobName}, deps: "", want: "app: "},
		"two, one used": {
			listed: []string{"a-b/c", "a/b-c"}, deps: `"@rtly_a_b-c//x:y", "@rtly_a_b-c//x"`,
			want: "app: rests on a/b-c 1.0.0",
		},
	} {
		got := scopes(t, using(t, test.listed, test.deps))
		if !slices.Equal(got, []string{test.want}) {
			t.Error(name, got)
		}
	}
}

func TestOwnAndOutsideLibraryOfOneName(t *testing.T) {
	t.Parallel()

	dir := files(t, map[string]string{
		"rattlery.json": manifestOf(t, bobName),
		rootBuild: rulesLoad + `rattle_library(name = "app", deps = ["//mid"])
`,
		"src/lib.rt": source,
		"mid/BUILD.bazel": rulesLoad +
			`rattle_library(name = "mid", test_deps = ["` + bobLib + `"], deps = ["//lib"])
`,
		"mid/src/lib.rt": source,
		"lib/BUILD.bazel": rulesLoad + `rattle_library(name = "lib")
`,
		"lib/src/lib.rt": source,
	})
	want := []string{
		"app: rests on bob/lib 1.0.0", "lib: ", "mid: rests on bob/lib 1.0.0",
	}

	if got := scopes(t, dir); !slices.Equal(got, want) {
		t.Fatal(got)
	}
}

func TestOutsideLabelNotInTheManifestIsRefused(t *testing.T) {
	t.Parallel()

	for _, dep := range []string{
		"@rtly_eve_lib//:lib", "@rtly_bob_lib_x//:lib", "@@rtly_bob_lib//:lib",
		"@rtly_bob_lib", "@rtly_bob_lib:lib", "@rtly_bob_lib//", "@rtly_bob_lib//../x:lib",
		"@rtly_bob_lib//:../lib", "@rtly_bob_lib//x//y:lib", "@//nowhere:lib",
	} {
		_, err := claims.Package(using(t, []string{bobName}, `"`+dep+`"`))
		if !errors.Is(err, claims.ErrRefused) {
			t.Error(dep, err)
		}
	}

	for _, broken := range []string{"", "{}", `{"deps":[{"name":"bob/lib"}]}`} {
		dir := using(t, nil, `"`+bobLib+`"`)
		write(t, dir+"/rattlery.json", broken)

		_, err := claims.Package(dir)
		if !errors.Is(err, claims.ErrRefused) {
			t.Error(broken, err)
		}
	}
}

func TestFullNameDependencyUnderBothModuleNames(t *testing.T) {
	t.Parallel()

	full, other := "github.com/bob/lib", "gitlab.com/bob/lib"

	for _, module := range []string{"rtly_github.com_bob_lib", "rtly_bob_lib"} {
		got := scopes(t, using(t, []string{full}, `"@`+module+`//:lib"`))
		if !slices.Equal(got, []string{"app: rests on " + full + " 1.0.0"}) {
			t.Error(module, got)
		}
	}

	for _, listed := range [][]string{{full, other}, {bobName, full}} {
		dir := using(t, listed, `"`+bobLib+`"`)
		if listed[0] == bobName {
			if got := scopes(t, dir); !slices.Equal(got, []string{onBob}) {
				t.Error(listed, got)
			}

			continue
		}

		_, err := claims.Package(dir)
		if !errors.Is(err, claims.ErrRefused) {
			t.Error(listed, err)
		}
	}
}
