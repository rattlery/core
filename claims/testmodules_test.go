package claims_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/rattlery/core/claims"
)

type testModuleShape struct {
	lists string
	src   map[string]string
	want  []string
	only  []string
}

func testModuleShapes() map[string]testModuleShape {
	const (
		testsName = "tests"
		inline    = "#[cfg(test)]\nmod tests {\n#[test]\nfn checks() ensures { true } { }\n}\n"
	)

	return map[string]testModuleShape{
		"base": {
			`unproved_tests = ["tests", "base64-tests", "clock-tests", "watched_tests"]`,
			map[string]string{
				libFile:                "mod base64;\nmod clock;\n" + "mod watched_tests;\n" + source,
				"src/base64.rt":        inline,
				"src/clock.rt":         inline,
				"src/watched_tests.rt": "fn helper() ensures { true } { }\n",
			},
			nil,
			[]string{testsName, "base64-tests", "clock-tests", "watched_tests"},
		},
		"json": {
			`unproved_tests = ["tests", "dict-tests", "dict_tests"]`,
			map[string]string{
				libFile:             "mod dict;\n#[cfg(test)]\nmod dict_tests;\n" + inline + source,
				"src/dict.rt":       inline,
				"src/dict_tests.rt": "fn helper() ensures { true } { }\n",
			},
			nil,
			[]string{testsName, "dict-tests", "dict_tests"},
		},
		"session": {
			`unproved_tests = ["session-tests", "signed_in-tests"]`,
			map[string]string{
				libFile:            "mod session;\nmod signed_in;\n" + source,
				"src/session.rt":   inline,
				"src/signed_in.rt": inline,
			},
			nil,
			[]string{"session-tests", "signed_in-tests"},
		},
		"http": {
			`unproved_tests = ["tests", "client-tests"]`,
			map[string]string{libFile: "mod client;\n" + inline + source, "src/client.rt": inline},
			nil,
			[]string{testsName, "client-tests"},
		},
		"postgres": {
			`unproved_tests = ["client-tests", "scram-tests"]`,
			map[string]string{
				libFile:         "mod client;\nmod scram;\n" + source,
				"src/client.rt": inline,
				"src/scram.rt":  inline,
			},
			nil,
			[]string{"client-tests", "scram-tests"},
		},
		"both lists": {
			`unproved = ["open"], unproved_tests = ["tests"]`,
			map[string]string{libFile: "mod open;\n" + inline + source, "src/open.rt": source},
			[]string{"open"},
			[]string{testsName},
		},
	}
}

func TestUnprovedTestsNamesNoUnprovedModule(t *testing.T) {
	t.Parallel()

	aside := "\nrattle_test(name = \"sha1_test\", crate = \":sha1\")\n"

	for what, one := range testModuleShapes() {
		one.src[rootBuild] = rulesLoad + "rattle_library(name = \"sha1\", " + one.lists + ")\n" + aside
		dir := files(t, one.src)

		plan, err := claims.Bazel(dir)
		if err != nil {
			t.Fatal(what, err)
		}

		all, err := claims.Package(dir)
		if err != nil {
			t.Fatal(what, err)
		}

		single, err := plan.Unbuilt(hash)
		if err != nil {
			t.Fatal(what, err)
		}

		whole, err := all.Unbuilt(hash)
		if err != nil {
			t.Fatal(what, err)
		}

		for _, list := range [][]string{plan.Unproved, all.Unproved, published(t, single), published(t, whole)} {
			if !slices.Equal(list, one.want) {
				t.Errorf("%s: unproved modules %q, want %q", what, list, one.want)
			}
		}

		if !slices.Equal(all.TestOnly, one.only) {
			t.Errorf("%s: test only %q, want %q", what, all.TestOnly, one.only)
		}
	}
}

func published(t *testing.T, raw []byte) []string {
	t.Helper()

	var got claims.Claims

	err := json.Unmarshal(raw, &got)
	if err != nil {
		t.Fatal(err)
	}

	return got.UnprovedModules
}
