package claims

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func FuzzStarlarkTokens(f *testing.F) {
	// The same lexemes as one expression, which is quadratic on a string that does not end.
	lexeme := regexp.MustCompile(`#[^\n]*|"""(?s:.*?)"""|'''(?s:.*?)'''|` +
		`"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\w+|[^\s\w#]`)

	for _, seed := range []string{
		`bazel_dep(name = "a", repo_name = 'b') # "c"`,
		`"\"\"\" 'x` + "\n" + `" "d" '\' "\\" "e\` + "\n" + `f" "g\`,
		`""" a """ '''b''' """" """""" '''' """c' "' '"`,
		"é\v\f\r\t\x80 \"\\é\\\x80\" 'é\n' \"\x80",
		strings.Repeat(`\"`, 8) + "\n" + strings.Repeat(`\'`, 8) + `'"`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, text string) {
		want := slices.DeleteFunc(lexeme.FindAllString(text, -1), func(token string) bool {
			return strings.HasPrefix(token, "#")
		})

		if got := starlarkTokens(text); !slices.Equal(got, want) {
			t.Fatalf("%q gives %q, not %q", text, got, want)
		}
	})
}
