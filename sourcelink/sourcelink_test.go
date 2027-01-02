package sourcelink_test

import (
	"strings"
	"testing"

	"github.com/rattlery/core/sourcelink"
)

const tools = "https://github.com/anna/tools"

func TestSourceLink(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]string{
		tools:                                        tools,
		"HTTPS://GitHub.com/anna/tools.git":          tools,
		tools + "/":                                  tools,
		"https://git.example.org/~anna/x_1":          "https://git.example.org/~anna/x_1",
		"http://github.com/anna/tools":               "",
		"https://anna" + ":pw@github.com/anna/tools": "",
		"https://github.com:443/anna/tools":          "",
		"https://127.0.0.1/a":                        "",
		"https://localhost/a":                        "",
		"https://xn--gthub-cta.com/a":                "",
		"https://github.com":                         "",
		"https://github.com/a/../b":                  "",
		"https://github.com/a?x=1":                   "",
		"https://github.com/a#x":                     "",
		"https://github.com/a%2fb":                   "",
		"https://github.com/a b":                     "",
		tools + strings.Repeat("a", sourcelink.Max):  "",
	} {
		got, err := sourcelink.Clean(raw)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("Clean(%q) = %q, %v, want %q", raw, got, err, want)
		}
	}
}

func TestSourceLinkFromRemote(t *testing.T) {
	t.Parallel()

	for remote, want := range map[string]string{
		"https://anna" + ":pw@github.com/anna/tools.git": tools,
		"https://anna" + "@github.com/anna/tools":        tools,
		"git@github.com:anna/tools.git":                  tools,
		"ssh://git@github.com:22/anna/tools.git":         tools,
		"ssh://git@ssh.github.com:443/anna/tools":        tools,
		"git://github.com/anna/tools":                    tools,
		"git@altssh.gitlab.com:a/b/c.git":                "https://gitlab.com/a/b/c",
		"git@github-work:anna/tools":                     "",
		"git@github.com-work:anna/tools.git":             tools,
		"ssh://git@github.com_work/anna/tools":           tools,
		"git@work-github.com:anna/tools":                 "",
		"git@me.github.com:anna/tools":                   "",
		"git@github.com.work:anna/tools":                 "",
		"git@example.org-work:anna/tools":                "",
		"http://github.com/anna/tools":                   "",
		"file:///srv/tools":                              "",
		"../tools":                                       "",
		`..\tools`:                                       "",
		"":                                               "",
	} {
		got, ok := sourcelink.FromRemote(remote)
		if got != want || ok != (want != "") {
			t.Errorf("FromRemote(%q) = %q, %v, want %q", remote, got, ok, want)
		}
	}
}

func TestSourceLinkFolder(t *testing.T) {
	t.Parallel()

	for folder, want := range map[string]bool{
		"": true, "libs/json": true, ".": false, "../a": false, "/a": false, `a\b`: false,
		"a" + string(rune(0x202e)) + "b": false,
	} {
		if got := sourcelink.ValidFolder(folder); got != want {
			t.Errorf("ValidFolder(%q) = %v", folder, got)
		}
	}
}
