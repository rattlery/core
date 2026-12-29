package envfile_test

import (
	"strings"
	"testing"

	"github.com/rattlery/core/envfile"
)

// spelled writes a CR for @r, a newline for @n and a backslash for any other @.
func spelled(text string) []byte {
	return []byte(strings.NewReplacer(
		"@r", string(rune(13)), "@n", string(rune(10)), "@", string(rune(92)),
	).Replace(text))
}

func TestParseQuotesNames(t *testing.T) {
	t.Parallel()

	data := `{"image":"alpine","x@u000a::error::y@u001b[2K":1,"y##[error]":1,` +
		`"onCreateCommand":{"a@u000a::error::z":"true"}}`

	file, ignored, reason := envfile.Parse(spelled(data))
	if reason != "" || len(ignored) != 2 {
		t.Fatal(reason, ignored)
	}

	all := ignored[0] + ignored[1] + file.Steps[0].Name
	if strings.ContainsAny(all, string([]rune{10, 27})) || strings.Contains(all, "##[") {
		t.Errorf("ignored=%q step=%q", ignored, file.Steps[0].Name)
	}
}

func TestParseCommentEndsAtCR(t *testing.T) {
	t.Parallel()

	file, _, reason := envfile.Parse(spelled(`{"image":"postgres:17", // c@r"image":"other"}@n`))
	if reason != "" || file.Image != "docker.io/library/other:latest" {
		t.Errorf("got %q %q", file.Image, reason)
	}
}

func TestParseNullEnvValue(t *testing.T) {
	t.Parallel()

	_, _, reason := envfile.Parse([]byte(`{"image":"alpine","containerEnv":{"A":null}}`))
	if reason != envfile.ReasonUnreadable {
		t.Errorf("got %q", reason)
	}

	_, _, reason = envfile.Parse([]byte(`{"image":"alpine","containerEnv":null}`))
	if reason != "" {
		t.Errorf("a null containerEnv gave %q", reason)
	}
}
