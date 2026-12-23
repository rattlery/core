package move_test

import (
	"errors"
	"testing"
	"time"

	"github.com/rattlery/core/move"
)

const (
	hex  = "github.com/rattlery/hex"
	sent = `{"from":"","kind":"move","time":"2026-12-23T14:00:00Z","to":"github.com"}`
)

func TestFormatAndParse(t *testing.T) {
	t.Parallel()

	when := time.Date(2026, 12, 23, 15, 0, 0, 5, time.FixedZone("", 3600))

	raw, err := move.Format("github.com", when)
	if err != nil || string(raw) != sent || !move.IsLine(raw) {
		t.Fatalf("%s, %v", raw, err)
	}

	got, err := move.Parse(raw)
	if err != nil || got.From != "" || got.To != "github.com" ||
		!got.Time.Equal(when.Truncate(time.Second)) {
		t.Fatalf("%+v, %v", got, err)
	}
}

func TestRefused(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		"", "{}", sent + "{}",
		`{"from":"","kind":"move","time":"now","to":"github.com"}`,
		`{"from":"","kind":"move","time":"2026-12-23T14:00:00Z","to":""}`,
		`{"from":"","kind":"move","time":"2026-12-23T14:00:00Z","to":"github"}`,
		`{"from":"","kind":"move","time":"2026-12-23T14:00:00Z","to":"github.com/a"}`,
		`{"from":"","kind":"publish","time":"2026-12-23T14:00:00Z","to":"github.com"}`,
		`{"from":"","kind":"move","time":"2026-12-23T14:00:00Z","to":"github.com","x":1}`,
	} {
		_, err := move.Parse([]byte(raw))
		if !errors.Is(err, move.ErrLine) {
			t.Error(raw, err)
		}
	}

	_, err := move.Format("github", time.Now())
	if !errors.Is(err, move.ErrLine) || move.IsLine([]byte(`{"kind":"publish"}`)) {
		t.Error(err)
	}
}

func TestApply(t *testing.T) {
	t.Parallel()

	line := move.Line{From: "", To: "github.com", Time: time.Time{}}

	for name, want := range map[string]string{
		"rattlery/hex":       hex,
		hex:                  hex,
		"gitlab.com/a/b/hex": "gitlab.com/a/b/hex",
		"not a name":         "not a name",
	} {
		if got := line.Apply(name); got != want {
			t.Error(name, got)
		}
	}

	line.From = "example.org"
	if got := line.Apply("rattlery/hex"); got != "rattlery/hex" {
		t.Error(got)
	}
}
