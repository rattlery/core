package release_test

import (
	"errors"
	"testing"

	"github.com/rattlery/core/release"
)

const client = "rtly"

func TestValidEntry(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, version string
		want          bool
	}{
		{client, version, true},
		{client, "v0.10.0", true},
		{client, "3237c1496bb7566637d2bacf51c67d8c984d4e56", false},
		{client, "2026-12-20 3237c14", false},
		{client, "v1.2", false},
		{client, "1.2.3", false},
		{client, "v01.2.3", false},
		{client, "v1.2.3-rc1", false},
		{client, "v1.2.3+build", false},
		{client, "", false},
		{"rattle-toolchain", version, false},
		{"editors", version, false},
	}

	for _, c := range cases {
		if got := release.ValidEntry(c.name, c.version); got != c.want {
			t.Errorf("ValidEntry(%q, %q) = %v, want %v", c.name, c.version, got, c.want)
		}
	}
}

func TestParseReplace(t *testing.T) {
	t.Parallel()

	good := `{"kind":"replace","index":4,"name":"rattle-toolchain","version":"3237c14",` +
		`"by":"rattlery/rattle-toolchain@0.1.0","reason":"now a package","time":"2026-12-21T10:00:00Z"}`

	rep, err := release.ParseReplace([]byte(good))
	if err != nil || rep.Index != 4 || rep.By != "rattlery/rattle-toolchain@0.1.0" {
		t.Fatalf("got %+v, %v", rep, err)
	}

	bad := map[string]string{
		"kind":     `{"kind":"release","index":4,"name":"n","version":"v","by":"a/b@1.0.0","reason":"","time":""}`,
		"index":    `{"kind":"replace","index":-1,"name":"n","version":"v","by":"a/b@1.0.0","reason":"","time":""}`,
		"name":     `{"kind":"replace","index":1,"name":"","version":"v","by":"a/b@1.0.0","reason":"","time":""}`,
		"version":  `{"kind":"replace","index":1,"name":"n","version":"","by":"a/b@1.0.0","reason":"","time":""}`,
		"by form":  `{"kind":"replace","index":1,"name":"n","version":"v","by":"a/b","reason":"","time":""}`,
		"by name":  `{"kind":"replace","index":1,"name":"n","version":"v","by":"B@1.0.0","reason":"","time":""}`,
		"by ver":   `{"kind":"replace","index":1,"name":"n","version":"v","by":"a/b@1.0","reason":"","time":""}`,
		"unknown":  `{"kind":"replace","index":1,"name":"n","version":"v","by":"a/b@1.0.0","reason":"","time":"","x":1}`,
		"trailing": good + ` {}`,
		"not json": `replace`,
	}

	for name, line := range bad {
		_, err := release.ParseReplace([]byte(line))
		if !errors.Is(err, release.ErrReplace) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
