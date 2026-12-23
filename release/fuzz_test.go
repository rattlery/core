package release_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/internal/bounds"
	"github.com/rattlery/core/release"
)

const grownRelease = 1 << 18

func FuzzParseRelease(f *testing.F) {
	sum := strings.Repeat("0a", 32)

	f.Add([]byte(sum + "  rtly.zip\n" + sum + "  rtly.tar.gz\n"))
	f.Add([]byte(
		`{"kind":"replace","name":"rtly","version":"v1.0.0","by":"a/b@1.0.0","reason":"x","index":1}`,
	))
	f.Add([]byte(sum + "  \xff\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		long := []byte(bounds.Grown(string(data), grownRelease))

		bounds.Check(t, len(long), func() {
			_, _ = release.ParseSums(long)    //nolint:errcheck // only time and memory count here
			_, _ = release.ParseReplace(long) //nolint:errcheck // only time and memory count here
		})

		replace, err := release.ParseReplace(data)
		if err == nil {
			bounds.RoundTrip(t, replace)
		}

		sums, err := release.ParseSums(data)
		if err != nil {
			return
		}

		var text []byte

		for _, name := range slices.Sorted(maps.Keys(sums)) {
			bounds.RoundTrip(t, name)
			text = append(text, sums[name]+"  "+name+"\n"...)
		}

		back, err := release.ParseSums(text)
		if err != nil || !maps.Equal(back, sums) {
			t.Fatalf("%q read back as %v, %v", text, back, err)
		}
	})
}
