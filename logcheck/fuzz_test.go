package logcheck_test

import (
	"encoding/base64"
	"slices"
	"testing"

	"github.com/rattlery/core/internal/bounds"
	"github.com/rattlery/core/logcheck"
	"golang.org/x/mod/sumdb/tlog"
)

const grownLog = 1 << 18

func FuzzParseLog(f *testing.F) {
	hash := base64.StdEncoding.EncodeToString(make([]byte, len(tlog.Hash{})))

	f.Add([]byte(`{"kind":"publish","name":"a/b","version":"1.0.0","size":1}`))
	f.Add([]byte("7\n" + hash + "\n"))
	f.Add([]byte(hash + "\n\n " + hash))
	f.Add([]byte(`{"proof":["` + hash + `"]}`))
	f.Add([]byte("{\"name\":\"\xff\"}"))

	f.Fuzz(func(t *testing.T, data []byte) {
		long := []byte(bounds.Grown(string(data), grownLog))

		bounds.Check(t, len(long), func() {
			_, _ = logcheck.ParseEntry(long)   //nolint:errcheck // only time and memory count here
			_, _ = logcheck.ParsePin(long)     //nolint:errcheck // only time and memory count here
			_, _ = logcheck.DecodeHashes(long) //nolint:errcheck // only time and memory count here
		})

		entry, err := logcheck.ParseEntry(data)
		if err == nil {
			bounds.RoundTrip(t, entry)
		}

		checkPin(t, data)
		checkHashes(t, data)
	})
}

func checkPin(t *testing.T, data []byte) {
	t.Helper()

	pin, err := logcheck.ParsePin(data)
	if err != nil || pin.Size == 0 {
		return
	}

	back, err := logcheck.ParsePin(pin.Pin())
	if err != nil || back.Size != pin.Size || back.Root != pin.Root {
		t.Fatalf("%q read back as %+v, %v", pin.Pin(), back, err)
	}
}

func checkHashes(t *testing.T, data []byte) {
	t.Helper()

	hashes, err := logcheck.DecodeHashes(data)
	if err != nil {
		return
	}

	var text []byte
	for _, hash := range hashes {
		text = append(base64.StdEncoding.AppendEncode(text, hash[:]), '\n')
	}

	back, err := logcheck.DecodeHashes(text)
	if err != nil || !slices.Equal(back, hashes) {
		t.Fatalf("%q read back as %v, %v", text, back, err)
	}
}
