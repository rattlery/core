package canon_test

import (
	"bytes"
	"testing"

	"github.com/rattlery/core/canon"
)

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"a":[1,true,"x"],"b":{}}`))
	f.Add([]byte("[]"))

	f.Fuzz(func(t *testing.T, data []byte) {
		val, err := canon.Parse(data, canon.MaxInput)
		if err != nil {
			if asCode(err) == "not a canon error" || val.Kind != 0 {
				t.Fatalf("bad refusal %val", err)
			}

			return
		}

		out, err := canon.Encode(val, canon.MaxInput)
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("round trip gave %q, %val for %q", out, err, data)
		}
	})
}

func FuzzDecodeBase64(f *testing.F) {
	f.Add("Zm9v")
	f.Add("Zg==")

	f.Fuzz(func(t *testing.T, text string) {
		data, err := canon.DecodeBase64(text)
		if err != nil {
			if asCode(err) != "BASE64" || data != nil {
				t.Fatalf("bad refusal %val", err)
			}

			return
		}

		if canon.EncodeBase64(data) != text {
			t.Fatalf("round trip changed %q", text)
		}
	})
}
