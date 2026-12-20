package hybrid_test

import (
	"bytes"
	"errors"
	"regexp"
	"slices"
	"testing"

	"github.com/rattlery/core/hybrid"
)

var hexID = regexp.MustCompile(`^[0-9a-f]{64}$`)

func wantCode(t *testing.T, err, want error) {
	t.Helper()

	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func refusals(f *testing.F, kind string) []map[string]any {
	f.Helper()

	var vec refusalVectors

	load(f, "refuse.json", &vec)

	return slices.DeleteFunc(
		vec.Cases,
		func(tcase map[string]any) bool { return text(tcase, "op") != kind },
	)
}

func envelopeSeeds(f *testing.F) envelopeVectors {
	f.Helper()

	var vec envelopeVectors

	load(f, "envelope.json", &vec)

	return vec
}

func FuzzParsePublicKey(f *testing.F) {
	for _, tcase := range refusals(f, "parse_public_key") {
		f.Add(unb64(f, "public_key", text(tcase, "public_key")))
	}

	for _, key := range envelopeSeeds(f).Keys {
		f.Add(unb64(f, key.Name, key.Pub))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := hybrid.ParsePublicKey(data)
		if err != nil {
			wantCode(t, err, hybrid.ErrBadPublicKey)

			return
		}

		text, err := key.MarshalText()
		if err != nil || !bytes.Equal(key.Bytes(), data) || !hexID.MatchString(key.ID()) {
			t.Fatalf("accepted key does not round trip: %v", err)
		}

		var back hybrid.PublicKey

		err = back.UnmarshalText(text)
		if err != nil || back.ID() != key.ID() {
			t.Fatalf("text does not round trip: %v", err)
		}
	})
}

func FuzzUnmarshalText(f *testing.F) {
	for _, tcase := range refusals(f, "unmarshal_text") {
		f.Add([]byte(text(tcase, "text")))
	}

	for _, key := range envelopeSeeds(f).Keys {
		f.Add([]byte(key.Pub))
	}

	f.Fuzz(func(t *testing.T, text []byte) {
		var key hybrid.PublicKey

		err := key.UnmarshalText(text)
		if err != nil {
			wantCode(t, err, hybrid.ErrBadPublicKey)

			if key.Bytes() != nil {
				t.Fatal("a refused text changed the key")
			}

			return
		}

		again, err := key.MarshalText()
		if err != nil || !bytes.Equal(again, text) {
			t.Fatalf("one key has two texts: %v", err)
		}
	})
}

func FuzzParseKeyFile(f *testing.F) {
	for _, tcase := range refusals(f, "parse_key_file") {
		f.Add([]byte(text(tcase, "text")))
	}

	var vec keyFileVectors

	load(f, "keyfile.json", &vec)

	for _, tcase := range vec.Cases {
		f.Add([]byte(tcase.Text))
	}

	f.Fuzz(func(t *testing.T, text []byte) {
		signer, err := hybrid.ParseKeyFile(text)
		if err != nil {
			wantCode(t, err, hybrid.ErrBadKeyFile)

			return
		}

		if len(text) != 120 || !hexID.MatchString(signer.Public().ID()) {
			t.Fatalf("accepted a key file of %d bytes", len(text))
		}
	})
}

func contextByte(text string) (byte, bool) {
	context, ok := contextOf(text)

	return byte(context), ok
}

func seedVerify(f *testing.F) {
	f.Helper()

	for _, tcase := range refusals(f, "verify") {
		if context, ok := contextByte(text(tcase, fieldCtx)); ok {
			f.Add(unb64(f, "signature", text(tcase, "signature")), context,
				unb64(f, "message", text(tcase, fieldMsg)))
		}
	}

	for _, tcase := range envelopeSeeds(f).Cases { //nolint:gocritic // a copy of a test vector is harmless
		if context, ok := contextByte(tcase.Context); ok {
			f.Add(
				unb64(f, tcase.Name, tcase.Signature),
				context,
				unb64(f, tcase.Name, tcase.Message),
			)
		}
	}
}

func FuzzVerify(f *testing.F) {
	seedVerify(f)

	signer := newSigner(f, "fuzz verify")

	f.Fuzz(func(t *testing.T, signature []byte, context byte, message []byte) {
		err := hybrid.Verify(signer.Public(), hybrid.Context(context), message, signature)

		switch {
		case err == nil:
			if len(signature) != 3373 || context < 1 || context > 6 {
				t.Fatalf(
					"accepted a signature of %d bytes under context %d",
					len(signature),
					context,
				)
			}
		case context < 1 || context > 6:
			wantCode(t, err, hybrid.ErrBadContext)
		case len(signature) != 3373:
			wantCode(t, err, hybrid.ErrBadSignature)
		default:
			wantCode(t, err, hybrid.ErrInvalidSignature)
		}
	})
}

func FuzzVerifyLabel(f *testing.F) {
	for _, tcase := range refusals(f, "verify") {
		if _, ok := contextByte(text(tcase, fieldCtx)); !ok {
			f.Add(unb64(f, "signature", text(tcase, "signature")), text(tcase, fieldCtx),
				unb64(f, "message", text(tcase, fieldMsg)))
		}
	}

	signer := newSigner(f, "fuzz verify label")

	f.Fuzz(func(t *testing.T, signature []byte, label string, message []byte) {
		err := hybrid.TwinVerify(signer.Public(), []byte(label), message, signature)

		switch {
		case err == nil:
			t.Fatal("accepted a signature of another key")
		case len(label) > 255:
			wantCode(t, err, hybrid.ErrBadContext)
		case len(signature) != 3373:
			wantCode(t, err, hybrid.ErrBadSignature)
		default:
			wantCode(t, err, hybrid.ErrInvalidSignature)
		}
	})
}

func seedOpen(f *testing.F) {
	f.Helper()

	for _, tcase := range refusals(f, "open") {
		if context, ok := contextByte(text(tcase, fieldCtx)); ok {
			f.Add(
				[]byte(text(tcase, "envelope")),
				unb64(f, "message", text(tcase, fieldMsg)),
				uint(7),
				context,
			)
		}
	}

	for _, tcase := range envelopeSeeds(f).Cases { //nolint:gocritic // a copy of a test vector is harmless
		if context, ok := contextByte(tcase.Context); ok {
			f.Add([]byte(tcase.Envelope), unb64(f, tcase.Name, tcase.Message), uint(7), context)
		}
	}
}

func FuzzOpen(f *testing.F) {
	seedOpen(f)

	signer := newSigner(f, "fuzz open")
	lookup := func(id string) (hybrid.PublicKey, bool) {
		return signer.Public(), id == signer.Public().ID()
	}

	f.Fuzz(func(t *testing.T, envelope, message []byte, spot uint, context byte) {
		_, err := hybrid.Open(lookup, hybrid.Context(context), message, envelope)
		if err == nil && !bytes.HasPrefix(envelope, []byte(`{"format":1,"key":"`)) {
			t.Fatal("accepted an envelope of the wrong form")
		}

		if context < 1 || context > 6 {
			wantCode(t, err, hybrid.ErrBadContext)
		}

		signed := hybrid.Context(1 + context%6)

		sealed, err := hybrid.Seal(signer, signed, message)
		if err != nil {
			t.Fatal(err)
		}

		_, err = hybrid.Open(lookup, signed, message, sealed)
		if err != nil {
			t.Fatalf("own envelope refused: %v", err)
		}

		changed := bytes.Clone(sealed)
		changed[spot%uint(len(changed))] ^= byte(1 + spot/uint(len(changed))%255)

		_, err = hybrid.Open(lookup, signed, message, changed)
		if err == nil {
			t.Fatal("accepted an envelope with one byte changed")
		}

		longer := append(bytes.Clone(message), 0)

		_, err = hybrid.Open(lookup, signed, longer, sealed)
		if err == nil {
			t.Fatal("accepted a changed message")
		}
	})
}

func FuzzOpenLabel(f *testing.F) {
	for _, tcase := range refusals(f, "open") {
		if _, ok := contextByte(text(tcase, fieldCtx)); !ok {
			f.Add([]byte(text(tcase, "envelope")), text(tcase, fieldCtx),
				unb64(f, "message", text(tcase, fieldMsg)))
		}
	}

	for _, tcase := range envelopeSeeds(f).Cases { //nolint:gocritic // a copy of a test vector is harmless
		if _, ok := contextByte(tcase.Context); !ok {
			f.Add([]byte(tcase.Envelope), tcase.Context, unb64(f, tcase.Name, tcase.Message))
		}
	}

	signer := newSigner(f, "fuzz open label")
	lookup := func(id string) (hybrid.PublicKey, bool) {
		return signer.Public(), id == signer.Public().ID()
	}

	f.Fuzz(func(t *testing.T, envelope []byte, label string, message []byte) {
		_, err := hybrid.TwinOpen(lookup, []byte(label), message, envelope)
		if len(label) > 255 {
			wantCode(t, err, hybrid.ErrBadContext)
		}

		if err == nil && !bytes.HasPrefix(envelope, []byte(`{"format":1,"key":"`)) {
			t.Fatal("accepted an envelope of the wrong form")
		}
	})
}
