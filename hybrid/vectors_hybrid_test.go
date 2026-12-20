package hybrid_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/rattlery/core/hybrid"
)

func codeOf(tb testing.TB, err error) string {
	tb.Helper()

	if err == nil {
		return ""
	}

	for _, code := range codes() {
		if err.Error() == code {
			return code
		}
	}

	tb.Fatalf("error %q is not in the contract", err)

	return ""
}

func unhex(tb testing.TB, text string) []byte {
	tb.Helper()

	out, err := hex.DecodeString(text)
	if err != nil {
		tb.Fatal(err)
	}

	return out
}

//nolint:ireturn // the contract returns the interface
func fromHexSeed(
	tb testing.TB,
	seedHex string,
) hybrid.Signer { //nolint:ireturn // the contract returns the interface
	tb.Helper()

	signer, err := hybrid.FromSeed(unhex(tb, seedHex))
	if err != nil {
		tb.Fatal(err)
	}

	return signer
}

func TestEd25519Rules(t *testing.T) {
	t.Parallel()

	var vec edVectors

	load(t, "ed25519.json", &vec)

	for i := range vec.Cases {
		tcase := &vec.Cases[i]

		got := hybrid.CheckEd25519(
			unhex(t, tcase.PublicKey),
			unhex(t, tcase.Message),
			unhex(t, tcase.Signature),
		)
		if got != tcase.Valid {
			t.Errorf("%s: got %v, want %v", tcase.Name, got, tcase.Valid)
		}
	}
}

func TestRFCCase(t *testing.T) {
	t.Parallel()

	var vec rfcVector

	load(t, "rfc10073.json", &vec)

	pub, err := hybrid.ParsePublicKey(unb64(t, "pk", vec.PK))
	if err != nil {
		t.Fatal(err)
	}

	msg, ctx := unb64(t, "m", vec.M), string(unb64(t, "ctx", vec.Ctx))
	plain, withCtx := unb64(t, "s", vec.S), unb64(t, "sWithContext", vec.SWithContext)

	if hybrid.Verify(pub, "", msg, plain) != nil || hybrid.Verify(pub, ctx, msg, withCtx) != nil {
		t.Error("the RFC signatures must verify")
	}

	if hybrid.Verify(pub, ctx, msg, plain) == nil || hybrid.Verify(pub, "", msg, withCtx) == nil {
		t.Error("the RFC signatures must fail under the other context")
	}

	signer, err := hybrid.FromSeed(unb64(t, "sk", vec.SK))
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(signer.Public().Bytes(), pub.Bytes()) {
		t.Error("seed gives another public key")
	}

	sig, err := hybrid.Sign(signer, ctx, msg)
	if err != nil || !bytes.Equal(sig[len(sig)-64:], withCtx[len(withCtx)-64:]) {
		t.Errorf("signature differs in the Ed25519 half: %v", err)
	}
}

func TestEnvelopeCases(t *testing.T) {
	t.Parallel()

	var vec envelopeVectors

	load(t, "envelope.json", &vec)

	signers := map[string]hybrid.Signer{}
	pubs := map[string]hybrid.PublicKey{}

	for _, key := range vec.Keys {
		signer := fromHexSeed(t, key.Seed)
		signers[key.Name] = signer

		sameKey := bytes.Equal(signer.Public().Bytes(), unb64(t, key.Name, key.Pub))
		if !sameKey || signer.Public().ID() != key.ID {
			t.Errorf("key %s: public key or id differs", key.Name)
		}

		pubs[key.ID] = signer.Public()
	}

	lookup := func(id string) (hybrid.PublicKey, bool) {
		key, ok := pubs[id]

		return key, ok
	}

	for _, tcase := range vec.Cases {
		msg, sig := unb64(t, tcase.Name, tcase.Message), unb64(t, tcase.Name, tcase.Signature)
		pub := signers[tcase.Key].Public()

		verr := hybrid.Verify(pub, tcase.Context, msg, sig)
		if verr != nil {
			t.Errorf("%s: verify: %v", tcase.Name, verr)
		}

		_, oerr := hybrid.Open(lookup, tcase.Context, msg, []byte(tcase.Envelope))
		if oerr != nil {
			t.Errorf("%s: open: %v", tcase.Name, oerr)
		}

		own, err := hybrid.Sign(signers[tcase.Key], tcase.Context, msg)
		if err != nil || !bytes.Equal(own[len(own)-64:], sig[len(sig)-64:]) {
			t.Errorf("%s: own signature differs in the Ed25519 half: %v", tcase.Name, err)
		}
	}
}

func TestKeyFileCases(t *testing.T) {
	t.Parallel()

	var vec keyFileVectors

	load(t, "keyfile.json", &vec)

	for _, tcase := range vec.Cases {
		text, err := hybrid.FormatKeyFile(unhex(t, tcase.Seed))
		if err != nil || string(text) != tcase.Text {
			t.Errorf("%s: format gave %q, %v", tcase.Name, text, err)
		}

		parsed, err := hybrid.ParseKeyFile([]byte(tcase.Text))
		if err != nil ||
			!bytes.Equal(parsed.Public().Bytes(), fromHexSeed(t, tcase.Seed).Public().Bytes()) {
			t.Errorf("%s: parse gave %v", tcase.Name, err)
		}
	}
}

//nolint:wrapcheck // the errors under test are returned as they are
func runRefusal(t *testing.T, tcase map[string]any) error {
	t.Helper()

	var err error

	switch text(tcase, "op") {
	case "from_seed":
		_, err = hybrid.FromSeed(unhex(t, text(tcase, "seed")))
	case "parse_public_key":
		_, err = hybrid.ParsePublicKey(unb64(t, "public_key", text(tcase, "public_key")))
	case "sign":
		err = refuseSign(t, tcase)
	case "verify":
		err = refuseVerify(t, tcase)
	case "open":
		err = refuseOpen(t, tcase)
	case "unmarshal_text":
		var key hybrid.PublicKey

		err = key.UnmarshalText([]byte(text(tcase, "text")))
	case "parse_key_file":
		_, err = hybrid.ParseKeyFile([]byte(text(tcase, "text")))
	default:
		t.Fatalf("unknown op in %v", tcase["name"])
	}

	return err
}

//nolint:wrapcheck // the errors under test are returned as they are
func refuseSign(t *testing.T, tcase map[string]any) error {
	t.Helper()

	signer, err := hybrid.FromSeed(unhex(t, text(tcase, "seed")))
	if err != nil {
		return err
	}

	_, err = hybrid.Sign(signer, text(tcase, fieldCtx), unb64(t, "message", text(tcase, fieldMsg)))

	return err
}

//nolint:wrapcheck // the errors under test are returned as they are
func refuseVerify(t *testing.T, tcase map[string]any) error {
	t.Helper()

	pub, err := hybrid.ParsePublicKey(unb64(t, "public_key", text(tcase, "public_key")))
	if err != nil {
		t.Fatalf("%v: %v", tcase["name"], err)
	}

	return hybrid.Verify(pub, text(tcase, fieldCtx), unb64(t, "message", text(tcase, fieldMsg)),
		unb64(t, "signature", text(tcase, "signature")))
}

//nolint:wrapcheck // the errors under test are returned as they are
func refuseOpen(t *testing.T, tcase map[string]any) error {
	t.Helper()

	var raw map[string]string

	rawKeys, err := json.Marshal(tcase["keys"])
	if err == nil {
		err = json.Unmarshal(rawKeys, &raw)
	}

	if err != nil {
		t.Fatal(err)
	}

	lookup := func(id string) (hybrid.PublicKey, bool) {
		encoded, ok := raw[id]
		if !ok {
			return hybrid.PublicKey{}, false
		}

		key, perr := hybrid.ParsePublicKey(unb64(t, "key", encoded))
		if perr != nil {
			t.Fatal(perr)
		}

		return key, true
	}

	_, err = hybrid.Open(
		lookup,
		text(tcase, fieldCtx),
		unb64(t, "message", text(tcase, fieldMsg)),
		[]byte(text(tcase, "envelope")),
	)

	return err
}

func TestRefusals(t *testing.T) {
	t.Parallel()

	var vec refusalVectors

	load(t, "refuse.json", &vec)

	for _, tcase := range vec.Cases {
		t.Run(text(tcase, "op")+"/"+text(tcase, "name"), func(t *testing.T) {
			t.Parallel()

			err := runRefusal(t, tcase)
			if got := codeOf(t, err); got != text(tcase, "code") {
				t.Errorf("got %q, want %q", got, text(tcase, "code"))
			}
		})
	}
}
