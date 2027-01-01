package hybrid_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	label       = "COMPSIG-MLDSA65-Ed25519-SHA512"
	prefix      = "CompositeAlgorithmSignatures2025"
	pubLen      = 1984
	sigLen      = 3373
	seedLen     = 64
	maxCtx      = 255
	envelopeLen = 4594
	rfcMsg      = "The quick brown fox jumps over the lazy dog."
	rfcCtx      = "The lethargic, colorless dog sat beneath the energetic, stationary fox."
	tick        = "\x60"
	fieldCtx    = "context"
	fieldMsg    = "message"
)

func contexts() []string {
	return []string{
		"rattlery.dev/statement/v1",
		"rattlery.dev/checkpoint/v1",
		"rattlery.dev/cosignature/v1",
		"rattlery.dev/tuf/v1",
		"rattlery.dev/queue-request/v1",
		"rattlery.dev/queue-answer/v1",
		"rattlery.dev/root/v1",
		"rattlery.dev/release/v1",
		"rattlery.dev/key-list/v1",
	}
}

func codes() []string {
	return []string{
		"bad_context", "bad_seed", "bad_public_key", "bad_signature",
		"bad_envelope", "unknown_key", "key_mismatch", "invalid_signature",
		"bad_signer", "bad_key_file",
	}
}

func opFields() map[string][]string {
	return map[string][]string{
		"from_seed":        {"seed"},
		"parse_public_key": {"public_key"},
		"sign":             {"seed", fieldCtx, fieldMsg},
		"verify":           {"public_key", fieldCtx, fieldMsg, "signature"},
		"open":             {"keys", fieldCtx, fieldMsg, "envelope"},
		"unmarshal_text":   {"text"},
		"parse_key_file":   {"text"},
	}
}

type rfcVector struct {
	Algorithm    string `json:"algorithm"`
	OID          string `json:"oid"`
	Source       string `json:"source"`
	M            string `json:"m"`
	Ctx          string `json:"ctx"`
	PK           string `json:"pk"`
	SK           string `json:"sk"`
	S            string `json:"s"`
	SWithContext string `json:"sWithContext"`
}

type keyVector struct {
	Name string `json:"name"`
	Seed string `json:"seed"`
	Pub  string `json:"pub"`
	ID   string `json:"id"`
}

type caseVector struct {
	Name      string `json:"name"`
	Key       string `json:"key"`
	Context   string `json:"context"`
	Message   string `json:"message"`
	Digest    string `json:"digest"`
	MPrime    string `json:"mprime"`
	Signature string `json:"signature"`
	Envelope  string `json:"envelope"`
}

type envelopeVectors struct {
	Source string       `json:"source"`
	Keys   []keyVector  `json:"keys"`
	Cases  []caseVector `json:"cases"`
}

type refusalVectors struct {
	Source string           `json:"source"`
	Cases  []map[string]any `json:"cases"`
}

func load(tb testing.TB, name string, into any) {
	tb.Helper()

	raw, err := fs.ReadFile(os.DirFS("../testdata/hybrid"), name)
	if err != nil {
		tb.Fatal(err)
	}

	err = json.Unmarshal(raw, into)
	if err != nil {
		tb.Fatalf("%s: %v", name, err)
	}
}

func unb64(tb testing.TB, what, text string) []byte {
	tb.Helper()

	out, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil {
		tb.Fatalf("%s: %v", what, err)
	}

	return out
}

func keyID(pub []byte) string {
	sum := sha256.Sum256(append([]byte("mldsa65-ed25519\n"), pub...))

	return hex.EncodeToString(sum[:])
}

func TestSpecNamesEveryContextAndCode(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../spec/hybrid.md")
	if err != nil {
		t.Fatal(err)
	}

	spec := string(raw)

	for _, word := range slices.Concat([]string{label, prefix}, contexts(), codes()) {
		if !strings.Contains(spec, tick+word+tick) {
			t.Errorf("spec does not name %q", word)
		}
	}
}

func TestRFCVector(t *testing.T) {
	t.Parallel()

	var vec rfcVector

	load(t, "rfc10073.json", &vec)

	if vec.Algorithm != "id-MLDSA65-Ed25519-SHA512" || vec.OID != "1.3.6.1.5.5.7.6.48" {
		t.Errorf("wrong algorithm %q %q", vec.Algorithm, vec.OID)
	}

	if !strings.HasPrefix(vec.Source, "https://www.rfc-editor.org/rfc/rfc10073") {
		t.Errorf("source %q", vec.Source)
	}

	if string(unb64(t, "m", vec.M)) != rfcMsg || string(unb64(t, "ctx", vec.Ctx)) != rfcCtx {
		t.Error("message or context differs from the RFC")
	}

	want := map[string]int{vec.PK: pubLen, vec.SK: seedLen, vec.S: sigLen, vec.SWithContext: sigLen}
	for text, size := range want {
		if got := len(unb64(t, "field", text)); got != size {
			t.Errorf("field length %d, want %d", got, size)
		}
	}
}

func checkKeys(t *testing.T, keys []keyVector) map[string]string {
	t.Helper()

	ids := map[string]string{}
	hexID := regexp.MustCompile(`^[0-9a-f]{64}$`)

	for _, key := range keys {
		pub := unb64(t, key.Name, key.Pub)
		seed, err := hex.DecodeString(key.Seed)

		if err != nil || len(seed) != seedLen || len(pub) != pubLen {
			t.Fatalf("key %s: bad seed or public key", key.Name)
		}

		if key.ID != keyID(pub) || !hexID.MatchString(key.ID) {
			t.Errorf("key %s: id does not match the public key", key.Name)
		}

		ids[key.Name] = key.ID
	}

	return ids
}

func checkCase(t *testing.T, tcase *caseVector, keyIDText string) {
	t.Helper()

	known := slices.Concat(contexts(), []string{"", strings.Repeat("c", maxCtx)})
	if !slices.Contains(known, tcase.Context) {
		t.Errorf("%s: context %q is not in the contract", tcase.Name, tcase.Context)
	}

	digest := sha512.Sum512(unb64(t, tcase.Name, tcase.Message))
	if tcase.Digest != hex.EncodeToString(digest[:]) {
		t.Errorf("%s: digest differs", tcase.Name)
	}

	ctxLen := byte(len(tcase.Context) & 0xff)
	rep := prefix + label + string([]byte{ctxLen}) + tcase.Context + string(digest[:])

	if tcase.MPrime != hex.EncodeToString([]byte(rep)) {
		t.Errorf("%s: M' differs", tcase.Name)
	}

	form := regexp.MustCompile(`^\{"format":1,"key":"[0-9a-f]{64}","sig":"[A-Za-z0-9+/]+=="\}$`)
	env := `{"format":1,"key":"` + keyIDText + `","sig":"` + tcase.Signature + `"}`
	sig := unb64(t, tcase.Name, tcase.Signature)

	shaped := form.MatchString(env) && len(env) == envelopeLen
	if len(sig) != sigLen || tcase.Envelope != env || !shaped {
		t.Errorf("%s: signature or envelope is malformed", tcase.Name)
	}
}

func TestEnvelopeVectors(t *testing.T) {
	t.Parallel()

	var vec envelopeVectors

	load(t, "envelope.json", &vec)

	if vec.Source == "" || len(vec.Keys) != 4 || len(vec.Cases) == 0 {
		t.Fatal("envelope.json is incomplete")
	}

	ids := checkKeys(t, vec.Keys)

	for i := range vec.Cases {
		checkCase(t, &vec.Cases[i], ids[vec.Cases[i].Key])
	}
}

type edCase struct {
	Name      string `json:"name"`
	PublicKey string `json:"key"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
	Valid     bool   `json:"valid"`
}

type edVectors struct {
	Source string   `json:"source"`
	Cases  []edCase `json:"cases"`
}

func wellFormedEd(tcase *edCase) bool {
	pub, errPub := hex.DecodeString(tcase.PublicKey)
	_, errMsg := hex.DecodeString(tcase.Message)
	sig, errSig := hex.DecodeString(tcase.Signature)

	return errPub == nil && errMsg == nil && errSig == nil && len(pub) == 32 && len(sig) == 64
}

func TestEd25519Vectors(t *testing.T) {
	t.Parallel()

	var vec edVectors

	load(t, "ed25519.json", &vec)

	if vec.Source == "" || len(vec.Cases) == 0 {
		t.Fatal("ed25519.json is incomplete")
	}

	names := map[string]bool{}
	valid := 0

	for i := range vec.Cases {
		tcase := &vec.Cases[i]

		if !wellFormedEd(tcase) || names[tcase.Name] {
			t.Errorf("%s: malformed or duplicate", tcase.Name)
		}

		names[tcase.Name] = true

		if tcase.Valid {
			valid++
		}
	}

	if valid == 0 || valid == len(vec.Cases) {
		t.Error("ed25519.json needs both accepted and refused cases")
	}
}

type keyFileCase struct {
	Name string `json:"name"`
	Seed string `json:"seed"`
	Text string `json:"text"`
}

type keyFileVectors struct {
	Source string        `json:"source"`
	Cases  []keyFileCase `json:"cases"`
}

func TestKeyFileVectors(t *testing.T) {
	t.Parallel()

	var vec keyFileVectors

	load(t, "keyfile.json", &vec)

	if vec.Source == "" || len(vec.Cases) == 0 {
		t.Fatal("keyfile.json is incomplete")
	}

	for _, tcase := range vec.Cases {
		seed, err := hex.DecodeString(tcase.Seed)
		if err != nil || len(seed) != seedLen {
			t.Errorf("%s: bad seed", tcase.Name)

			continue
		}

		want := "rattlery-key 1 mldsa65-ed25519 " + base64.StdEncoding.EncodeToString(seed) + "\n"
		if tcase.Text != want {
			t.Errorf("%s: text differs from the layout", tcase.Name)
		}
	}
}

func text(tcase map[string]any, field string) string {
	value, ok := tcase[field].(string)
	if !ok {
		return ""
	}

	return value
}

func checkRefusal(t *testing.T, tcase map[string]any, seen, used map[string]bool) {
	t.Helper()

	name, opName, code := text(tcase, "name"), text(tcase, "op"), text(tcase, "code")
	fields, known := opFields()[opName]

	if !known || name == "" {
		t.Errorf("case %q has op %q", name, opName)

		return
	}

	if seen[opName+"/"+name] {
		t.Errorf("duplicate case %s/%s", opName, name)
	}

	seen[opName+"/"+name] = true
	used[code] = true

	if !slices.Contains(codes(), code) {
		t.Errorf("%s/%s: code %q is not in the contract", opName, name, code)
	}

	for _, field := range fields {
		if _, ok := tcase[field]; !ok {
			t.Errorf("%s/%s: field %q is missing", opName, name, field)
		}
	}

	if len(tcase) != len(fields)+3 {
		t.Errorf("%s/%s: unexpected fields", opName, name)
	}
}

func TestRefusalVectors(t *testing.T) {
	t.Parallel()

	var vec refusalVectors

	load(t, "refuse.json", &vec)

	if vec.Source == "" || len(vec.Cases) == 0 {
		t.Fatal("refuse.json is incomplete")
	}

	seen := map[string]bool{}
	used := map[string]bool{}

	for _, tcase := range vec.Cases {
		checkRefusal(t, tcase, seen, used)
	}

	for _, code := range codes() {
		if !used[code] && code != "bad_signer" {
			t.Errorf("no refusal vector for %q", code)
		}
	}
}
