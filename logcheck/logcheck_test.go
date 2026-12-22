package logcheck_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/logcheck"
	"github.com/rattlery/core/witness"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type memLog struct {
	stored  []tlog.Hash
	records [][]byte
}

func (m *memLog) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indexes))
	for i, idx := range indexes {
		out[i] = m.stored[idx]
	}

	return out, nil
}

func (m *memLog) add(t *testing.T, record []byte) {
	t.Helper()

	hashes, err := tlog.StoredHashes(int64(len(m.records)), record, m)
	if err != nil {
		t.Fatal(err)
	}

	m.stored = append(m.stored, hashes...)
	m.records = append(m.records, record)
}

func (m *memLog) point(t *testing.T, size int64) logcheck.Checkpoint {
	t.Helper()

	root, err := tlog.TreeHash(size, m)
	if err != nil {
		t.Fatal(err)
	}

	return logcheck.Checkpoint{Root: root, Size: size}
}

type hub struct {
	signer hybrid.Signer
	log    *memLog
	keys   logcheck.Keys
	seed   []byte
}

func newHub(t *testing.T) *hub {
	t.Helper()

	seed, signer, err := hybrid.Generate()
	if err != nil {
		t.Fatal(err)
	}

	keys, err := logcheck.NewKeys(signer.Public())
	if err != nil {
		t.Fatal(err)
	}

	return &hub{
		signer: signer,
		seed:   seed,
		keys:   keys,
		log:    &memLog{stored: nil, records: nil},
	}
}

func (h *hub) noteSigner( //nolint:ireturn // the signer type is an interface
	t *testing.T,
) note.Signer {
	t.Helper()

	edSeed := h.seed[len(h.seed)-ed25519.SeedSize:]
	priv := ed25519.NewKeyFromSeed(edSeed)
	pub := priv[ed25519.SeedSize:]

	sum := sha256.Sum256(append([]byte(logcheck.Origin+"\n"), append([]byte{1}, pub...)...))
	skey := fmt.Sprintf("PRIVATE+KEY+%s+%s+%s", logcheck.Origin, hex.EncodeToString(sum[:4]),
		base64.StdEncoding.EncodeToString(append([]byte{1}, edSeed...)))

	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}

	return signer
}

func (h *hub) record(t *testing.T, line string) []byte {
	t.Helper()

	env, err := hybrid.Seal(h.signer, hybrid.ContextStatement, []byte(line))
	if err != nil {
		t.Fatal(err)
	}

	return append([]byte(line+"\n"), env...)
}

func (h *hub) checkpoint(t *testing.T, size int64, hybridLine string) []byte {
	t.Helper()

	point := h.log.point(t, size)
	text := fmt.Sprintf(
		"%s\n%d\n%s\n",
		logcheck.Origin,
		size,
		base64.StdEncoding.EncodeToString(point.Root[:]),
	)

	body, err := note.Sign(&note.Note{Text: text, Sigs: nil, UnverifiedSigs: nil}, h.noteSigner(t))
	if err != nil {
		t.Fatal(err)
	}

	switch hybridLine {
	case "good", "bad":
		sig, signErr := hybrid.Sign(h.signer, hybrid.ContextCheckpoint, []byte(text))
		if signErr != nil {
			t.Fatal(signErr)
		}

		if hybridLine == "bad" {
			sig[len(sig)-1] ^= 1
		}

		prefix, decodeErr := hex.DecodeString(h.signer.Public().ID()[:8])
		if decodeErr != nil {
			t.Fatal(decodeErr)
		}

		body = append(body, "— rattlery.dev/log-hybrid "+
			base64.StdEncoding.EncodeToString(append(prefix, sig...))+"\n"...)
	default:
	}

	return body
}

const entryLine = `{"kind":"publish","name":"acme/lib","version":"1.0.0","sha256":"sha256:abcd",` +
	`"claims_sha256":"sha256:ef","time":"2026-12-21T00:00:00Z","publisher":{"ci":"x"},"size":12}`

var noPolicy witness.Policy //nolint:gochecknoglobals // the zero policy asks for nothing

func filled(t *testing.T, count int) *hub {
	t.Helper()

	h := newHub(t) //nolint:varnamelen // a short test name

	for i := range count {
		line := strings.Replace(entryLine, "1.0.0", fmt.Sprintf("1.0.%d", i), 1)
		h.log.add(t, h.record(t, line))
	}

	return h
}

func TestOpenAcceptsASignedCheckpoint(t *testing.T) {
	t.Parallel()

	h := filled(t, 5)

	for _, mode := range []string{"good", "none"} {
		point, err := logcheck.Open(h.checkpoint(t, 5, mode), h.keys, noPolicy)
		if err != nil || point != h.log.point(t, 5) {
			t.Errorf("%s: %v, %+v", mode, err, point)
		}
	}
}

func TestOpenRefusesABadHybridLine(t *testing.T) {
	t.Parallel()

	h := filled(t, 3)

	_, err := logcheck.Open(h.checkpoint(t, 3, "bad"), h.keys, noPolicy)
	if !errors.Is(err, logcheck.ErrInvalid) {
		t.Fatalf("tampered hybrid line: %v", err)
	}
}

func TestOpenRefusesAnotherHubKey(t *testing.T) {
	t.Parallel()

	h, other := filled(t, 3), newHub(t)

	_, err := logcheck.Open(h.checkpoint(t, 3, "good"), other.keys, noPolicy)
	if !errors.Is(err, logcheck.ErrInvalid) {
		t.Fatalf("another hub key: %v", err)
	}
}

func TestOpenAppliesTheWitnessPolicy(t *testing.T) {
	t.Parallel()

	h := filled(t, 3) //nolint:varnamelen // a short test name

	pub, _, genErr := ed25519.GenerateKey(nil)
	if genErr != nil {
		t.Fatal(genErr)
	}

	sum := sha256.Sum256(append([]byte("w.test/one\n\x04"), pub...))
	vkey := "w.test/one+" + hex.EncodeToString(sum[:4]) + "+" +
		base64.StdEncoding.EncodeToString(append([]byte{4}, pub...))

	policy, err := witness.FromRoot([]string{vkey}, 1)
	if err != nil {
		t.Fatal(err)
	}

	_, err = logcheck.Open(h.checkpoint(t, 3, "good"), h.keys, policy)
	if !errors.Is(err, logcheck.ErrInvalid) || !errors.Is(err, witness.ErrUnmet) {
		t.Fatalf("no cosignature: %v", err)
	}
}

func TestNoteKeyOfTheZeroKey(t *testing.T) {
	t.Parallel()

	_, err := logcheck.NoteKey(hybrid.PublicKey{})
	if !errors.Is(err, logcheck.ErrNoKey) {
		t.Fatalf("zero key: %v", err)
	}

	_, err = logcheck.Open(
		nil,
		logcheck.Keys{Note: nil, Hybrid: hybrid.PublicKey{}, Below: 0},
		noPolicy,
	)
	if !errors.Is(err, logcheck.ErrNoKey) {
		t.Fatalf("empty keys: %v", err)
	}
}

func proofOf(t *testing.T, h *hub, index, size int64) []tlog.Hash {
	t.Helper()

	proof, err := tlog.ProveRecord(size, index, h.log)
	if err != nil {
		t.Fatal(err)
	}

	return proof
}

var want = logcheck.Want{ //nolint:gochecknoglobals // a fixed test value
	Name:    "acme/lib",
	Version: "1.0.2",
	SHA256:  "ABCD",
	Size:    12,
}

func TestCheckEntryAcceptsAnIncludedRecord(t *testing.T) {
	t.Parallel()

	h := filled(t, 7) //nolint:varnamelen // a short test name
	point := h.log.point(t, 7)

	entry, err := logcheck.CheckEntry(
		point,
		2,
		h.log.records[2],
		proofOf(t, h, 2, 7),
		h.signer.Public(),
		want,
	)
	if err != nil || entry.Version != "1.0.2" {
		t.Fatalf("entry: %v, %+v", err, entry)
	}
}

func TestCheckEntryRefusals(t *testing.T) { //nolint:funlen // a table of cases
	t.Parallel()

	h := filled(t, 7) //nolint:varnamelen // a short test name
	point := h.log.point(t, 7)
	proof := proofOf(t, h, 2, 7)
	key := h.signer.Public()
	other := newHub(t)

	cases := map[string]func() error{
		"beyond the checkpoint": func() error {
			_, err := logcheck.CheckEntry(point, 7, h.log.records[2], proof, key, want)

			return err //nolint:wrapcheck // a test closure passes the error on
		},
		"wrong record for the proof": func() error {
			_, err := logcheck.CheckEntry(point, 2, h.log.records[3], proof, key, want)

			return err //nolint:wrapcheck // a test closure passes the error on
		},
		"signed by another key": func() error {
			_, err := logcheck.CheckEntry(
				point,
				2,
				h.log.records[2],
				proof,
				other.signer.Public(),
				want,
			)

			return err //nolint:wrapcheck // a test closure passes the error on
		},
		"no signature": func() error {
			_, err := logcheck.CheckEntry(point, 2, []byte(entryLine), proof, key, want)

			return err //nolint:wrapcheck // a test closure passes the error on
		},
		"another version": func() error {
			other := want
			other.Version = "1.0.3"
			_, err := logcheck.CheckEntry(point, 2, h.log.records[2], proof, key, other)

			return err //nolint:wrapcheck // a test closure passes the error on
		},
		"another size": func() error {
			other := want
			other.Size = 13
			_, err := logcheck.CheckEntry(point, 2, h.log.records[2], proof, key, other)

			return err //nolint:wrapcheck // a test closure passes the error on
		},
		"short proof": func() error {
			_, err := logcheck.CheckEntry(point, 2, h.log.records[2], proof[1:], key, want)

			return err //nolint:wrapcheck // a test closure passes the error on
		},
	}

	for name, run := range cases {
		err := run()
		if !errors.Is(err, logcheck.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	unsized := want
	unsized.Size = -1

	_, err := logcheck.CheckEntry(point, 2, h.log.records[2], proof, key, unsized)
	if err != nil {
		t.Errorf("size not compared: %v", err)
	}
}

func TestParseEntryRefusesUnknownFieldsAndTrailingData(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		strings.Replace(entryLine, `"size":12`, `"size":12,"extra":1`, 1),
		entryLine + entryLine,
		"not json",
	} {
		_, err := logcheck.ParseEntry([]byte(line))
		if !errors.Is(err, logcheck.ErrInvalid) {
			t.Errorf("%.30s: %v", line, err)
		}
	}
}

func TestExtends(t *testing.T) {
	t.Parallel()

	h := filled(t, 9)
	small, big := h.log.point(t, 4), h.log.point(t, 9)

	proof := func() ([]tlog.Hash, error) {
		return tlog.ProveTree(9, 4, h.log)
	}
	never := func() ([]tlog.Hash, error) {
		t.Error("proof asked for")

		return nil, nil
	}

	var zero logcheck.Checkpoint

	for name, err := range map[string]error{
		"first sight": logcheck.Extends(zero, big, never),
		"same":        logcheck.Extends(big, big, never),
		"grown":       logcheck.Extends(small, big, proof),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	forked := big
	forked.Root[0] ^= 1

	for name, err := range map[string]error{
		"shrunk":       logcheck.Extends(big, small, never),
		"forked":       logcheck.Extends(big, forked, never),
		"forked grown": logcheck.Extends(small, forked, proof),
		"proof error":  logcheck.Extends(small, big, func() ([]tlog.Hash, error) { return nil, logcheck.ErrNoKey }),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDecodeHashes(t *testing.T) {
	t.Parallel()

	one := base64.StdEncoding.EncodeToString(make([]byte, 32))

	for name, body := range map[string]string{
		"lines": one + "\n" + one + "\n",
		"json":  `{"proof":["` + one + `","` + one + `"]}`,
	} {
		hashes, err := logcheck.DecodeHashes([]byte(body))
		if err != nil || len(hashes) != 2 {
			t.Errorf("%s: %v, %d hashes", name, err, len(hashes))
		}
	}

	for name, body := range map[string]string{
		"short hash": "AAAA",
		"bad json":   "{",
		"too long":   strings.Repeat(one+"\n", 65),
	} {
		_, err := logcheck.DecodeHashes([]byte(body))
		if !errors.Is(err, logcheck.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	hashes, err := logcheck.DecodeHashes(nil)
	if err != nil || len(hashes) != 0 {
		t.Errorf("empty: %v, %d", err, len(hashes))
	}
}

func TestPinRoundTrip(t *testing.T) {
	t.Parallel()

	h := filled(t, 3)
	point := h.log.point(t, 3)

	back, err := logcheck.ParsePin(point.Pin())
	if err != nil || back != point {
		t.Fatalf("round trip: %v, %+v", err, back)
	}

	none, err := logcheck.ParsePin(nil)
	if err != nil || none.Size != 0 {
		t.Fatalf("no pin: %v, %+v", err, none)
	}

	for _, bad := range []string{
		"3\n", "0\nAAAA\n", "x\n" + base64.StdEncoding.EncodeToString(make([]byte, 32)), "3\nAAAA\n",
	} {
		_, err = logcheck.ParsePin([]byte(bad))
		if !errors.Is(err, logcheck.ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestARetiredKeyStopsAtItsLimit(t *testing.T) {
	t.Parallel()

	hub := filled(t, 3)
	old := hub.keys
	old.Below = 2

	_, err := logcheck.Open(hub.checkpoint(t, 2, "good"), old, noPolicy)
	if err != nil {
		t.Fatal(err)
	}

	_, err = logcheck.Open(hub.checkpoint(t, 3, "good"), old, noPolicy)
	if !errors.Is(err, logcheck.ErrInvalid) {
		t.Errorf("checkpoint above the limit: %v", err)
	}

	record := hub.record(t, entryLine)

	_, err = old.OpenRecord(record, 1)
	if err != nil {
		t.Fatal(err)
	}

	_, err = old.OpenRecord(record, 2)
	if !errors.Is(err, logcheck.ErrInvalid) {
		t.Errorf("entry at the limit: %v", err)
	}

	_, err = hub.keys.OpenRecord(record, 2)
	if err != nil {
		t.Fatal(err)
	}
}
