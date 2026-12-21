package witness_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/witness"
)

const (
	stamp = 1700000000
	text  = "rattlery.dev/log\n3\n" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	body  = text + "\n" + "— hub AAAA\n"
)

type testWitness struct {
	name string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newWitness(t *testing.T, name string) testWitness {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return testWitness{name: name, priv: priv, pub: pub}
}

func (w testWitness) id() []byte {
	data := append([]byte(w.name+"\n"), 0x04)
	sum := sha256.Sum256(append(data, w.pub...))

	return sum[:4]
}

func (w testWitness) vkey() string {
	return w.name + "+" + hex.EncodeToString(w.id()) + "+" +
		base64.StdEncoding.EncodeToString(append([]byte{0x04}, w.pub...))
}

func (w testWitness) line() string {
	msg := "cosignature/v1\ntime 1700000000\n" + text
	raw := binary.BigEndian.AppendUint64(w.id(), stamp)
	raw = append(raw, ed25519.Sign(w.priv, []byte(msg))...)

	return "— " + w.name + " " + base64.StdEncoding.EncodeToString(raw) + "\n"
}

func signed(lines ...string) []byte {
	return []byte(body + strings.Join(lines, ""))
}

type pqWitness struct {
	pq *mldsa.PrivateKey
	ed testWitness
}

func newPQWitness(t *testing.T) pqWitness {
	t.Helper()

	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}

	return pqWitness{pq: priv, ed: newWitness(t, "w.test/pq")}
}

func (w pqWitness) pqID() []byte {
	data := append([]byte(w.ed.name+"\n"), 0x06)
	sum := sha256.Sum256(append(data, w.pq.PublicKey().Bytes()...))

	return sum[:4]
}

func (w pqWitness) vkey() string {
	return w.ed.vkey() + "|" + w.ed.name + "+" + hex.EncodeToString(w.pqID()) + "+" +
		base64.StdEncoding.EncodeToString(append([]byte{0x06}, w.pq.PublicKey().Bytes()...))
}

func (w pqWitness) pqLine(t *testing.T) string {
	t.Helper()

	parts := strings.Split(text, "\n")

	size, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	root, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("subtree/v1\n\x00")
	msg = append(msg, byte(len(w.ed.name))) //nolint:gosec // short test name
	msg = append(msg, w.ed.name...)
	msg = binary.BigEndian.AppendUint64(msg, stamp)
	msg = append(msg, byte(len(parts[0]))) //nolint:gosec // short test origin
	msg = append(msg, parts[0]...)
	msg = binary.BigEndian.AppendUint64(msg, 0)
	msg = binary.BigEndian.AppendUint64(msg, size)
	msg = append(msg, root...)

	sig, err := w.pq.Sign(rand.Reader, msg, &mldsa.Options{Context: ""})
	if err != nil {
		t.Fatal(err)
	}

	raw := append(binary.BigEndian.AppendUint64(w.pqID(), stamp), sig...)

	return "— " + w.ed.name + " " + base64.StdEncoding.EncodeToString(raw) + "\n"
}

func TestAllKeysRequiredByDefault(t *testing.T) {
	t.Parallel()

	first, second := newWitness(t, "w.test/one"), newWitness(t, "w.test/two")

	policy, err := witness.NewPolicy([]string{first.vkey(), second.vkey(), first.vkey()}, 0)
	if err != nil || policy.Quorum() != 2 {
		t.Fatalf("policy: %v, quorum %d", err, policy.Quorum())
	}

	err = policy.Check(signed(first.line(), second.line()), text)
	if err != nil {
		t.Fatal(err)
	}

	err = policy.Check(signed(first.line()), text)
	if !errors.Is(err, witness.ErrUnmet) || !strings.Contains(err.Error(), "1 of the 2") {
		t.Fatalf("one of two: %v", err)
	}
}

func TestNoKeysAsksForNothing(t *testing.T) {
	t.Parallel()

	policy, err := witness.NewPolicy(nil, 0)
	if err != nil || policy.Active() {
		t.Fatalf("policy: %v, active %v", err, policy.Active())
	}

	err = policy.Check(signed(), text)
	if err != nil {
		t.Fatal(err)
	}
}

func TestQuorumNeedsOnlyThatMany(t *testing.T) {
	t.Parallel()

	first, second := newWitness(t, "w.test/one"), newWitness(t, "w.test/two")

	policy, err := witness.NewPolicy([]string{first.vkey(), second.vkey()}, 1)
	if err != nil {
		t.Fatal(err)
	}

	err = policy.Check(signed(second.line()), text)
	if err != nil {
		t.Fatal(err)
	}
}

func TestForgedCosignatureIsRefused(t *testing.T) {
	t.Parallel()

	genuine, forger := newWitness(t, "w.test/one"), newWitness(t, "w.test/one")

	policy, err := witness.NewPolicy([]string{genuine.vkey()}, 0)
	if err != nil {
		t.Fatal(err)
	}

	err = policy.Check(signed(forger.line()), text)
	if !errors.Is(err, witness.ErrUnmet) {
		t.Fatalf("forged: %v", err)
	}

	err = policy.Check([]byte(text), text)
	if !errors.Is(err, witness.ErrUnmet) {
		t.Fatalf("no signature block: %v", err)
	}
}

func TestBadPolicyInputs(t *testing.T) {
	t.Parallel()

	wit := newWitness(t, "w.test/one")

	_, err := witness.NewPolicy([]string{wit.vkey()}, 2)
	if !errors.Is(err, witness.ErrQuorum) {
		t.Errorf("quorum above keys: %v", err)
	}

	_, err = witness.NewPolicy([]string{wit.vkey()}, -1)
	if !errors.Is(err, witness.ErrQuorum) {
		t.Errorf("negative quorum: %v", err)
	}

	_, err = witness.NewPolicy([]string{"not a key"}, 0)
	if !errors.Is(err, witness.ErrKey) {
		t.Errorf("bad key: %v", err)
	}

	_, err = witness.NewPolicy(
		[]string{strings.Replace(wit.vkey(), "w.test/one", "w.test/two", 1)},
		0,
	)
	if !errors.Is(err, witness.ErrKey) {
		t.Errorf("key id of another name: %v", err)
	}
}

func TestFromRootZeroRequiresNothing(t *testing.T) {
	t.Parallel()

	wit := newWitness(t, "w.test/one")

	policy, err := witness.FromRoot([]string{wit.vkey()}, 0)
	if err != nil || policy.Active() {
		t.Fatalf("policy: %v, active %v", err, policy.Active())
	}

	err = policy.Check(signed(), text)
	if err != nil {
		t.Fatal(err)
	}
}

func TestFromRootRequiresTheCount(t *testing.T) {
	t.Parallel()

	wit := newWitness(t, "w.test/one")

	policy, err := witness.FromRoot([]string{wit.vkey()}, 1)
	if err != nil || !policy.Active() {
		t.Fatalf("policy: %v, active %v", err, policy.Active())
	}

	err = policy.Check(signed(), text)
	if !errors.Is(err, witness.ErrUnmet) {
		t.Fatalf("no cosignature: %v", err)
	}

	err = policy.Check(signed(wit.line()), text)
	if err != nil {
		t.Fatal(err)
	}

	_, err = witness.FromRoot([]string{wit.vkey()}, 2)
	if !errors.Is(err, witness.ErrQuorum) {
		t.Errorf("required above keys: %v", err)
	}

	_, err = witness.FromRoot(nil, -1)
	if !errors.Is(err, witness.ErrQuorum) {
		t.Errorf("negative required: %v", err)
	}
}

func TestPQKeyNeedsBothSignatures(t *testing.T) {
	t.Parallel()

	wit := newPQWitness(t)

	policy, err := witness.NewPolicy([]string{wit.vkey()}, 0)
	if err != nil {
		t.Fatal(err)
	}

	err = policy.Check(signed(wit.ed.line(), wit.pqLine(t)), text)
	if err != nil {
		t.Fatalf("both signatures: %v", err)
	}

	err = policy.Check(signed(wit.ed.line()), text)
	if !errors.Is(err, witness.ErrUnmet) {
		t.Fatalf("Ed25519 only: %v", err)
	}

	other := newPQWitness(t)
	other.ed = wit.ed

	err = policy.Check(signed(wit.ed.line(), other.pqLine(t)), text)
	if !errors.Is(err, witness.ErrUnmet) {
		t.Fatalf("another ML-DSA key: %v", err)
	}
}

func TestPlainKeyIgnoresPQLines(t *testing.T) {
	t.Parallel()

	wit := newPQWitness(t)

	policy, err := witness.NewPolicy([]string{wit.ed.vkey()}, 0)
	if err != nil {
		t.Fatal(err)
	}

	err = policy.Check(signed(wit.ed.line(), wit.pqLine(t)), text)
	if err != nil {
		t.Fatal(err)
	}
}
