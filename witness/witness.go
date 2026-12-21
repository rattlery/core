// Package witness decides whether a checkpoint carries enough witness cosignatures.
package witness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	cosigType   = 0x04
	cosigPQType = 0x06
	pqSep       = "|"
	maxNameLen  = 255
	cosigIDLen  = 4
	cosigTime   = 8
	cosigMaxLen = cosigIDLen + cosigTime + ed25519.SignatureSize
	vkeyParts   = 3
	linePrefix  = "— "
)

var (
	ErrKey    = errors.New("witness key is not valid")
	ErrQuorum = errors.New("witness quorum is not valid")
	ErrUnmet  = errors.New("not enough witness cosignatures")
)

type Key struct {
	pq   *mldsa.PublicKey
	name string
	id   []byte
	pub  ed25519.PublicKey
}

type Policy struct {
	keys   []Key
	quorum int
}

func ParseKey(vkey string) (Key, error) {
	none := Key{pq: nil, name: "", id: nil, pub: nil}
	edPart, pqPart, hasPQ := strings.Cut(vkey, pqSep)

	edKey, err := splitVKey(edPart, cosigType, ed25519.PublicKeySize)
	if err != nil {
		return none, err
	}

	key := Key{pq: nil, name: edKey.name, id: edKey.keyHash, pub: ed25519.PublicKey(edKey.pub)}
	if !hasPQ {
		return key, nil
	}

	pqKey, err := splitVKey(pqPart, cosigPQType, mldsa.MLDSA44PublicKeySize)
	if err != nil || pqKey.name != key.name {
		return none, fmt.Errorf("%w: ML-DSA part of %q", ErrKey, vkey)
	}

	key.pq, err = mldsa.NewPublicKey(mldsa.MLDSA44(), pqKey.pub)
	if err != nil {
		return none, fmt.Errorf("%w: ML-DSA key: %w", ErrKey, err)
	}

	return key, nil
}

type vkeyParsed struct {
	name    string
	keyHash []byte
	pub     []byte
}

func splitVKey(vkey string, typ byte, size int) (vkeyParsed, error) {
	none := vkeyParsed{name: "", keyHash: nil, pub: nil}

	parts := strings.SplitN(vkey, "+", vkeyParts)
	if len(parts) != vkeyParts || parts[0] == "" {
		return none, fmt.Errorf("%w: %q", ErrKey, vkey)
	}

	keyHash, err := hex.DecodeString(parts[1])
	if err != nil || len(keyHash) != cosigIDLen {
		return none, fmt.Errorf("%w: %q", ErrKey, vkey)
	}

	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(raw) != 1+size || raw[0] != typ {
		return none, fmt.Errorf("%w: %q", ErrKey, vkey)
	}

	if !bytes.Equal(keyID(parts[0], typ, raw[1:]), keyHash) {
		return none, fmt.Errorf("%w: id does not match %q", ErrKey, vkey)
	}

	return vkeyParsed{name: parts[0], keyHash: keyHash, pub: raw[1:]}, nil
}

func keyID(name string, typ byte, pub []byte) []byte {
	data := append([]byte(name+"\n"), typ)
	sum := sha256.Sum256(append(data, pub...))

	return sum[:cosigIDLen]
}

func parseKeys(vkeys []string) ([]Key, error) {
	seen := map[string]bool{}

	var keys []Key

	for _, vkey := range vkeys {
		vkey = strings.TrimSpace(vkey)
		if vkey == "" || seen[vkey] {
			continue
		}

		seen[vkey] = true

		key, err := ParseKey(vkey)
		if err != nil {
			return nil, err
		}

		keys = append(keys, key)
	}

	return keys, nil
}

// NewPolicy requires quorum cosignatures. A quorum of 0 means all the keys.
func NewPolicy(vkeys []string, quorum int) (Policy, error) {
	none := Policy{keys: nil, quorum: 0}

	keys, err := parseKeys(vkeys)
	if err != nil {
		return none, err
	}

	if quorum == 0 {
		quorum = len(keys)
	}

	if quorum < 1 && len(keys) > 0 || quorum > len(keys) {
		return none, fmt.Errorf("%w: %d of %d witnesses", ErrQuorum, quorum, len(keys))
	}

	return Policy{keys: keys, quorum: quorum}, nil
}

// FromRoot builds the policy of a root file. Required 0 asks for no cosignature.
func FromRoot(vkeys []string, required int) (Policy, error) {
	none := Policy{keys: nil, quorum: 0}

	keys, err := parseKeys(vkeys)
	if err != nil {
		return none, err
	}

	if required < 0 || required > len(keys) {
		return none, fmt.Errorf("%w: %d of %d witnesses", ErrQuorum, required, len(keys))
	}

	return Policy{keys: keys, quorum: required}, nil
}

func (p Policy) Active() bool { return p.quorum > 0 }

func (p Policy) Quorum() int { return p.quorum }

// Check reads the cosignature lines of a signed checkpoint note. text is the signed text.
func (p Policy) Check(body []byte, text string) error {
	if !p.Active() {
		return nil
	}

	_, sigs, found := bytes.Cut(body, []byte("\n\n"))
	if !found {
		return fmt.Errorf("%w: checkpoint is malformed", ErrUnmet)
	}

	lines := string(sigs)
	got := 0

	for _, key := range p.keys {
		if key.cosigned(lines, text) {
			got++
		}
	}

	if got < p.quorum {
		return fmt.Errorf("%w: the checkpoint has %d of the %d required", ErrUnmet, got, p.quorum)
	}

	return nil
}

func (k Key) cosigned(lines, text string) bool {
	stamp, found := k.edStamp(lines, text)
	if !found {
		return false
	}

	return k.pq == nil || k.pqValid(lines, text, stamp)
}

func (k Key) lines(lines string) [][]byte {
	want := linePrefix + k.name + " "

	var out [][]byte

	for line := range strings.SplitSeq(lines, "\n") {
		encoded, found := strings.CutPrefix(line, want)
		if !found {
			continue
		}

		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err == nil && len(raw) > cosigIDLen+cosigTime {
			out = append(out, raw)
		}
	}

	return out
}

func (k Key) edStamp(lines, text string) (uint64, bool) {
	for _, raw := range k.lines(lines) {
		if len(raw) != cosigMaxLen || !bytes.Equal(raw[:cosigIDLen], k.id) {
			continue
		}

		stamp := binary.BigEndian.Uint64(raw[cosigIDLen : cosigIDLen+cosigTime])
		msg := "cosignature/v1\ntime " + strconv.FormatUint(stamp, 10) + "\n" + text

		if ed25519.Verify(k.pub, []byte(msg), raw[cosigIDLen+cosigTime:]) {
			return stamp, true
		}
	}

	return 0, false
}

func (k Key) pqValid(lines, text string, stamp uint64) bool {
	msg, ok := pqMessage(k.name, stamp, text)
	if !ok {
		return false
	}

	pqID := keyID(k.name, cosigPQType, k.pq.Bytes())

	for _, raw := range k.lines(lines) {
		if !bytes.Equal(raw[:cosigIDLen], pqID) ||
			binary.BigEndian.Uint64(raw[cosigIDLen:cosigIDLen+cosigTime]) != stamp {
			continue
		}

		if mldsa.Verify(k.pq, msg, raw[cosigIDLen+cosigTime:], &mldsa.Options{Context: ""}) == nil {
			return true
		}
	}

	return false
}

func pqMessage(name string, stamp uint64, text string) ([]byte, bool) {
	lines := strings.Split(text, "\n")
	if len(lines) < vkeyParts || lines[0] == "" || len(lines[0]) > maxNameLen ||
		len(name) > maxNameLen {
		return nil, false
	}

	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil {
		return nil, false
	}

	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(root) != sha256.Size {
		return nil, false
	}

	out := []byte("subtree/v1\n\x00")
	out = append(out, byte(len(name))) //nolint:gosec // length is at most 255
	out = append(out, name...)
	out = binary.BigEndian.AppendUint64(out, stamp)
	out = append(out, byte(len(lines[0]))) //nolint:gosec // length is at most 255
	out = append(out, lines[0]...)
	out = binary.BigEndian.AppendUint64(out, 0)
	out = binary.BigEndian.AppendUint64(out, size)

	return append(out, root...), true
}
