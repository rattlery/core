// Package logcheck verifies what the hub's transparency log serves: checkpoints, proofs and entries.
package logcheck

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/witness"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	Origin = "rattlery.dev/log"

	KindPublish = "publish"

	hybridName      = "rattlery.dev/log-hybrid"
	hybridSigPrefix = "— "
	hybridIDHex     = 8
	maxProof        = 64
	pinLines        = 2
	headLines       = 3
	rootLine        = 2
	sizeLine        = 1
	algEd25519      = 1
)

var (
	ErrInvalid  = errors.New("the log check failed")
	ErrNoKey    = errors.New("the hub key is not set")
	ErrMismatch = errors.New("the log entry does not match the package")
)

type Keys struct {
	Note   note.Verifier
	Hybrid hybrid.PublicKey
	// Below is set for a retired key: it verifies only entries under this log index.
	Below int64
}

type Checkpoint struct {
	Root tlog.Hash
	Size int64
}

// NoteKey derives the checkpoint verifier key from the Ed25519 half of the hybrid key.
func NoteKey(pub hybrid.PublicKey) (string, error) {
	raw := pub.Bytes()
	if len(raw) < ed25519.PublicKeySize {
		return "", ErrNoKey
	}

	edPub := append([]byte{algEd25519}, raw[len(raw)-ed25519.PublicKeySize:]...)
	sum := sha256.Sum256(append([]byte(Origin+"\n"), edPub...))

	return fmt.Sprintf(
		"%s+%08x+%s",
		Origin,
		binary.BigEndian.Uint32(sum[:4]),
		base64.StdEncoding.EncodeToString(edPub),
	), nil
}

// NewKeys builds the checkpoint keys of a hub from its hybrid key.
func NewKeys(pub hybrid.PublicKey) (Keys, error) {
	none := Keys{Note: nil, Hybrid: hybrid.PublicKey{}, Below: 0}

	text, err := NoteKey(pub)
	if err != nil {
		return none, err
	}

	verifier, err := note.NewVerifier(text)
	if err != nil {
		return none, fmt.Errorf("%w: hub log key: %w", ErrInvalid, err)
	}

	return Keys{Note: verifier, Hybrid: pub, Below: 0}, nil
}

// Open checks a checkpoint note: the classical signature, the hybrid line when there is one,
// and the witness policy. A note without a hybrid line is accepted.
func Open(body []byte, keys Keys, policy witness.Policy) (Checkpoint, error) {
	var none Checkpoint

	if keys.Note == nil {
		return none, ErrNoKey
	}

	signed, err := note.Open(body, note.VerifierList(keys.Note))
	if err != nil {
		return none, fmt.Errorf("%w: checkpoint signature: %w", ErrInvalid, err)
	}

	err = checkHybrid(keys.Hybrid, body, signed.Text)
	if err != nil {
		return none, err
	}

	err = policy.Check(body, signed.Text)
	if err != nil {
		return none, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	point, err := parseText(signed.Text)
	if err != nil {
		return none, err
	}

	if keys.Below > 0 && point.Size > keys.Below {
		return none, fmt.Errorf(
			"%w: the hub key is retired at log index %d",
			ErrInvalid,
			keys.Below,
		)
	}

	return point, nil
}

// OpenRecord checks the signature on the record at index, which a retired key may not reach.
func (k Keys) OpenRecord(record []byte, index int64) ([]byte, error) {
	if k.Below > 0 && index >= k.Below {
		return nil, fmt.Errorf("%w: the hub key is retired at log index %d", ErrInvalid, k.Below)
	}

	return OpenRecord(record, k.Hybrid)
}

func parseText(text string) (Checkpoint, error) {
	var none Checkpoint

	lines := strings.Split(text, "\n")
	if len(lines) < headLines || lines[0] != Origin {
		return none, fmt.Errorf("%w: checkpoint is for another log", ErrInvalid)
	}

	size, err := strconv.ParseInt(lines[sizeLine], 10, 64)
	if err != nil || size < 1 {
		return none, fmt.Errorf("%w: checkpoint size", ErrInvalid)
	}

	root, err := decodeHash(lines[rootLine])
	if err != nil {
		return none, err
	}

	return Checkpoint{Root: root, Size: size}, nil
}

func checkHybrid(key hybrid.PublicKey, body []byte, text string) error {
	cut := bytes.LastIndex(body, []byte("\n\n"))
	if cut < 0 || string(body[:cut+1]) != text {
		return fmt.Errorf("%w: checkpoint is malformed", ErrInvalid)
	}

	idPrefix, err := hex.DecodeString(key.ID()[:min(hybridIDHex, len(key.ID()))])
	if err != nil || len(idPrefix) == 0 {
		return fmt.Errorf("%w: hybrid key id", ErrInvalid)
	}

	want := hybridSigPrefix + hybridName + " "
	present := false

	for line := range strings.SplitSeq(string(body[cut+2:]), "\n") {
		encoded, found := strings.CutPrefix(line, want)
		if !found {
			continue
		}

		present = true

		if hybridLineOK(key, encoded, idPrefix, text) {
			return nil
		}
	}

	if present {
		return fmt.Errorf("%w: the hybrid checkpoint signature is invalid", ErrInvalid)
	}

	return nil
}

func hybridLineOK(key hybrid.PublicKey, encoded string, idPrefix []byte, text string) bool {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) < len(idPrefix) || !bytes.Equal(raw[:len(idPrefix)], idPrefix) {
		return false
	}

	return hybrid.Verify(key, hybrid.ContextCheckpoint, []byte(text), raw[len(idPrefix):]) == nil
}

func decodeHash(text string) (tlog.Hash, error) {
	var out tlog.Hash

	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil || len(raw) != len(out) {
		return out, fmt.Errorf("%w: a log hash is not valid", ErrInvalid)
	}

	copy(out[:], raw)

	return out, nil
}

// DecodeHashes reads a proof, as base64 lines or as JSON with a proof field.
func DecodeHashes(body []byte) ([]tlog.Hash, error) {
	text := strings.TrimSpace(string(body))
	lines := strings.Split(text, "\n")

	if strings.HasPrefix(text, "{") {
		var reply struct {
			Proof []string `json:"proof"`
		}

		err := json.Unmarshal([]byte(text), &reply)
		if err != nil {
			return nil, fmt.Errorf("%w: the proof is not valid JSON: %w", ErrInvalid, err)
		}

		lines = reply.Proof
	}

	var out []tlog.Hash

	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}

		hash, err := decodeHash(line)
		if err != nil {
			return nil, err
		}

		out = append(out, hash)
		if len(out) > maxProof {
			return nil, fmt.Errorf("%w: the proof is too long", ErrInvalid)
		}
	}

	return out, nil
}

// ParsePin reads the checkpoint a client saved. An empty input is no pin.
func ParsePin(data []byte) (Checkpoint, error) {
	var none Checkpoint

	if len(bytes.TrimSpace(data)) == 0 {
		return none, nil
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != pinLines {
		return none, fmt.Errorf("%w: the saved checkpoint is malformed", ErrInvalid)
	}

	size, err := strconv.ParseInt(lines[0], 10, 64)
	if err != nil || size < 1 {
		return none, fmt.Errorf("%w: the saved checkpoint is malformed", ErrInvalid)
	}

	root, err := decodeHash(lines[1])
	if err != nil {
		return none, err
	}

	return Checkpoint{Root: root, Size: size}, nil
}

func (c Checkpoint) Pin() []byte {
	return []byte(fmt.Sprintf("%d\n%s\n", c.Size, base64.StdEncoding.EncodeToString(c.Root[:])))
}

// Extends checks that next continues old. The consistency proof is asked for only when it is needed.
func Extends(old, next Checkpoint, proof func() ([]tlog.Hash, error)) error {
	switch {
	case old.Size == 0:
		return nil
	case next.Size < old.Size:
		return fmt.Errorf(
			"%w: the log shrank from %d to %d records",
			ErrInvalid,
			old.Size,
			next.Size,
		)
	case next.Size == old.Size && next.Root != old.Root:
		return fmt.Errorf("%w: the log has a different root at size %d", ErrInvalid, next.Size)
	case next.Size > old.Size:
		hashes, err := proof()
		if err != nil {
			return err
		}

		err = tlog.CheckTree(tlog.TreeProof(hashes), next.Size, next.Root, old.Size, old.Root)
		if err != nil {
			return fmt.Errorf(
				"%w: the log is not an extension of the one seen before: %w",
				ErrInvalid,
				err,
			)
		}

		return nil
	default:
		return nil
	}
}

// CheckInclusion checks that record is entry number index of the log that point describes.
func CheckInclusion(point Checkpoint, index int64, record []byte, proof []tlog.Hash) error {
	if index < 0 || index >= point.Size {
		return fmt.Errorf("%w: log index %d is beyond the checkpoint", ErrInvalid, index)
	}

	err := tlog.CheckRecord(
		tlog.RecordProof(proof),
		point.Size,
		point.Root,
		index,
		tlog.RecordHash(record),
	)
	if err != nil {
		return fmt.Errorf("%w: inclusion proof: %w", ErrInvalid, err)
	}

	return nil
}

type Publisher struct {
	GitHub string `json:"github,omitempty"`
	CI     string `json:"ci,omitempty"`
	Ref    string `json:"ref,omitempty"`
	SHA    string `json:"sha,omitempty"`
}

type Entry struct {
	Kind         string    `json:"kind"`
	Name         string    `json:"name"`
	Version      string    `json:"version"`
	SHA256       string    `json:"sha256"`
	ClaimsSHA256 string    `json:"claims_sha256"` //nolint:tagliatelle // the log entry format fixes this name
	Time         string    `json:"time"`
	Publisher    Publisher `json:"publisher"`
	Size         int64     `json:"size"`
}

// Want is what a client expects an entry to say. A Size below 0 is not compared.
type Want struct {
	Name    string
	Version string
	SHA256  string
	Size    int64
}

// OpenRecord checks the hub's signature on a log record and returns its entry line.
func OpenRecord(record []byte, key hybrid.PublicKey) ([]byte, error) {
	line, envelope, found := bytes.Cut(record, []byte("\n"))
	if !found {
		return nil, fmt.Errorf("%w: the log record has no signature", ErrInvalid)
	}

	keys := func(id string) (hybrid.PublicKey, bool) {
		if id == key.ID() {
			return key, true
		}

		return hybrid.PublicKey{}, false
	}

	_, err := hybrid.Open(keys, hybrid.ContextStatement, line, bytes.TrimSpace(envelope))
	if err != nil {
		return nil, fmt.Errorf("%w: entry signature: %w", ErrInvalid, err)
	}

	return line, nil
}

func ParseEntry(line []byte) (Entry, error) {
	var entry Entry

	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()

	err := dec.Decode(&entry)
	if err != nil {
		return entry, fmt.Errorf("%w: entry is not in the expected form: %w", ErrInvalid, err)
	}

	if dec.More() {
		return entry, fmt.Errorf("%w: entry has trailing data", ErrInvalid)
	}

	return entry, nil
}

func normHex(text string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(text)), "sha256:")
}

func (e *Entry) Check(want Want) error {
	same := e.Kind == KindPublish && e.Name == want.Name && e.Version == want.Version &&
		normHex(e.SHA256) == normHex(want.SHA256) && (want.Size < 0 || e.Size == want.Size)
	if !same {
		return fmt.Errorf("%w: %w: %s@%s", ErrInvalid, ErrMismatch, want.Name, want.Version)
	}

	return nil
}

// CheckEntry runs every check on one served record, in the order a client does.
func CheckEntry(
	point Checkpoint,
	index int64,
	record []byte,
	proof []tlog.Hash,
	key hybrid.PublicKey,
	want Want,
) (Entry, error) {
	var none Entry

	if index < 0 || index >= point.Size {
		return none, fmt.Errorf("%w: log index %d is beyond the checkpoint", ErrInvalid, index)
	}

	line, err := OpenRecord(record, key)
	if err != nil {
		return none, err
	}

	err = CheckInclusion(point, index, record, proof)
	if err != nil {
		return none, err
	}

	entry, err := ParseEntry(line)
	if err != nil {
		return none, err
	}

	err = entry.Check(want)
	if err != nil {
		return none, err
	}

	return entry, nil
}
