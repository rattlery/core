// Package note builds and checks the bytes of signed notes of the log.
package note

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/rattlery/core/hybrid"
)

const (
	Origin          = "rattlery.dev/log"
	HubType         = "rattlery.dev/mldsa65-ed25519/v1"
	CosignatureType = "rattlery.dev/cosignature-mldsa65-ed25519/v1"

	MaxNote     = 73728
	MaxSigLines = 16
	MaxKeyName  = 64
	MaxSize     = 9007199254740991
	MaxProof    = 63

	dash      = "\xe2\x80\x94"
	hashBytes = 32
	keyHash   = 4
	timeBytes = 8
	sigBytes  = 3373
	keyTypeFF = 0xff
	bodyLines = 3
	pubBytes  = 1984
	keyParts  = 3
	hexDigits = 8
	lineParts = 3
	nameFirst = 0x21
	nameLast  = 0x7e
)

var (
	ErrBadNote   = errors.New("note: bad note")
	ErrBadKey    = errors.New("note: bad key")
	ErrBadName   = errors.New("note: bad key name")
	ErrBadProof  = errors.New("note: bad proof")
	ErrBadTime   = errors.New("note: bad time")
	ErrNoSigning = errors.New("note: signing failed")
)

type Line struct {
	Name string
	Data []byte
}

//nolint:govet // the field order is the contract
type Note struct {
	Root  [hashBytes]byte
	Body  []byte
	Lines []Line
	Size  int64
}

func Checkpoint(size int64, root [32]byte) []byte {
	return []byte(Origin + "\n" + strconv.FormatInt(size, 10) + "\n" +
		base64.StdEncoding.EncodeToString(root[:]) + "\n")
}

func ValidName(name string) bool {
	if name == "" || len(name) > MaxKeyName {
		return false
	}

	for index := range len(name) {
		char := name[index]
		if char < nameFirst || char > nameLast || char == '+' {
			return false
		}
	}

	return true
}

func KeyHash(name, typeName string, key hybrid.PublicKey) [4]byte {
	sum := sha256.Sum256([]byte(name + "\n\xff" + typeName + string(key.Bytes())))

	return [keyHash]byte(sum[:keyHash])
}

func FormatKey(name, typeName string, key hybrid.PublicKey) string {
	hash := KeyHash(name, typeName, key)
	blob := append([]byte{keyTypeFF}, typeName...)
	blob = append(blob, key.Bytes()...)

	return fmt.Sprintf("%s+%x+%s", name, hash, base64.StdEncoding.EncodeToString(blob))
}

//nolint:cyclop // one flat check for each field of the format
func ParseKey(text string) (string, hybrid.PublicKey, error) {
	parts := strings.SplitN(text, "+", keyParts)
	if len(parts) != keyParts || !ValidName(parts[0]) || len(parts[1]) != hexDigits {
		return "", hybrid.PublicKey{}, ErrBadKey
	}

	blob, err := decodeBase64(parts[2])
	if err != nil || len(blob) == 0 || blob[0] != keyTypeFF {
		return "", hybrid.PublicKey{}, ErrBadKey
	}

	typeName := ""

	for _, candidate := range []string{HubType, CosignatureType} {
		if bytes.HasPrefix(blob[1:], []byte(candidate)) && len(blob) == 1+len(candidate)+pubBytes {
			typeName = candidate
		}
	}

	if typeName == "" {
		return "", hybrid.PublicKey{}, ErrBadKey
	}

	key, err := hybrid.ParsePublicKey(blob[1+len(typeName):])
	if err != nil {
		return "", hybrid.PublicKey{}, ErrBadKey
	}

	if fmt.Sprintf("%x", KeyHash(parts[0], typeName, key)) != parts[1] {
		return "", hybrid.PublicKey{}, ErrBadKey
	}

	return parts[0], key, nil
}

func decodeBase64(text string) ([]byte, error) {
	data, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(data) != text {
		return nil, ErrBadNote
	}

	return data, nil
}

func parseSize(text string) (int64, bool) {
	if text == "" || (len(text) > 1 && text[0] == '0') {
		return 0, false
	}

	for index := range len(text) {
		if text[index] < '0' || text[index] > '9' {
			return 0, false
		}
	}

	size, err := strconv.ParseInt(text, 10, 64)
	if err != nil || size > MaxSize {
		return 0, false
	}

	return size, true
}

func parseLine(text string) (Line, bool) {
	parts := strings.Split(text, " ")
	if len(parts) != lineParts || parts[0] != dash || !ValidName(parts[1]) {
		//nolint:exhaustruct_v5 // the other fields stay zero
		return Line{}, false
	}

	data, err := decodeBase64(parts[2])
	if err != nil || len(data) < keyHash {
		//nolint:exhaustruct_v5 // the other fields stay zero
		return Line{}, false
	}

	return Line{Name: parts[1], Data: data}, true
}

//nolint:cyclop // one flat check for each field of the format
func Parse(raw []byte) (Note, error) {
	if len(raw) > MaxNote || len(raw) == 0 || raw[len(raw)-1] != '\n' ||
		bytes.IndexByte(raw, '\r') >= 0 {
		return Note{}, ErrBadNote
	}

	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	if len(lines) < bodyLines+2 || len(lines) > bodyLines+1+MaxSigLines ||
		lines[0] != Origin || lines[bodyLines] != "" {
		return Note{}, ErrBadNote
	}

	size, ok := parseSize(lines[1])
	if !ok {
		return Note{}, ErrBadNote
	}

	rootBytes, err := decodeBase64(lines[2])
	if err != nil || len(rootBytes) != hashBytes {
		return Note{}, ErrBadNote
	}

	bodyLen := len(lines[0]) + len(lines[1]) + len(lines[2]) + bodyLines
	parsed := Note{Root: [hashBytes]byte(rootBytes), Body: raw[:bodyLen], Lines: nil, Size: size}

	for index, text := range lines[bodyLines+1:] {
		line, valid := parseLine(text)
		if !valid || (index == 0) != (line.Name == Origin) {
			return Note{}, ErrBadNote
		}

		parsed.Lines = append(parsed.Lines, line)
	}

	for index := 2; index < len(parsed.Lines); index++ {
		if parsed.Lines[index-1].Name >= parsed.Lines[index].Name {
			return Note{}, ErrBadNote
		}
	}

	return parsed, nil
}

func Sign(signer hybrid.Signer, checkpoint []byte) ([]byte, error) {
	sig, err := hybrid.Sign(signer, hybrid.ContextCheckpoint, checkpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoSigning, err)
	}

	hash := KeyHash(Origin, HubType, signer.Public())
	data := append(hash[:], sig...)
	out := append(slices.Clone(checkpoint), '\n')

	return append(out, formatLine(Origin, data)...), nil
}

func formatLine(name string, data []byte) []byte {
	return []byte(dash + " " + name + " " + base64.StdEncoding.EncodeToString(data) + "\n")
}

func CosignatureMessage(checkpoint []byte, at int64) []byte {
	return append([]byte("cosignature/v1\ntime "+strconv.FormatInt(at, 10)+"\n"), checkpoint...)
}

func Cosignature(
	signer hybrid.Signer,
	name string,
	checkpoint []byte,
	//nolint:varnamelen // short name in a short scope
	at int64,
) ([]byte, error) {
	if !ValidName(name) || name == Origin {
		return nil, ErrBadName
	}

	if at < 0 || at > MaxSize {
		return nil, ErrBadTime
	}

	sig, err := hybrid.Sign(signer, hybrid.ContextCosignature, CosignatureMessage(checkpoint, at))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoSigning, err)
	}

	hash := KeyHash(name, CosignatureType, signer.Public())
	data := append(hash[:], binary.BigEndian.AppendUint64(nil, uint64(at))...)

	return formatLine(name, append(data, sig...)), nil
}

func Assemble(signed []byte, cosignatures ...[]byte) []byte {
	lines := slices.Clone(cosignatures)
	slices.SortStableFunc(lines, func(left, right []byte) int {
		return strings.Compare(lineName(left), lineName(right))
	})

	out := slices.Clone(signed)
	for _, line := range lines {
		out = append(out, line...)
	}

	return out
}

func lineName(line []byte) string {
	parts := strings.Split(string(line), " ")
	//nolint:mnd // the width is a fixed part of the format
	if len(parts) < 2 {
		return ""
	}

	return parts[1]
}

func (l Line) Hash() [4]byte {
	return [keyHash]byte(l.Data[:keyHash])
}

func (l Line) Time() (int64, bool) {
	if len(l.Data) < keyHash+timeBytes {
		return 0, false
	}

	at := binary.BigEndian.Uint64(l.Data[keyHash : keyHash+timeBytes])
	if at > MaxSize {
		return 0, false
	}

	return int64(at), true
}

func (l Line) HubSignature() ([]byte, bool) {
	if len(l.Data) != keyHash+sigBytes {
		return nil, false
	}

	return l.Data[keyHash:], true
}

func (l Line) CosignatureSignature() ([]byte, bool) {
	if len(l.Data) != keyHash+timeBytes+sigBytes {
		return nil, false
	}

	return l.Data[keyHash+timeBytes:], true
}

func nodeHash(left, right [hashBytes]byte) [hashBytes]byte {
	buf := make([]byte, 0, 1+2*hashBytes)
	buf = append(buf, 1)
	buf = append(buf, left[:]...)
	buf = append(buf, right[:]...)

	return sha256.Sum256(buf)
}

//nolint:cyclop,funlen // one flat check for each field of the format; one flat sequence of the format checks
func Consistent(
	oldSize int64,
	oldRoot [32]byte,
	size int64,
	root [32]byte,
	proof [][32]byte,
) error {
	switch {
	case oldSize < 0 || size < 0:
		return ErrBadProof
	case oldSize == size:
		if len(proof) != 0 || oldRoot != root {
			return ErrBadProof
		}

		return nil
	case oldSize == 0:
		if len(proof) != 0 || oldRoot != sha256.Sum256(nil) {
			return ErrBadProof
		}

		return nil
	case oldSize > size || oldSize < 0 || len(proof) == 0 || len(proof) > MaxProof:
		return ErrBadProof
	}

	path := slices.Clone(proof)
	if oldSize&(oldSize-1) == 0 {
		path = append([][32]byte{oldRoot}, path...)
	}

	first, last := oldSize-1, size-1
	for first&1 == 1 {
		first >>= 1
		last >>= 1
	}

	oldHash, newHash := path[0], path[0]

	for _, node := range path[1:] {
		if last == 0 {
			return ErrBadProof
		}

		if first&1 == 1 || first == last {
			oldHash = nodeHash(node, oldHash)
			newHash = nodeHash(node, newHash)

			for first&1 == 0 && first != 0 {
				first >>= 1
				last >>= 1
			}
		} else {
			newHash = nodeHash(newHash, node)
		}

		first >>= 1
		last >>= 1
	}

	if last != 0 || oldHash != oldRoot || newHash != root {
		return ErrBadProof
	}

	return nil
}
