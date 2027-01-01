package keyrules

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/move"
)

const (
	KindAdd         = "key-add"
	KindRemove      = "key-remove"
	KindOff         = "key-off"
	KindRequired    = "key-required"
	KindCompromised = "key-compromised"
	KindRefuse      = "key-refuse"
	KindReset       = "key-reset"
	KindResetCancel = "key-reset-cancel"
)

const (
	actionHead  = "rattlery key change\n"
	timeLayout  = "2006-01-02T15:04:05Z"
	settingOn   = "on"
	settingOff  = "off"
	required    = "required"
	specialName = "rattlery"
	specialFull = "github.com/rattlery"
)

var ErrLine = errors.New("the key entry is not valid")

// Change is one key entry of the log. Owner is spelled as the entry has it, since signatures cover it.
type Change struct {
	Kind      string
	Owner     string
	Name      string
	KeyID     string
	Key       string
	By        string
	Setting   string
	Signature string
	Signed    int64
	Since     int64
	Index     int64
	At        int64
}

// ParseLine reads a key entry line. Only the canonical form of the log counts, and a kind that
// is known here has no fields of its own.
func ParseLine(line []byte, index int64) (Change, error) {
	var change Change

	value, err := canon.Parse(line, canon.MaxInput)
	if err != nil || value.Kind != canon.Object {
		return change, fmt.Errorf("%w: log entry %d is not canonical", ErrLine, index)
	}

	var written string

	unknown, err := change.read(value.Members, &written)
	if err != nil {
		return Change{}, fmt.Errorf("%w: log entry %d: %w", ErrLine, index, err)
	}

	when, exact := hubTime(written)
	if !exact || !strings.HasPrefix(change.Kind, "key-") || unknown && known(change.Kind) {
		return Change{}, fmt.Errorf("%w: log entry %d", ErrLine, index)
	}

	if change.Owner == "" {
		change.Owner, change.Name, err = manifest.ParseName(change.Name)
		if err != nil {
			return Change{}, fmt.Errorf("%w: %w", ErrLine, err)
		}
	}

	change.Index, change.At = index, when

	return change, nil
}

// Parse also takes fractions of a second and a one-digit hour, which the hub never writes.
func hubTime(written string) (int64, bool) {
	when, err := time.Parse(timeLayout, written)

	return when.Unix(), err == nil && when.Format(timeLayout) == written
}

// read fills the change and the entry's time, and says whether a field is not known.
func (c *Change) read(members []canon.Member, written *string) (bool, error) {
	var unknown bool

	texts := map[string]*string{
		"kind": &c.Kind, "owner": &c.Owner, "name": &c.Name, "key_id": &c.KeyID, "key": &c.Key,
		"by": &c.By, "setting": &c.Setting, "signature": &c.Signature, "time": written,
	}
	numbers := map[string]*int64{"signed": &c.Signed, "since": &c.Since}

	for i := range members {
		name, value := members[i].Key, &members[i].Value
		want := canon.String

		if into, found := texts[name]; found {
			*into = value.Text
		} else if into, found := numbers[name]; found {
			want = canon.Number
			*into = int64(min(value.Number, canon.MaxNumber))
		} else if name == "publisher" {
			want = canon.Object
		} else {
			unknown = true

			continue
		}

		if value.Kind != want {
			return false, fmt.Errorf("%w: field %s", ErrLine, name)
		}
	}

	return unknown, nil
}

func known(kind string) bool {
	return slices.Contains([]string{
		KindAdd, KindRemove, KindOff, KindRequired,
		KindCompromised, KindRefuse, KindReset, KindResetCancel,
	}, kind)
}

// Place gives the owner under its host, as the move line of the log places names.
func Place(owner string, moved move.Line) string {
	const probe = "/a"

	return strings.TrimSuffix(moved.Apply(owner+probe), probe)
}

// Message gives the bytes a key signs for a change. The key ID is empty for off, refuse and cancel.
func Message(action, owner, keyID string, signed int64) []byte {
	return fmt.Appendf(nil, actionHead+"%s\n%s\n%s\n%d\n", action, owner, keyID, signed)
}

// CompromisedMessage gives the bytes a key signs to mark another one.
func CompromisedMessage(owner, keyID string, since, signed int64) []byte {
	return fmt.Appendf(nil, actionHead+"compromised\n%s\n%s\n%d\n%d\n", owner, keyID, since, signed)
}
