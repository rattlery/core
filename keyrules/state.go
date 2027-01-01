// Package keyrules is what the log says about an owner's publisher keys, and what follows for a version.
package keyrules

import "github.com/rattlery/core/hybrid"

const (
	// ResetWait is how long a request for a new key waits, in seconds of log time.
	ResetWait = int64(3 * 24 * 60 * 60)
	// NoticeAge is how long a machine that never knew the old keys still hears of a new one.
	NoticeAge = int64(90 * 24 * 60 * 60)

	// How far a signing time may lie past the hub's time of the entry, and past the reader's clock.
	clockSlack  = int64(5 * 60)
	clientSlack = int64(2 * 24 * 60 * 60)
)

type Key struct {
	Text  string
	Added int64
	Index int64
}

// Span is a removed key: its two places in the log, and the times it was added and removed.
// Due is set when a new key replaced it, and is the time from which it no longer counts.
type Span struct {
	Added     int64
	From      int64
	AddedAt   int64
	RemovedAt int64
	Due       int64
}

// Request is a key asked for without an old signature.
type Request struct {
	KeyID  string
	Text   string
	Index  int64
	Due    int64
	Signed int64
}

type Mark struct {
	Since  int64
	Signed int64
	Index  int64
}

type State struct {
	Keys       map[string]Key
	Revoked    map[string]Span
	Required   map[string]int64
	Optional   map[string]int64
	Marks      map[string]Mark
	Waiting    *Request
	Replaced   *Request
	parsedKeys map[string]hybrid.PublicKey

	Off          int64
	Signed       int64
	Added        int64
	OffAt        int64
	OffSigned    int64
	CancelSigned int64
	RefuseSigned int64

	// The keys read and the signatures verified so far.
	parses        int
	verifications int

	Refuse bool
}

func NewState() *State {
	return &State{
		Keys: map[string]Key{}, Revoked: map[string]Span{},
		Required: map[string]int64{}, Optional: map[string]int64{},
		Marks: map[string]Mark{}, Waiting: nil, Replaced: nil, Off: -1, Signed: 0, Added: 0,
		OffAt: 0, OffSigned: 0, CancelSigned: 0, RefuseSigned: 0, Refuse: false,
		parsedKeys: map[string]hybrid.PublicKey{}, parses: 0, verifications: 0,
	}
}

func (s *State) Add(keyID string, key Key) {
	s.Keys[keyID] = key
	s.Added = max(s.Added, key.Added)
}

// Remove also notes a key that the log does not know yet. It says whether no key was left then.
func (s *State) Remove(keyID string, index, when int64) bool {
	if _, gone := s.Revoked[keyID]; gone {
		return false
	}

	key, held := s.Keys[keyID]
	if !held {
		key = Key{Text: "", Added: when, Index: -1}
	}

	s.Revoked[keyID] = Span{
		Added:     key.Index,
		From:      index,
		AddedAt:   key.Added,
		RemovedAt: when,
		Due:       0,
	}
	delete(s.Keys, keyID)

	return !s.HeldAt(when)
}

func (s *State) Require(name string, index int64) { s.Required[name] = index }

func (s *State) Relax(name string, index int64) {
	delete(s.Required, name)
	s.Optional[name] = index
}

// Locked says that every package of the owner needs a signature.
func (s *State) Locked() bool {
	return s.hadKeys() || len(s.Required) > 0
}

// HeldAt says whether a key that is still held was there at that time.
func (s *State) HeldAt(when int64) bool {
	for _, key := range s.Keys {
		if key.Added <= when {
			return true
		}
	}

	return false
}

// ProofNeededAt also counts the keys that were removed after that time.
func (s *State) ProofNeededAt(when int64) bool {
	for _, span := range s.Revoked {
		if span.AddedAt <= when && when < span.RemovedAt {
			return true
		}
	}

	return s.HeldAt(when)
}

// CouldSign says whether a key was not yet removed at that time.
func (s *State) CouldSign(keyID string, when int64) bool {
	_, held := s.Keys[keyID]

	return held || when < s.Revoked[keyID].RemovedAt
}

// TurnOff ends the keys that were there at that time. One added later stays, wherever the log has it.
func (s *State) TurnOff(index, signed, when int64) {
	s.Added = 0
	s.Waiting = nil

	for keyID, key := range s.Keys {
		if key.Added <= when {
			delete(s.Keys, keyID)

			continue
		}

		index = min(index, key.Index-1)
		s.Added = max(s.Added, key.Added)
	}

	for name, from := range s.Required {
		if from <= index {
			delete(s.Required, name)
		}
	}

	s.Off, s.Signed = max(s.Off, index), max(s.Signed, signed)
}

// Advance puts a waiting request in force once the time has reached it.
func (s *State) Advance(when int64) {
	next := s.Waiting
	if next == nil || when < next.Due {
		return
	}

	for keyID, key := range s.Keys {
		s.Revoked[keyID] = Span{
			Added:     key.Index,
			From:      next.Index,
			AddedAt:   key.Added,
			RemovedAt: next.Due,
			Due:       next.Due,
		}
		delete(s.Keys, keyID)
	}

	s.Added = 0
	s.Add(next.KeyID, Key{Text: next.Text, Added: next.Due, Index: next.Index})
	s.Signed = max(s.Signed, next.Signed)
	s.Replaced, s.Waiting = next, nil
}

// RevokedFor gives the removal that stops a version at this log number and time, if one does.
func (s *State) RevokedFor(keyID string, index, when int64) (Span, bool) {
	span, gone := s.Revoked[keyID]
	if !gone || index < span.From || when < span.Due {
		return Span{Added: 0, From: 0, AddedAt: 0, RemovedAt: 0, Due: 0}, false
	}

	return span, true
}

func (s *State) hadKeys() bool {
	for _, span := range s.Revoked {
		if span.Added > s.Off {
			return true
		}
	}

	return len(s.Keys) > 0
}
