package keyrules

import (
	"errors"
	"fmt"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/hybrid"
)

var ErrRejected = errors.New("the key change does not count")

// Note records a change that the hub already accepted. It checks no signature.
func (s *State) Note(change *Change) {
	s.Advance(change.At)
	s.put(change)
}

// Apply records a change only if its signature and the rules allow it, as a client does with the log.
// A waiting request comes into force by log time, and never before the reader's own clock says so.
func (s *State) Apply(change *Change, now int64) error {
	s.Advance(min(change.At, now))

	if change.Kind != KindRequired {
		err := s.check(change, now)
		if err != nil {
			return fmt.Errorf("%w: log entry %d: %w", ErrRejected, change.Index, err)
		}
	}

	s.take(change)

	return nil
}

// take records a change that counted. A client has no use for key-required.
func (s *State) take(change *Change) {
	if change.Kind == KindRequired {
		return
	}

	if change.Kind == KindAdd {
		if _, held := s.Keys[change.KeyID]; held {
			return
		}
	}

	s.put(change)
}

func (s *State) put(change *Change) {
	switch change.Kind {
	case KindAdd:
		s.dropWaiting(change.KeyID)
		s.Add(change.KeyID, Key{Text: change.Key, Added: change.At, Index: change.Index})
	case KindRemove:
		s.noteRemove(change)
	case KindOff:
		s.noteOff(change)
	case KindRequired:
		if change.Setting == required {
			s.Require(change.Name, change.Index)
		} else {
			s.Relax(change.Name, change.Index)
		}
	case KindCompromised:
		s.Marks[change.KeyID] = Mark{
			Since:  change.Since,
			Signed: change.Signed,
			Index:  change.Index,
		}
	case KindRefuse:
		s.Refuse = change.Setting == settingOn
		s.RefuseSigned = max(s.RefuseSigned, change.Signed)
	default:
		s.noteReset(change)
	}
}

func (s *State) noteRemove(change *Change) {
	s.dropWaiting(change.KeyID)

	proved := s.CouldSign(change.By, change.At)
	last := s.Remove(change.KeyID, change.Index, change.At)
	special := change.Owner == specialName || change.Owner == specialFull

	if proved && last && !special {
		s.TurnOff(change.Index, change.Signed, change.At)
	}
}

// dropWaiting ends a request for a key that a registered one has since added or removed.
func (s *State) dropWaiting(keyID string) {
	if s.Waiting != nil && s.Waiting.KeyID == keyID {
		s.Waiting = nil
	}
}

// noteOff skips the entry with a key ID, which the hub writes after removing the last key.
func (s *State) noteOff(change *Change) {
	if change.KeyID != "" {
		return
	}

	s.TurnOff(change.Index, change.Signed, change.At)
	s.OffAt = max(s.OffAt, change.At)
	s.OffSigned = max(s.OffSigned, change.Signed)
}

func (s *State) noteReset(change *Change) {
	switch change.Kind {
	case KindReset:
		_, held := s.Keys[change.KeyID]
		_, gone := s.Revoked[change.KeyID]

		if s.hadKeys() && !held && !gone {
			s.Waiting = &Request{
				KeyID: change.KeyID, Text: change.Key, Index: change.Index,
				Due: change.At + ResetWait, Signed: change.Signed,
			}
		}
	case KindResetCancel:
		s.Waiting = nil
		s.CancelSigned = max(s.CancelSigned, change.Signed)
	default:
	}
}

func (s *State) check(change *Change, now int64) error {
	if change.Signed > min(change.At+clockSlack, now+clientSlack) {
		return errFuture
	}

	switch change.Kind {
	case KindAdd:
		return s.checkAdd(change)
	case KindRemove:
		return s.signedByHeld(change, Message("remove", change.Owner, change.KeyID, change.Signed))
	case KindOff:
		return s.checkOff(change)
	case KindCompromised:
		return s.checkMark(change)
	case KindRefuse:
		return s.checkRefuse(change)
	case KindReset:
		return s.checkReset(change)
	case KindResetCancel:
		return s.checkCancel(change)
	default:
		return nil
	}
}

func (s *State) checkAdd(change *Change) error {
	_, err := s.namedKey(change)
	if err != nil {
		return err
	}

	if _, gone := s.Revoked[change.KeyID]; gone {
		return errRemovedKey
	}

	if len(s.Keys) == 0 {
		return nil
	}

	if change.Signed <= s.OffSigned {
		return errStale
	}

	return s.signedByHeld(change, Message("add", change.Owner, change.KeyID, change.Signed))
}

func (s *State) checkOff(change *Change) error {
	if change.KeyID != "" {
		return nil
	}

	if change.Signed <= s.OffSigned {
		return errStale
	}

	return s.signedByHeld(change, Message("off", change.Owner, "", change.Signed))
}

func (s *State) checkMark(change *Change) error {
	gone, removed := s.Revoked[change.KeyID]
	signer, held := s.Keys[change.By]

	if !removed || gone.Added < 0 || !held || change.By == change.KeyID {
		return errMark
	}

	if change.Since > gone.From || signer.Index >= change.Since {
		return errMark
	}

	if old, marked := s.Marks[change.KeyID]; marked {
		if change.Signed <= old.Signed || signer.Index >= old.Since {
			return errMark
		}
	}

	message := CompromisedMessage(change.Owner, change.KeyID, change.Since, change.Signed)

	return s.signedByHeld(change, message)
}

func (s *State) checkRefuse(change *Change) error {
	if change.Setting != settingOn && change.Setting != settingOff {
		return errSetting
	}

	if change.Signed <= s.RefuseSigned {
		return errStale
	}

	return s.signedByHeld(
		change,
		Message("refuse-"+change.Setting, change.Owner, "", change.Signed),
	)
}

func (s *State) checkReset(change *Change) error {
	key, err := s.namedKey(change)
	if err != nil {
		return err
	}

	if _, gone := s.Revoked[change.KeyID]; gone {
		return errRemovedKey
	}

	return s.verify(
		key,
		Message("reset", change.Owner, change.KeyID, change.Signed),
		change.Signature,
	)
}

func (s *State) checkCancel(change *Change) error {
	if change.Signed <= max(s.CancelSigned, s.OffSigned) {
		return errStale
	}

	if s.Waiting != nil && change.At >= s.Waiting.Due {
		return errLate
	}

	return s.signedByHeld(change, Message("reset-cancel", change.Owner, "", change.Signed))
}

func (s *State) signedByHeld(change *Change, message []byte) error {
	held, found := s.Keys[change.By]
	if !found {
		return errSigner
	}

	key, err := s.parse(held.Text)
	if err != nil {
		return fmt.Errorf("registered key: %w", err)
	}

	return s.verify(key, message, change.Signature)
}

// parse reads each key text once.
func (s *State) parse(text string) (hybrid.PublicKey, error) {
	key, known := s.parsedKeys[text]
	if known {
		return key, nil
	}

	err := key.UnmarshalText([]byte(text))
	if err != nil {
		return key, fmt.Errorf("key text: %w", err)
	}

	s.parsedKeys[text] = key
	s.parses++

	return key, nil
}

func (s *State) namedKey(change *Change) (hybrid.PublicKey, error) {
	key, err := s.parse(change.Key)
	if err != nil {
		return key, fmt.Errorf("new key: %w", err)
	}

	if key.ID() != change.KeyID {
		return key, errKeyID
	}

	return key, nil
}

func (s *State) verify(key hybrid.PublicKey, message []byte, signature string) error {
	raw, err := canon.DecodeBase64(signature)
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}

	s.verifications++

	err = hybrid.Verify(key, hybrid.ContextStatement, message, raw)
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}

	return nil
}

var (
	errRemovedKey = errors.New("the key was removed")
	errStale      = errors.New("signed before an earlier change")
	errMark       = errors.New("this key cannot mark that one from there")
	errSetting    = errors.New("unknown setting")
	errLate       = errors.New("the request is already in force")
	errSigner     = errors.New("not signed by a registered key")
	errFuture     = errors.New("signed later than its log entry or this clock")
	errKeyID      = errors.New("the key ID is not the key's")
)
