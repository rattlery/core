package keyrules_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/keyrules"
	"github.com/rattlery/core/move"
)

const (
	short = "rattlery"
	owner = "github.com/acme"
	start = int64(1_798_761_600)
	day   = int64(24 * 60 * 60)
	far   = start + 1000*day
)

type holder struct {
	signer hybrid.Signer
	id     string
	text   string
}

// history is an owner's key entries, each one day after the last unless a test moves the clock.
type history struct {
	t       *testing.T
	changes []keyrules.Change
	now     int64
}

func entry(kind string) *keyrules.Change {
	var change keyrules.Change

	change.Kind = kind

	return &change
}

func noMove() move.Line {
	var line move.Line

	return line
}

func newKey(t *testing.T) holder {
	t.Helper()

	_, signer, err := hybrid.Generate()
	if err != nil {
		t.Fatal(err)
	}

	text, err := signer.Public().MarshalText()
	if err != nil {
		t.Fatal(err)
	}

	return holder{signer: signer, id: signer.Public().ID(), text: string(text)}
}

func newHistory(t *testing.T) *history {
	t.Helper()

	return &history{t: t, changes: nil, now: start}
}

func (h *history) sign(who holder, message []byte) string {
	h.t.Helper()

	sig, err := hybrid.Sign(who.signer, hybrid.ContextStatement, message)
	if err != nil {
		h.t.Fatal(err)
	}

	return canon.EncodeBase64(sig)
}

func (h *history) log(index int64, change *keyrules.Change) {
	change.Index, change.At, change.Owner = index, h.now, owner
	h.changes = append(h.changes, *change)
	h.now += day
}

func (h *history) add(index int64, key holder, signer *holder) {
	change := entry(keyrules.KindAdd)
	change.KeyID, change.Key, change.Signed = key.id, key.text, h.now

	if signer != nil {
		change.By = signer.id
		change.Signature = h.sign(*signer, keyrules.Message("add", owner, key.id, h.now))
	}

	h.log(index, change)
}

func (h *history) remove(index int64, key, by holder) {
	change := entry(keyrules.KindRemove)
	change.KeyID, change.By, change.Signed = key.id, by.id, h.now
	change.Signature = h.sign(by, keyrules.Message("remove", owner, key.id, h.now))
	h.log(index, change)
}

func (h *history) mark(index int64, key, by holder, since int64) {
	change := entry(keyrules.KindCompromised)
	change.KeyID, change.By, change.Since, change.Signed = key.id, by.id, since, h.now
	change.Signature = h.sign(by, keyrules.CompromisedMessage(owner, key.id, since, h.now))
	h.log(index, change)
}

func (h *history) refuse(index int64, setting string, by holder) {
	change := entry(keyrules.KindRefuse)
	change.Setting, change.By, change.Signed = setting, by.id, h.now
	change.Signature = h.sign(by, keyrules.Message("refuse-"+setting, owner, "", h.now))
	h.log(index, change)
}

func (h *history) reset(index int64, key holder) {
	change := entry(keyrules.KindReset)
	change.KeyID, change.Key, change.Signed = key.id, key.text, h.now
	change.Signature = h.sign(key, keyrules.Message("reset", owner, key.id, h.now))
	h.log(index, change)
}

func (h *history) cancel(index int64, by holder) {
	change := entry(keyrules.KindResetCancel)
	change.By, change.Signed = by.id, h.now
	change.Signature = h.sign(by, keyrules.Message("reset-cancel", owner, "", h.now))
	h.log(index, change)
}

func (h *history) judge(index, when int64, key holder) keyrules.Verdict {
	version := keyrules.Version{KeyID: key.id, Index: index, At: when}

	return keyrules.Replay(owner, noMove(), h.changes, far).Judge(version)
}

func good(verdict keyrules.Verdict) bool {
	return verdict.Required && verdict.Removed == nil && !verdict.Unregistered && !verdict.Marked
}

// Fault 1: a lying hub writes removals and a key of its own, none of them signed.
func TestUnsignedChangesDoNotTakeOver(t *testing.T) {
	t.Parallel()

	first, thief := newKey(t), newKey(t)
	hist := newHistory(t)
	hist.add(10, first, nil)

	unsigned := entry(keyrules.KindRemove)
	unsigned.KeyID = first.id
	hist.log(11, unsigned)
	hist.log(12, entry(keyrules.KindOff))
	hist.add(13, thief, nil)

	if got := hist.judge(20, hist.now, first); !good(got) {
		t.Errorf("the owner's key: %+v", got)
	}

	got := hist.judge(20, hist.now, thief)
	if !got.Unregistered || !slices.Equal(got.Ignored, []int64{11, 12, 13}) {
		t.Errorf("the hub's key: %+v", got)
	}
}

// Fault 2: key-required is never signed, so it changes nothing and is not reported.
func TestKeyRequiredChangesNothing(t *testing.T) {
	t.Parallel()

	line := fmt.Appendf(
		nil,
		`{"kind":"key-required","name":"%s/pkg","setting":"required","time":"%s"}`,
		owner,
		time.Unix(start, 0).UTC().Format(time.RFC3339),
	)

	change, err := keyrules.ParseLine(line, 5)
	if err != nil || change.Owner != owner || change.Name != "pkg" {
		t.Fatalf("parse: %+v %v", change, err)
	}

	got := keyrules.Replay(owner, noMove(), []keyrules.Change{change}, far).Judge(
		keyrules.Version{KeyID: "", Index: 9, At: far},
	)
	if got.Required || len(got.Ignored) != 0 {
		t.Errorf("%+v", got)
	}
}

// Fault 3: a signed removal of the last key switches keys off, whether or not key-off was written.
func TestRemovingTheLastKeySwitchesOff(t *testing.T) {
	t.Parallel()

	first := newKey(t)
	hist := newHistory(t)
	hist.add(10, first, nil)
	hist.remove(11, first, first)

	unsigned := keyrules.Version{KeyID: "", Index: 20, At: hist.now}
	if got := keyrules.Replay(owner, noMove(), hist.changes, far).Judge(unsigned); got.Required {
		t.Errorf("still required: %+v", got)
	}

	if got := hist.judge(20, hist.now, first); got.Removed == nil {
		t.Errorf("the removed key still signs: %+v", got)
	}

	for i := range hist.changes {
		hist.changes[i].Owner = short
	}

	moved := noMove()
	moved.To = "github.com"

	got := keyrules.Replay("github.com/rattlery", moved, hist.changes[:1], far).Judge(unsigned)
	if !got.Required {
		t.Errorf("the short name is not placed: %+v", got)
	}
}

func TestTheRattleryOwnerStaysLocked(t *testing.T) {
	t.Parallel()

	state := keyrules.NewState()
	add := entry(keyrules.KindAdd)
	add.Owner, add.KeyID, add.At, add.Index = short, "a", start, 1
	state.Note(add)

	remove := entry(keyrules.KindRemove)
	remove.Owner, remove.KeyID, remove.By = "github.com/rattlery", "a", "a"
	remove.At, remove.Index = start+1, 2
	state.Note(remove)

	if !state.Locked() {
		t.Error("github.com/rattlery switched keys off")
	}
}

// Fault 7: a mistyped since is put right by a later mark, up or down.
func TestTheLatestMarkWins(t *testing.T) {
	t.Parallel()

	first, stolen := newKey(t), newKey(t)
	hist := newHistory(t)
	hist.add(10, first, nil)
	hist.add(11, stolen, &first)
	hist.remove(900, stolen, first)
	hist.mark(901, stolen, first, 70)

	if got := hist.judge(100, start+day, stolen); !got.Marked {
		t.Fatalf("not marked: %+v", got)
	}

	hist.mark(902, stolen, first, 700)

	if hist.judge(100, start+day, stolen).Marked || !hist.judge(700, start+day, stolen).Marked {
		t.Error("the later mark did not raise since")
	}

	hist.mark(903, stolen, first, 500)

	if !hist.judge(500, start+day, stolen).Marked {
		t.Error("the later mark did not lower since")
	}

	hist.mark(904, stolen, first, 900)

	if hist.judge(899, start+day, stolen).Marked {
		t.Error("since at the removal entry is not a full undo")
	}
}

func TestMarksThatDoNotCount(t *testing.T) {
	t.Parallel()

	first, stolen, late := newKey(t), newKey(t), newKey(t)
	hist := newHistory(t)
	hist.add(10, first, nil)
	hist.add(11, stolen, &first)
	hist.mark(12, stolen, first, 11)
	hist.remove(20, stolen, first)
	hist.add(30, late, &first)
	hist.mark(31, stolen, late, 15)
	hist.mark(32, stolen, stolen, 15)
	hist.mark(33, stolen, first, 21)
	hist.mark(34, first, late, 40)

	got := hist.judge(16, start+2*day, stolen)
	if got.Marked || !slices.Equal(got.Ignored, []int64{12, 31, 32, 33, 34}) {
		t.Errorf("%+v", got)
	}
}

// Fault 8: marking the stolen key leaves the keys it added, until they are removed and marked too.
func TestKeysTheThiefAddedNeedTheirOwnMark(t *testing.T) {
	t.Parallel()

	first, stolen, added := newKey(t), newKey(t), newKey(t)
	hist := newHistory(t)
	hist.add(10, first, nil)
	hist.add(11, stolen, &first)
	hist.add(40, added, &stolen)
	hist.remove(90, stolen, first)
	hist.mark(91, stolen, first, 30)

	if got := hist.judge(50, start+3*day, added); got.Marked || got.Removed != nil {
		t.Fatalf("before its own mark: %+v", got)
	}

	hist.remove(92, added, first)
	hist.mark(93, added, first, 40)
	hist.refuse(94, "on", first)

	got := hist.judge(50, start+3*day, added)
	if !got.Marked || !got.Refuse {
		t.Errorf("after its own mark: %+v", got)
	}
}

// lost is an owner with one key and a waiting request for another.
type lost struct {
	*history

	old, next holder
}

func lostKey(t *testing.T) lost {
	t.Helper()

	old, next := newKey(t), newKey(t)
	h := newHistory(t)
	h.add(10, old, nil)
	h.reset(20, next)

	return lost{history: h, old: old, next: next}
}

func TestLostKeyWaiting(t *testing.T) {
	t.Parallel()

	hist := lostKey(t)
	old, next := hist.old, hist.next
	asked := hist.changes[1].At

	before := hist.judge(30, asked+keyrules.ResetWait-1, old)
	if !good(before) {
		t.Errorf("the old key during the wait: %+v", before)
	}

	if got := hist.judge(30, asked+keyrules.ResetWait-1, next); !got.Unregistered {
		t.Errorf("the new key during the wait: %+v", got)
	}

	version := keyrules.Version{KeyID: next.id, Index: 30, At: far}
	got := keyrules.Replay(owner, noMove(), hist.changes, asked+day).Judge(version)

	if got.Waiting == nil || got.Waiting.Index != 20 || got.Replaced != nil || !got.Unregistered {
		t.Errorf("a reader's clock before the due time: %+v", got)
	}
}

func TestLostKeyCancelled(t *testing.T) {
	t.Parallel()

	hist := lostKey(t)
	old, next := hist.old, hist.next
	hist.cancel(21, old)

	got := hist.judge(30, far, next)
	if !got.Unregistered || got.Waiting != nil || got.Replaced != nil {
		t.Errorf("%+v", got)
	}

	if after := hist.judge(30, far, old); !good(after) {
		t.Errorf("the old key: %+v", after)
	}

	hist.reset(40, next)

	hist.changes = append(hist.changes, hist.changes[2])
	hist.changes[4].Index = 41

	again := hist.judge(30, far, next)
	if !slices.Contains(again.Ignored, 41) || again.Replaced == nil {
		t.Errorf("an old cancel sent again: %+v", again)
	}
}

func TestLostKeyCancelTooLateOrByAStranger(t *testing.T) {
	t.Parallel()

	hist := lostKey(t)
	old, next := hist.old, hist.next
	hist.cancel(21, next)
	hist.now += keyrules.ResetWait
	hist.cancel(22, old)

	got := hist.judge(30, hist.now, next)
	if !good(got) || !slices.Equal(got.Ignored, []int64{21, 22}) {
		t.Errorf("%+v", got)
	}
}

func TestLostKeyDone(t *testing.T) {
	t.Parallel()

	hist := lostKey(t)
	old, next := hist.old, hist.next
	due := hist.changes[1].At + keyrules.ResetWait

	got := hist.judge(30, due, next)
	if !good(got) || got.Replaced == nil || got.Replaced.Due != due {
		t.Errorf("the new key: %+v", got)
	}

	if got := hist.judge(30, due, old); got.Removed == nil || got.Removed.From != 20 {
		t.Errorf("the old key after the due time: %+v", got)
	}

	for _, at := range []int64{15, 25} {
		if got := hist.judge(at, due-1, old); got.Removed != nil {
			t.Errorf("a version logged at %d before the due time: %+v", at, got)
		}
	}

	hist.now = due
	hist.mark(50, old, next, 15)

	if got := hist.judge(16, due-1, old); got.Marked || !slices.Contains(got.Ignored, 50) {
		t.Errorf("the new key marked an old one: %+v", got)
	}
}

func TestLostKeyRepeated(t *testing.T) {
	t.Parallel()

	hist := lostKey(t)
	old, mine := hist.old, hist.next
	thief := newKey(t)
	hist.now = hist.changes[1].At + 2*day
	hist.reset(21, thief)

	due := hist.changes[2].At + keyrules.ResetWait

	if got := hist.judge(30, due-1, old); !good(got) {
		t.Errorf("repeating shortened the wait: %+v", got)
	}

	if got := hist.judge(30, due, thief); !good(got) {
		t.Errorf("the last request wins: %+v", got)
	}

	if got := hist.judge(30, due, mine); !got.Unregistered {
		t.Errorf("a replaced request still counts: %+v", got)
	}

	hist.now = hist.changes[2].At + day
	hist.cancel(22, old)
	hist.reset(23, thief)
	hist.cancel(24, old)

	if got := hist.judge(30, far, old); !good(got) || got.Waiting != nil || got.Replaced != nil {
		t.Errorf("each cancel stops what waits: %+v", got)
	}
}

func TestANewKeyNeedsAnOwnerWithKeys(t *testing.T) {
	t.Parallel()

	next := newKey(t)
	hist := newHistory(t)
	hist.reset(20, next)

	if got := hist.judge(30, far, next); got.Required || got.Replaced != nil {
		t.Errorf("%+v", got)
	}
}

func TestKeyChangeIsToldOnce(t *testing.T) {
	t.Parallel()

	replaced := &keyrules.Request{KeyID: "", Text: "", Index: 20, Due: start, Signed: 0}

	for _, row := range []struct {
		warned, now int64
		knewOld     bool
		want        bool
	}{
		{warned: 0, now: far, knewOld: true, want: true},
		{warned: 20, now: far, knewOld: true, want: false},
		{warned: 0, now: start + keyrules.NoticeAge - 1, knewOld: false, want: true},
		{warned: 0, now: start + keyrules.NoticeAge, knewOld: false, want: false},
	} {
		got := keyrules.TellsKeyChange(replaced, row.warned, row.knewOld, row.now)
		if got != row.want {
			t.Errorf("%+v: %v", row, got)
		}
	}

	if keyrules.TellsKeyChange(nil, 0, true, far) {
		t.Error("told without a change")
	}
}

func TestLineRoundTrip(t *testing.T) {
	t.Parallel()

	line, err := json.Marshal(map[string]any{
		"kind": keyrules.KindReset, "owner": owner, "key_id": "a", "signed": 7,
		"publisher": map[string]any{"github": "someone"},
		"time":      time.Unix(start, 0).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := keyrules.ParseLine(line, 3)
	want := entry(keyrules.KindReset)
	want.Owner, want.KeyID, want.Signed, want.Index, want.At = owner, "a", 7, 3, start

	if err != nil || got != *want {
		t.Errorf("%+v %v", got, err)
	}
}

// firstEntry has the shape of the first key entry of the live log, with its short owner name.
func firstEntry(t *testing.T, key holder) string {
	t.Helper()

	line, err := json.Marshal(map[string]any{
		"kind": keyrules.KindAdd, "owner": short, "key": key.text, "key_id": key.id,
		"publisher": map[string]any{"github": "someone"},
		"time":      time.Unix(start, 0).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}

	return string(line)
}

func TestTheFirstKeyEntryOfTheLogCounts(t *testing.T) {
	t.Parallel()

	key := newKey(t)

	change, err := keyrules.ParseLine([]byte(firstEntry(t, key)), 283)
	if err != nil {
		t.Fatal(err)
	}

	moved := noMove()
	moved.To = "github.com"
	version := keyrules.Version{KeyID: key.id, Index: 300, At: far}
	history := keyrules.Replay("github.com/rattlery", moved, []keyrules.Change{change}, far)

	got := history.Judge(version)
	if !good(got) || len(got.Ignored) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestOnlyTheCanonicalLineIsRead(t *testing.T) {
	t.Parallel()

	live := firstEntry(t, newKey(t))

	for name, edit := range map[string][2]string{
		"a field twice": {`"owner":"rattlery"`, `"owner":"other","owner":"rattlery"`},
		"another case":  {`"kind"`, `"KIND"`},
		"a null":        {`"owner":"rattlery"`, `"owner":null`},
		"a new field":   {`"publisher"`, `"plus":"x","publisher"`},
		"a space":       {`"owner":`, `"owner": `},
		"another order": {
			`"kind":"key-add","owner":"rattlery"`,
			`"owner":"rattlery","kind":"key-add"`,
		},
		"a text number":   {`,"time"`, `,"signed":"1","time"`},
		"a number kind":   {`"kind":"key-add"`, `"kind":1`},
		"another moment":  {`"time":"`, `"time":"x`},
		"trailing values": {`Z"}`, `Z"}{}`},
	} {
		line := strings.Replace(live, edit[0], edit[1], 1)
		if line == live {
			t.Fatalf("%s: nothing changed", name)
		}

		_, err := keyrules.ParseLine([]byte(line), 283)
		if err == nil {
			t.Errorf("read a line with %s", name)
		}
	}

	later := strings.Replace(live, `"kind":"key-add"`, `"kind":"key-later"`, 1)
	later = strings.Replace(later, `"publisher"`, `"plus":"x","publisher"`, 1)

	_, err := keyrules.ParseLine([]byte(later), 283)
	if err != nil {
		t.Errorf("a later kind with its own field: %v", err)
	}
}

func TestAddingTheWaitingKeyDropsTheRequest(t *testing.T) {
	t.Parallel()

	hist := lostKey(t)
	old, next := hist.old, hist.next
	hist.add(21, next, &old)
	later := hist.now + keyrules.ResetWait

	for _, key := range []holder{old, next} {
		got := hist.judge(30, later, key)
		if !good(got) || got.Waiting != nil || got.Replaced != nil {
			t.Errorf("%+v", got)
		}
	}
}

func TestRemovingTheWaitingKeyDropsTheRequest(t *testing.T) {
	t.Parallel()

	hist := lostKey(t)
	old, next, other := hist.old, hist.next, newKey(t)
	hist.add(21, next, &old)
	hist.remove(22, next, old)
	hist.now += keyrules.ResetWait
	hist.add(23, other, &next)

	got := hist.judge(30, hist.now, old)
	if !good(got) || got.Replaced != nil || !slices.Equal(got.Ignored, []int64{23}) {
		t.Errorf("the old key: %+v", got)
	}

	if got := hist.judge(30, hist.now, next); got.Removed == nil {
		t.Errorf("the removed key came back: %+v", got)
	}

	// The hub replays without signatures and must reach the same keys.
	state := keyrules.NewState()
	for i := range hist.changes {
		state.Note(&hist.changes[i])
	}

	if state.Waiting != nil {
		t.Error("the hub still waits")
	}
}

func TestRemovingAWaitingKeyThatWasNeverAdded(t *testing.T) {
	t.Parallel()

	hist := lostKey(t)
	old, next := hist.old, hist.next
	hist.remove(21, next, old)

	got := hist.judge(30, hist.now+keyrules.ResetWait, old)
	if !good(got) || got.Waiting != nil || got.Replaced != nil {
		t.Errorf("%+v", got)
	}
}

func TestAnUnsignedOffWithoutAKeyIsIgnored(t *testing.T) {
	t.Parallel()

	first, second := newKey(t), newKey(t)
	hist := newHistory(t)
	poison := entry(keyrules.KindOff)
	poison.Signed = canon.MaxNumber
	hist.log(9, poison)
	hist.add(10, first, nil)
	hist.add(11, second, &first)

	got := hist.judge(20, hist.now, second)
	if !good(got) || !slices.Equal(got.Ignored, []int64{9}) {
		t.Errorf("%+v", got)
	}

	state := keyrules.NewState()
	if state.Apply(entry(keyrules.KindOff), far) == nil {
		t.Error("an unsigned off counted with no key")
	}
}

func TestASigningTimeHasAnUpperBound(t *testing.T) {
	t.Parallel()

	first, stolen, next := newKey(t), newKey(t), newKey(t)
	hist := newHistory(t)
	hist.add(10, first, nil)
	hist.add(11, stolen, &first)

	cancel := entry(keyrules.KindResetCancel)
	cancel.By, cancel.Signed = stolen.id, canon.MaxNumber
	cancel.Signature = hist.sign(
		stolen,
		keyrules.Message("reset-cancel", owner, "", canon.MaxNumber),
	)
	hist.log(12, cancel)

	off := entry(keyrules.KindRefuse)
	off.Setting, off.By, off.Signed = "off", stolen.id, canon.MaxNumber
	off.Signature = hist.sign(
		stolen,
		keyrules.Message("refuse-off", owner, "", canon.MaxNumber),
	)
	hist.log(13, off)

	hist.remove(14, stolen, first)
	hist.refuse(15, "on", first)
	hist.reset(16, next)
	hist.cancel(17, first)

	got := hist.judge(30, hist.now+keyrules.ResetWait, first)
	if !good(got) || !got.Refuse || got.Replaced != nil {
		t.Errorf("%+v", got)
	}

	if !slices.Equal(got.Ignored, []int64{12, 13}) {
		t.Errorf("ignored %v", got.Ignored)
	}
}

// A machine whose clock is behind does not see the request in force, so the new key is a stranger.
func TestASlowClockDropsWhatTheNewKeySigns(t *testing.T) {
	t.Parallel()

	hist := lostKey(t)
	next, added := hist.next, newKey(t)
	hist.now += keyrules.ResetWait
	hist.add(21, added, &next)

	due := hist.changes[1].At + keyrules.ResetWait
	version := keyrules.Version{KeyID: next.id, Index: 30, At: hist.now}

	got := keyrules.Replay(owner, noMove(), hist.changes, due-1).Judge(version)
	if !got.Unregistered || !slices.Equal(got.Ignored, []int64{21}) {
		t.Errorf("slow: %+v", got)
	}

	got = keyrules.Replay(owner, noMove(), hist.changes, hist.now).Judge(version)
	if !good(got) || len(got.Ignored) != 0 {
		t.Errorf("right: %+v", got)
	}
}

func TestTwoThousandEntriesAreVerifiedOnce(t *testing.T) {
	t.Parallel()

	const entries = 2000

	first := newKey(t)
	hist := newHistory(t)
	hist.add(1, first, nil)

	for index := int64(2); index <= entries; index++ {
		hist.refuse(index, "on", first)
	}

	history := keyrules.Replay(owner, noMove(), hist.changes, hist.now)

	for index := range int64(20) {
		version := keyrules.Version{KeyID: first.id, Index: entries + index, At: hist.now}
		if got := history.Judge(version); !good(got) || len(got.Ignored) != 0 {
			t.Fatalf("%+v", got)
		}
	}

	parsed, verified := keyrules.Parses(history), keyrules.Verifications(history)
	if parsed != 1 || verified != entries-1 {
		t.Errorf("parsed %d keys and verified %d signatures", parsed, verified)
	}
}

func TestOnlyTheHubsTimeFormIsRead(t *testing.T) {
	t.Parallel()

	const written = "2026-12-22T00:00:41Z"

	live := strings.Replace(
		firstEntry(t, newKey(t)),
		time.Unix(start, 0).UTC().Format(time.RFC3339),
		written,
		1,
	)

	_, err := keyrules.ParseLine([]byte(live), 283)
	if err != nil {
		t.Fatal(err)
	}

	for _, other := range []string{
		"2026-12-22T00:00:41.5Z",
		"2026-12-22T00:00:41.000Z",
		"2026-12-22T00:00:41,5Z",
		"2026-12-22T0:00:41Z",
		"2026-12-22T00:00:41+00:00",
	} {
		_, err = keyrules.ParseLine([]byte(strings.Replace(live, written, other, 1)), 283)
		if err == nil {
			t.Errorf("read the time %s", other)
		}
	}
}

// A hub writes an entry that does not count, dated past the due time, then dates the rest before it.
func TestTimeMovesWithIgnoredEntriesAndNeverBack(t *testing.T) {
	t.Parallel()

	hist := lostKey(t)
	old, next, added := hist.old, hist.next, newKey(t)
	early := hist.now
	hist.now += keyrules.ResetWait
	hist.log(21, entry(keyrules.KindOff))
	hist.now = early
	hist.add(22, added, &next)

	for _, key := range []holder{next, added} {
		got := hist.judge(30, early, key)
		if !good(got) || got.Replaced == nil || !slices.Equal(got.Ignored, []int64{21}) {
			t.Errorf("%+v", got)
		}
	}

	if got := hist.judge(30, early, old); got.Removed != nil || !got.Unregistered {
		t.Errorf("the old key: %+v", got)
	}

	if got := hist.judge(21, early, next); !got.Unregistered {
		t.Errorf("before the entry that moved time: %+v", got)
	}
}
