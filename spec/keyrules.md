# keyrules

| Item | Value |
| --- | --- |
| Owner | `core/keyrules` |
| Imports | the standard library, `canon`, `hybrid`, `manifest`, `move` |
| Golden files | `core/testdata/keyrules/message.json`, `core/testdata/keyrules/list.json` |
| Used by | The client and the hub |

What the log says about an owner's publisher keys, and what follows for a version. The hub replays its log with `State.Note`, which checks no signature, because the hub checked each change before it logged it. A client uses `Replay`, which checks every change once per owner and then judges any number of versions with `History.Judge`. Both use the same rules.

## Key entries

Every entry of a `key-*` kind that belongs to the owner. The line is canonical JSON, and `ParseLine` reads nothing else: no field twice, no other case, no `null`, no space, fields in order. The kinds in this table have only their own fields besides `kind`, `owner`, `publisher` and `time`. A kind that is not known may have more. `publisher` is not read.

The fields of each kind:

| Kind | Fields |
| --- | --- |
| `key-add` | `key`, `key_id`, and `by`, `signed`, `signature` when a registered key signed it |
| `key-remove` | `key_id`, `by`, `signed`, `signature` |
| `key-off` | `by`, `signed`, `signature`, or `key_id` on the one the hub writes after the last key is removed |
| `key-required` | `name`, `setting` |
| `key-compromised` | `key_id`, `since`, `by`, `signed`, `signature` |
| `key-refuse` | `setting` (`on` or `off`), `by`, `signed`, `signature` |
| `key-reset` | `key`, `key_id`, `signed`, `signature` by that new key |
| `key-reset-cancel` | `by`, `signed`, `signature` |

An entry with a `name` and no `owner` belongs to the owner of the name. The move line places an owner without a host under one. `time` is written by the hub, as `2006-01-02T15:04:05Z`, and no other form is read: no fraction of a second.

## Signed messages

A registered key signs with `ContextStatement` from [hybrid.md](hybrid.md). `<owner>` is spelled as in the entry. `signed` and `since` are decimal. Each line ends with a new line.

| Change | Lines after `rattlery key change` |
| --- | --- |
| add, remove | `add` or `remove`, owner, key ID, signed |
| off | `off`, owner, an empty line, signed |
| compromised | `compromised`, owner, key ID, since, signed |
| refuse | `refuse-on` or `refuse-off`, owner, an empty line, signed |
| reset | `reset`, owner, key ID, signed |
| cancel | `reset-cancel`, owner, an empty line, signed |

## When a change counts

Changes count in log order. `by` is a key registered just before the entry. `key_id` is the ID of `key`.

- Without a signature only one counts: `key-add` when no key is registered.
- `signed` is at most 5 minutes after the `time` of the entry, and at most 2 days after the reader's clock.
- The `signed` of a signed add or off is later than that of the last `key-off`.
- A removed key is never added again.
- A removal of the last key, signed by a key that was not yet removed, switches keys off, except for the owner `github.com/rattlery`. A `key-off` with a `key_id` changes nothing.
- `key-required` and unknown kinds change nothing for a client. The hub uses `key-required` for its own rule about one name.
- `key-refuse` has a later `signed` than the `key-refuse` before it.

A change that does not count is ignored and reported. It never refuses a version by itself.

Time moves on with every key entry of the owner, counted or not, and never goes back: a request that is in force stays so, also when a later entry carries an earlier `time`. The state at a version follows the same rule over the entries before it. Entries of another owner move nothing.

## Marks

`key-compromised` counts when `key_id` was registered and is removed now, `by` is another key that is registered now and was added below `since`, and `since` is not past the removal of `key_id`. A second mark of the same key also needs a later `signed`, and a `by` added below the old `since`. It replaces the old `since`, up or down.

A version is marked when its key is `key_id` and its log number is at least `since`. A `since` equal to the removal entry marks nothing. `key-off` clears neither marks nor the refuse switch.

## A new key after a lost one

`key-reset` is a request without a signature by an old key. The signature of the new key shows only that the asker holds it.

- It waits when the owner has keys and the new key is neither registered nor removed.
- A later request replaces it and starts the wait again.
- A `key-add` or `key-remove` of the waiting key drops the request.
- `key-reset-cancel` by a registered key cancels whatever waits. Its `signed` is later than that of the last cancel and of the last `key-off`. It counts only when its `time` is before the request is due.
- A `key-off` drops a waiting request.
- The request is due 3 days after its `time` (`ResetWait`). It comes into force for an entry whose `time` is due or later, and a client also needs its own clock to have reached that time.
- In force, the new key replaces every old key. A version by an old key is refused when it was logged at the request or later and its `time` is due or later.
- The new key cannot mark a key from a number at or below the request.

A client warns that the signing key changed once per owner and request, when its saved list knew an older key, or the request came into force less than 90 days ago (`NoticeAge`).

The clock is the hub's. A machine whose own clock is behind does not yet see the request in force: it ignores changes signed by the new key, and warns about versions signed by it. A clock more than 2 days behind also ignores the newest signed changes. A hub that back-dates a request skips the wait. Only a monitor of the log can see that.

## What follows for a version

For a version at log number i:

- It needs a signature when the owner had keys at i.
- It is refused when its key was removed at or before i, or replaced as above.
- It gets a warning when it is signed by a key the owner did not have, while the owner had keys.
- It is marked as above, and refused only if the owner switched that on.

## The key list

The list names the log entries that change one owner's keys, so a client can fetch each with its inclusion proof. Two lines, each ended with a new line: the list in canonical JSON, then the hub's envelope over the first line under `ContextKeyList`.

```text
{"entries":[412,415,912],"format":1,"owner":"github.com/acme","size":950}
{"format":1,"key":"<hub key id>","sig":"<base64>"}
```

`entries` is not empty and rises strictly. `size` is the log size at signing. It is for monitors, and a client never compares it.

A client checks the signature, the form and the owner (`OpenList`), that every number is below the checkpoint (`Below`), and that every number it saved is still there (`Holds`). It then checks each entry's inclusion proof and the hub's signature as in [v0.md](v0.md), and that its kind starts with `key-` and it belongs to the owner.

## API

```go
package keyrules

var ErrLine, ErrList, ErrRejected error

func ParseLine(line []byte, index int64) (Change, error)
func Place(owner string, moved move.Line) string
func Message(action, owner, keyID string, signed int64) []byte
func CompromisedMessage(owner, keyID string, since, signed int64) []byte

func NewState() *State
func (s *State) Note(change *Change)
func (s *State) Apply(change *Change, now int64) error
func (s *State) Advance(when int64)

func Replay(owner string, moved move.Line, changes []Change, now int64) *History
func (h *History) Judge(version Version) Verdict
func TellsKeyChange(replaced *Request, warned int64, knewOld bool, now int64) bool

func SealList(signer hybrid.Signer, owner string, entries []int64, size int64) ([]byte, error)
func OpenList(data []byte, hub hybrid.PublicKey, owner string) (List, error)
```

`State` also has the questions the hub asks of it: `Locked`, `HeldAt`, `ProofNeededAt`, `CouldSign` and `RevokedFor`.
