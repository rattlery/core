package translog

import (
	"slices"
	"strings"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/manifest"
)

const (
	keyBy       = "by"
	keyKind     = "kind"
	keyFormat   = "format"
	keyTime     = "time"
	keyEvidence = "evidence"
	keyPrev     = "prev"
	keyCarried  = "carried"
	keyOp       = "op"
	keyName     = "name"
	keyOwner    = "owner"
	keyVersion  = "version"
	keyProduct  = "product"
	keyValue    = "value"
	keyBlocks   = "blocks"
	keyReason   = "reason"
	keyHashes   = "hashes"
	keyPub      = "pub"
	keyHeads    = "heads"
	keyKey      = "key"
	keyFrom     = "from"
	keyTo       = "to"
	keySince    = "since"
	keyBefore   = "before"
	keyOf       = "of"
	keyLabel    = "label"
	keyRef      = "ref"
	keyRoles    = "roles"
	keySize     = "size"
	keyAt       = "at"
	keyManifest = "manifest"
	keyTarget   = "target"
	keyResult   = "result"
	keyJob      = "job"
	keyBuilder  = "builder"
	keyVersions = "versions"
	keyCommit   = "commit"
	keySums     = "checksums"
	keyPublish  = "publisher"

	kindSeal       = "seal"
	kindBind       = "bind"
	kindCancel     = "cancel"
	kindAdvisory   = "advisory"
	kindRelease    = "release"
	opRevoke       = "revoke"
	opRecover      = "recover"
	kindOrder      = "order"
	kindPolicy     = "policy"
	kindQuarantine = "quarantine"

	asciiFirst = 0x20
	asciiLast  = 0x7e
	idLength   = 64
)

func asciiText(text string) bool {
	for index := range len(text) {
		char := text[index]
		if char < asciiFirst || char > asciiLast || char == '"' || char == '\\' {
			return false
		}
	}

	return true
}

//nolint:gocritic // the contract passes it by value
func plainValue(val canon.Value) bool {
	switch val.Kind {
	case canon.String:
		return asciiText(val.Text)
	case canon.Number:
		return val.Number <= canon.MaxNumber
	case canon.Array:
		return !slices.ContainsFunc(val.Items, func(item canon.Value) bool {
			return item.Kind != canon.String || !asciiText(item.Text)
		})
	case canon.Object, canon.Bool:
		fallthrough
	default:
		return false
	}
}

func badEntry() error {
	return CodeBadEntry
}

//nolint:cyclop // one flat check for each field of the format
func ParseEntry(data []byte) (Entry, error) {
	if len(data) > maxEntry {
		return Entry{}, badEntry()
	}

	root, err := canon.Parse(data, maxEntry)
	if err != nil || root.Kind != canon.Object {
		return Entry{}, badEntry()
	}

	entry := Entry{kind: "", by: "", evidence: "", prev: "", time: 0, carried: nil, fields: nil}
	seen := map[string]canon.Value{}

	for _, member := range root.Members {
		if !asciiText(member.Key) || !plainValue(member.Value) {
			return Entry{}, badEntry()
		}

		seen[member.Key] = member.Value
	}

	//nolint:varnamelen // short name in a short scope
	format, ok := seen[keyFormat]
	if !ok || format.Kind != canon.Number || format.Number != 1 {
		return Entry{}, badEntry()
	}

	entry.kind, ok = textOf(seen, keyKind)
	if !ok {
		return Entry{}, badEntry()
	}

	if _, known := kindRules()[entry.kind]; !known {
		return Entry{}, badEntry()
	}

	if !takeCommon(&entry, seen) || !validBy(entry.by) {
		return Entry{}, badEntry()
	}

	for _, member := range root.Members {
		if !slices.Contains(commonKeys(), member.Key) {
			entry.fields = append(entry.fields, member)
		}
	}

	if !entry.validFields() {
		return Entry{}, badEntry()
	}

	if entry.carried != nil && !entry.Carryable() {
		return Entry{}, badEntry()
	}

	return entry, nil
}

func commonKeys() []string {
	return []string{keyFormat, keyKind, keyBy, keyEvidence, keyPrev, keyTime, keyCarried}
}

func textOf(fields map[string]canon.Value, key string) (string, bool) {
	val, ok := fields[key]
	if !ok || val.Kind != canon.String {
		return "", false
	}

	return val.Text, true
}

func numberOf(fields map[string]canon.Value, key string) (int64, bool) {
	val, ok := fields[key]
	if !ok || val.Kind != canon.Number {
		return 0, false
	}

	//nolint:gosec // canon bounds every number to 2^53
	return int64(val.Number), true
}

//nolint:cyclop // one flat check for each field of the format
func takeCommon(
	//nolint:varnamelen // short name in a short scope
	e *Entry,
	seen map[string]canon.Value,
) bool {
	//nolint:varnamelen // short name in a short scope
	var ok bool

	if e.by, ok = textOf(seen, keyBy); !ok {
		return false
	}

	if e.time, ok = numberOf(seen, keyTime); !ok {
		return false
	}

	if _, has := seen[keyEvidence]; has {
		if e.evidence, ok = textOf(seen, keyEvidence); !ok || !validHash(e.evidence) {
			return false
		}
	} else if e.kind != kindSeal {
		return false
	}

	if _, has := seen[keyPrev]; has {
		if e.prev, ok = textOf(seen, keyPrev); !ok || !validHash(e.prev) {
			return false
		}

		if e.kind == kindSeal || e.kind == kindOrder {
			return false
		}
	}

	if _, has := seen[keyCarried]; has {
		carried, valid := numberOf(seen, keyCarried)
		if !valid {
			return false
		}

		e.carried = &carried
	}

	return true
}

//nolint:gocritic // the contract passes it by value
func (e Entry) value() canon.Value {
	members := []canon.Member{
		{
			Key: keyFormat,
			Value: canon.Value{
				Kind:    canon.Number,
				Members: nil,
				Items:   nil,
				Text:    "",
				Flag:    false,
				Number:  1,
			},
		},
		{Key: keyKind, Value: textValue(e.kind)},
		{Key: keyBy, Value: textValue(e.by)},
		{Key: keyTime, Value: numberValue(e.time)},
	}

	if e.evidence != "" {
		members = append(members, canon.Member{Key: keyEvidence, Value: textValue(e.evidence)})
	}

	if e.prev != "" {
		members = append(members, canon.Member{Key: keyPrev, Value: textValue(e.prev)})
	}

	if e.carried != nil {
		members = append(members, canon.Member{Key: keyCarried, Value: numberValue(*e.carried)})
	}

	members = append(members, e.fields...)
	slices.SortFunc(
		members,
		func(left, right canon.Member) int { return strings.Compare(left.Key, right.Key) },
	)

	return canon.Value{
		Kind:    canon.Object,
		Members: members,
		Items:   nil,
		Text:    "",
		Flag:    false,
		Number:  0,
	}
}

func textValue(text string) canon.Value {
	return canon.Value{
		Kind:    canon.String,
		Members: nil,
		Items:   nil,
		Text:    text,
		Flag:    false,
		Number:  0,
	}
}

func numberValue(number int64) canon.Value {
	return canon.Value{
		Kind:    canon.Number,
		Members: nil,
		Items:   nil,
		Text:    "",
		Flag:    false,
		//nolint:gosec // canon bounds every number to 2^53
		Number: uint64(number),
	}
}

//nolint:gocritic // the contract passes it by value
func (e Entry) Encode() []byte {
	data, err := canon.Encode(e.value(), maxEntry)
	if err != nil {
		return nil
	}

	return data
}

//nolint:gocritic // the contract passes it by value
func (e Entry) Hash() string {
	return manifest.Hash(e.Encode())
}

//nolint:gocritic // the contract passes it by value
func (e Entry) field(key string) (canon.Value, bool) {
	for _, member := range e.fields {
		if member.Key == key {
			return member.Value, true
		}
	}

	//nolint:exhaustruct_v5 // the other fields stay zero
	return canon.Value{}, false
}

//nolint:gocritic // the contract passes it by value
func (e Entry) Text(key string) string {
	val, ok := e.field(key)
	if !ok || val.Kind != canon.String {
		return ""
	}

	return val.Text
}

//nolint:gocritic // the contract passes it by value
func (e Entry) Number(key string) (int64, bool) {
	val, ok := e.field(key)
	if !ok || val.Kind != canon.Number {
		return 0, false
	}

	//nolint:gosec // canon bounds every number to 2^53
	return int64(val.Number), true
}

//nolint:gocritic // the contract passes it by value
func (e Entry) List(key string) []string {
	val, ok := e.field(key)
	if !ok || val.Kind != canon.Array {
		return nil
	}

	out := make([]string, 0, len(val.Items))
	for _, item := range val.Items {
		out = append(out, item.Text)
	}

	return out
}

//nolint:gocritic // the contract passes it by value
func (e Entry) Chain() string {
	if e.kind == kindOrder || e.kind == kindSeal {
		return ""
	}

	if product := e.Text(keyProduct); product != "" {
		return "product/" + product
	}

	if owner := e.Text(keyOwner); owner != "" {
		return "owner/" + owner
	}

	owner, _, err := manifest.ParseName(e.Text(keyName))
	if err != nil {
		return ""
	}

	return "owner/" + owner
}

//nolint:gocritic // the contract passes it by value
func (e Entry) Carryable() bool {
	if e.Class() == ClassStop {
		return true
	}

	return e.kind == kindCancel &&
		slices.Contains([]string{opRevoke, "withdraw", kindQuarantine}, e.Text(keyOf))
}

//nolint:cyclop,gocritic // flat checks, and the arguments are passed by value as the contract says
func (e Entry) Class() Class {
	//nolint:varnamelen // short name in a short scope
	op := e.Text(keyOp)

	var stop bool

	switch e.kind {
	case keyKey:
		stop = op == opRevoke
	case kindBind:
		stop = op == "remove"
	case kindCancel:
		stop = slices.Contains(
			[]string{"add", opRecover, "unhold", "rule"},
			e.Text(keyOf),
		)
	case kindPolicy:
		stop = op == "hold" || (op == opRecover && e.Text(keyValue) == keyKey)
	case keyLabel:
		stop = op == "set"
	case kindQuarantine, kindAdvisory:
		stop = true
	case kindOrder:
		stop = op == "freeze"
	default:
		stop = false
	}

	if stop {
		return ClassStop
	}

	return ClassOther
}
