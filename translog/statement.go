package translog

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/hybrid"
)

const (
	sigSize      = 3373
	wrapperLimit = 1 << 22
	keyExpires   = "expires"
	keyStatement = "statement"
	keySig       = "sig"
	keyBundle    = "bundle"
	keyToolchain = "toolchain"
	keyFiles     = "files"
	kindPublish  = "publish"
	kindRecheck  = "recheck"
)

func badStatement() error { return CodeBadStatement }

//nolint:gocritic // the contract passes it by value
func members(val canon.Value) (map[string]canon.Value, bool) {
	if val.Kind != canon.Object {
		return nil, false
	}

	out := make(map[string]canon.Value, len(val.Members))
	for _, member := range val.Members {
		out[member.Key] = member.Value
	}

	return out, true
}

//nolint:gocritic // the contract passes it by value
func decodeSig(val canon.Value) ([]byte, bool) {
	if val.Kind != canon.String {
		return nil, false
	}

	sig, err := canon.DecodeBase64(val.Text)
	if err != nil || len(sig) != sigSize {
		return nil, false
	}

	return sig, true
}

func ParseStatement(data []byte) (Statement, error) {
	var none Statement

	wrapper, err := canon.Parse(data, wrapperLimit)
	if err != nil {
		return none, badStatement()
	}

	//nolint:varnamelen // short name in a short scope
	fields, ok := members(wrapper)
	if !ok {
		return none, badStatement()
	}

	out, ok := parseWrapper(fields, len(data))
	if !ok {
		return none, badStatement()
	}

	return out, nil
}

//nolint:cyclop // one flat check for each field of the format
func parseWrapper(fields map[string]canon.Value, size int) (Statement, bool) {
	var none Statement

	format, hasFormat := fields[keyFormat]
	value, hasValue := fields[keyStatement]

	if !hasFormat || !hasValue || format.Kind != canon.Number || format.Number != 1 {
		return none, false
	}

	out := Statement{
		value:    value,
		key:      "",
		sig:      nil,
		bundle:   "",
		pub:      hybrid.PublicKey{},
		role:     "",
		verified: false,
	}

	bundle, hasBundle := fields[keyBundle]
	_, hasKey := fields[keyKey]
	_, hasSig := fields[keySig]

	switch {
	case hasBundle:
		if len(fields) != 3 || bundle.Kind != canon.String || bundle.Text == "" {
			return none, false
		}

		out.bundle = bundle.Text
	case hasKey || hasSig:
		if !hasKey || !hasSig || len(fields) != 4 || size > maxStatement || !out.takeKey(fields) {
			return none, false
		}
	default:
		if len(fields) != 2 || size > maxStatement {
			return none, false
		}
	}

	if !out.checkValue() || (out.key == "" && out.bundle == "" && !out.unsignedKind()) {
		return none, false
	}

	return out, true
}

func (s *Statement) takeKey(fields map[string]canon.Value) bool {
	key, sig := fields[keyKey], fields[keySig]
	if key.Kind != canon.String || !validKeyID(key.Text) {
		return false
	}

	decoded, ok := decodeSig(sig)
	if !ok {
		return false
	}

	s.key, s.sig = key.Text, decoded

	return true
}

func (s *Statement) unsignedKind() bool {
	entry := s.entryShell()

	return (entry.kind == keyKey && entry.Text(keyOp) != opRecover) || entry.kind == kindCancel ||
		(entry.kind == kindPolicy && entry.Text(keyOp) == opRecover)
}

func (s *Statement) checkValue() bool {
	fields, ok := members(s.value)
	if !ok {
		return false
	}

	format, kind, expires := fields[keyFormat], fields[keyKind], fields[keyExpires]
	if format.Kind != canon.Number || format.Number != 1 || kind.Kind != canon.String ||
		expires.Kind != canon.Number {
		return false
	}

	entry := s.entryShell()
	if !entry.statementFields() {
		return false
	}

	return s.checkPub(entry, fields)
}

func (s *Statement) entryShell() Entry {
	out := Entry{kind: "", by: "", evidence: "", prev: "", time: 0, carried: nil, fields: nil}

	for _, member := range s.value.Members {
		switch member.Key {
		case keyKind:
			out.kind = member.Value.Text
		case keyExpires, keyFormat, keyPub, keyToolchain, keyFiles:
		default:
			out.fields = append(out.fields, member)
		}
	}

	return out
}

//nolint:gocritic // the contract passes it by value
func (e Entry) statementFields() bool {
	if kindRules()[e.kind] == nil {
		return false
	}

	rules := kindRules()[e.kind]

	for _, member := range e.fields {
		spec, known := rules[member.Key]
		if !known || !spec.check(member.Value) {
			return false
		}
	}

	for key, spec := range rules {
		if _, has := e.field(key); spec.required && !has {
			return false
		}
	}

	return e.validCombination()
}

//nolint:gocritic // the contract passes it by value
func (s *Statement) needsPub(entry Entry) (string, bool) {
	switch entry.kind {
	case keyOwner:
		id := entry.Text(keyKey)

		return id, id != ""
	case keyKey:
		return entry.Text(keyKey), entry.Text(keyOp) != opRevoke
	case kindBind:
		publisher, err := ParsePublisher(entry.Text(keyPublish))

		return publisher.Key, err == nil && publisher.Key != "" && entry.Text(keyOp) == "add"
	case kindRecheck:
		return s.key, true
	}

	return "", false
}

//nolint:cyclop,gocritic // flat checks, and the arguments are passed by value as the contract says
func (s *Statement) checkPub(entry Entry, fields map[string]canon.Value) bool {
	_, needed := s.needsPub(entry)
	pubValue, hasPub := fields[keyPub]

	if entry.kind == kindRecheck {
		tool, hasTool := fields[keyToolchain]
		files, hasFiles := fields[keyFiles]

		if !hasTool || !hasFiles || !validHashValue(tool) || !validFiles(files) {
			return false
		}
	} else if _, has := fields[keyToolchain]; has {
		return false
	} else if _, has = fields[keyFiles]; has {
		return false
	}

	if hasPub != needed {
		return false
	}

	if !needed {
		return true
	}

	raw, err := canon.DecodeBase64(pubValue.Text)
	if err != nil || pubValue.Kind != canon.String {
		return false
	}

	key, err := hybrid.ParsePublicKey(raw)
	if err != nil {
		return false
	}

	s.pub = key

	return true
}

//nolint:gocritic // the contract passes it by value
func validHashValue(val canon.Value) bool {
	return val.Kind == canon.String && validHash(val.Text)
}

//nolint:gocritic // the contract passes it by value
func validFiles(val canon.Value) bool {
	if val.Kind != canon.Object || len(val.Members) == 0 || len(val.Members) > maxListed {
		return false
	}

	for _, member := range val.Members {
		if !builderForm.MatchString(member.Key) || !validHashValue(member.Value) {
			return false
		}
	}

	return true
}

func (s *Statement) signed() ([]byte, error) {
	//nolint:wrapcheck // the caller adds the context
	return canon.Encode(s.value, wrapperLimit)
}

func (s *Statement) provesKey() bool {
	entry := s.entryShell()

	return (entry.kind == keyOwner && entry.has(keyKey)) ||
		(entry.kind == keyKey && entry.Text(keyOp) == opRecover)
}

func (s *Statement) Verify(keys func(id string) (hybrid.PublicKey, Role, bool)) error {
	s.verified = false

	if s.key == "" {
		if s.provesKey() {
			return badStatement()
		}

		s.verified = true

		return nil
	}

	message, err := s.signed()
	if err != nil {
		return badStatement()
	}

	key, role, known := s.pub, RoleAccount, true
	if !s.provesKey() {
		key, role, known = keys(s.key)
	}

	want, _ := s.needsPub(s.entryShell())

	if !known || key.ID() != s.key ||
		s.provesKey() && want != s.key ||
		hybrid.Verify(key, hybrid.ContextStatement, message, s.sig) != nil {
		return badStatement()
	}

	s.role, s.verified = role, true

	return nil
}

//nolint:gocritic // the contract passes it by value
func (s Statement) Evidence() string {
	message, err := s.signed()
	if err != nil {
		return ""
	}

	sum := sha256.Sum256(message)

	return "sha256:" + hex.EncodeToString(sum[:])
}

//nolint:gocritic // the contract passes it by value
func (s Statement) Entry(tag string, now int64) (Entry, error) {
	if !s.verified {
		return Entry{}, badStatement()
	}

	entry := s.entryShell()

	fields, _ := members(s.value)
	//nolint:gosec // canon bounds every number to 2^53
	expires := int64(fields[keyExpires].Number)

	life := int64(StatementLife)
	if entry.kind == kindPublish {
		life = PublishLife
	}

	if now > expires || expires > now+life {
		return Entry{}, badStatement()
	}

	by, ok := s.by(entry, tag)
	if !ok {
		return Entry{}, badStatement()
	}

	entry.by, entry.evidence, entry.time = by, s.Evidence(), now

	parsed, err := ParseEntry(entry.Encode())
	if err != nil {
		return Entry{}, badStatement()
	}

	return parsed, nil
}

//nolint:gocritic // the contract passes it by value
func (s Statement) by(entry Entry, tag string) (string, bool) {
	switch {
	case s.bundle != "":
		publisher, err := ParsePublisher(tag)

		return tag, err == nil && publisher.CI != nil
	case s.key == "":
		return "login:" + tag, tag != ""
	case entry.kind == keyOwner && entry.has(keyKey),
		entry.kind == keyKey && entry.Text(keyOp) == opRecover:
		return "login:" + tag, tag != ""
	}

	prefix := map[Role]string{
		RoleAccount: keyKey, RoleOperator: string(RoleOperator),
		RoleRelease: string(RoleRelease), RoleJob: string(RoleJob),
	}[s.role]
	if prefix == "" {
		return "", false
	}

	return prefix + ":" + s.key, true
}
