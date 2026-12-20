package translog

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/rattlery/core/canon"
	"github.com/rattlery/core/manifest"
)

const (
	jobDigits   = 32
	maxBuilder  = 64
	shortCommit = 40
	longCommit  = 64
	workflowDir = ".github/workflows/"
	refTagStart = "refs/tags/v"
	ciSuffix    = "@refs/tags/v*"
	ciPrefix    = "ci:github:"
)

type rule struct {
	check    func(canon.Value) bool
	required bool
}

//nolint:gochecknoglobals // a closed list of the contract
var quarantineReasons = []string{
	"secret",
	"privacy",
	"legal",
	"malware",
	"illegal",
	"not-a-package",
}

var (
	builderForm  = regexp.MustCompile("^[a-z0-9-]{1,64}$")
	workflowForm = regexp.MustCompile(`^\.github/workflows/[A-Za-z0-9._-]+\.(yml|yaml)$`)
	refForm      = regexp.MustCompile("^https://[a-zA-Z0-9._~/:%#?=&-]*$")
)

func textCheck(pred func(string) bool) func(canon.Value) bool {
	return func(val canon.Value) bool { return val.Kind == canon.String && pred(val.Text) }
}

//nolint:gocritic // the contract passes it by value
func numCheck(val canon.Value) bool {
	return val.Kind == canon.Number
}

//nolint:revive // the order rule is the only difference between the two lists
func listCheck(low, high int, pred func(string) bool, ascending bool) func(canon.Value) bool {
	return func(val canon.Value) bool {
		if val.Kind != canon.Array || len(val.Items) < low || len(val.Items) > high {
			return false
		}

		for index, item := range val.Items {
			if item.Kind != canon.String || !pred(item.Text) {
				return false
			}

			if ascending && index > 0 && val.Items[index-1].Text >= item.Text {
				return false
			}
		}

		return true
	}
}

func oneOf(values ...string) func(string) bool {
	return func(text string) bool { return slices.Contains(values, text) }
}

func validOwner(text string) bool {
	_, _, err := manifest.ParseName(text + "/x")

	return err == nil
}

func validName(text string) bool {
	_, _, err := manifest.ParseName(text)

	return err == nil
}

func validKeyID(text string) bool {
	return isLowerHex(text, idLength)
}

func validText(text string) bool {
	return text != "" && len(text) <= maxText
}

func validRef(text string) bool {
	return len(text) <= maxText && refForm.MatchString(text)
}

func validCommit(text string) bool {
	return isLowerHex(text, shortCommit) || isLowerHex(text, longCommit)
}

func validProduct(text string) bool {
	return oneOf("rtly", "toolchain", "checker")(text)
}

func req(check func(canon.Value) bool) rule {
	return rule{check: check, required: true}
}

func opt(check func(canon.Value) bool) rule {
	return rule{check: check, required: false}
}

//nolint:gocritic // the contract passes it by value
func rolesCheck(val canon.Value) bool {
	if val.Kind != canon.Array {
		return false
	}

	var got []string

	for _, item := range val.Items {
		got = append(got, item.Text)
	}

	return slices.Equal(got, []string{"output"}) || slices.Equal(got, []string{"proof"}) ||
		slices.Equal(got, []string{"output", "proof"})
}

//nolint:gochecknoglobals // built once from the table below
var kindRules = sync.OnceValue(func() map[string]map[string]rule {
	hash, keyID := textCheck(validHash), textCheck(validKeyID)
	owner, name := textCheck(validOwner), textCheck(validName)
	version, product := textCheck(manifest.ValidVersion), textCheck(validProduct)
	text, ref := textCheck(validText), textCheck(validRef)
	seeOp := func(values ...string) rule { return req(textCheck(oneOf(values...))) }

	return map[string]map[string]rule{
		keyOwner: {keyOwner: req(owner), keyKey: opt(keyID)},
		keyKey: {
			keyOwner: req(owner), keyOp: seeOp("add", opRevoke, opRecover), keyKey: req(keyID),
			keyFrom: opt(numCheck),
		},
		kindBind: {
			keyName:    req(name),
			keyOp:      seeOp("add", "remove"),
			keyPublish: req(textCheck(validPublisher)),
		},
		kindCancel: {
			keyOwner:  req(owner),
			keyTarget: req(hash),
			keyOf: seeOp(
				"add",
				opRecover,
				"unhold",
				"rule",
				opRevoke,
				"withdraw",
				kindQuarantine,
			),
		},
		kindPolicy: {
			keyOwner: opt(
				owner,
			),
			keyName: opt(name),
			keyOp:   seeOp("hold", "unhold", kindRelease, opRecover),
			keyVersion: opt(
				version,
			),
			keyValue: opt(textCheck(oneOf("login", "key"))),
		},
		"publish": {keyName: req(name), keyVersion: req(version), keyManifest: req(hash)},
		"recheck": {
			keyName: opt(
				name,
			),
			keyProduct:  opt(product),
			keyVersion:  req(version),
			keyManifest: req(hash),
			keyResult:   seeOp("match", "differ", "error"),
			keyJob:      req(textCheck(validJob)),
			keyBuilder:  req(textCheck(builderForm.MatchString)),
		},
		keyLabel: {
			keyName: opt(name), keyOwner: opt(owner), keyVersion: opt(version),
			keyLabel: seeOp("yanked", "disputed", "impersonation"), keyOp: seeOp("set", "clear"),
			keyReason: req(text), keyRef: req(ref),
		},
		"withdraw": {keyName: req(name), keyVersion: req(version), keyRoles: req(rolesCheck)},
		kindQuarantine: {
			keyName: opt(
				name,
			),
			keyVersion: opt(version),
			keyOwner:   opt(owner),
			keyReason:  req(textCheck(oneOf(quarantineReasons...))),
			keyRef:     req(ref),
			keyBlocks:  opt(listCheck(0, maxBlocks, validHash, true)),
		},
		kindAdvisory: {
			keyName:     opt(name),
			keyProduct:  opt(product),
			keyVersions: opt(listCheck(1, maxListed, manifest.ValidVersion, false)),
			keyHashes:   opt(listCheck(1, maxListed, validHash, true)),
			keyRef:      req(ref),
		},
		kindRelease: {
			keyProduct: req(
				product,
			),
			keyVersion: req(version),
			keyCommit:  req(textCheck(validCommit)),
			keySums:    req(hash),
		},
		kindOrder: {
			keyOp: seeOp("freeze", "thaw", "clear"), keyReason: req(text), keyRef: req(ref),
			keySince: opt(numCheck), keyFrom: opt(numCheck), keyTo: opt(numCheck),
		},
		kindSeal: {
			keySize: req(
				numCheck,
			),
			keyAt:     req(numCheck),
			keyHeads:  req(hash),
			keyBefore: opt(numCheck),
		},
	}
})

func validJob(text string) bool {
	return isLowerHex(text, jobDigits)
}

//nolint:gocritic // the contract passes it by value
func (e Entry) validFields() bool {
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
func (e Entry) has(key string) bool {
	_, ok := e.field(key)

	return ok
}

//nolint:gocritic // the contract passes it by value
func (e Entry) exactlyOne(keys ...string) bool {
	count := 0

	for _, key := range keys {
		if e.has(key) {
			count++
		}
	}

	return count == 1
}

//nolint:cyclop,gocritic // flat checks, and the arguments are passed by value as the contract says
func (e Entry) validCombination() bool {
	//nolint:varnamelen // short name in a short scope
	op := e.Text(keyOp)

	switch e.kind {
	case keyKey:
		return op == opRevoke || !e.has(keyFrom)
	case kindPolicy:
		return e.validPolicy(op)
	case kindRecheck:
		return e.exactlyOne(keyName, keyProduct)
	case kindAdvisory:
		return e.validAdvisory()
	case keyLabel:
		return e.exactlyOne(keyName, keyOwner) && (!e.has(keyVersion) || e.has(keyName))
	case kindQuarantine:
		return e.validQuarantine()
	case kindOrder:
		return e.validOrder(op)
	default:
		return true
	}
}

//nolint:gocritic // the contract passes it by value
func (e Entry) validAdvisory() bool {
	if !e.exactlyOne(keyName, keyProduct) {
		return false
	}

	if e.has(keyName) {
		return e.has(keyVersions) && !e.has(keyHashes)
	}

	return e.exactlyOne(keyVersions, keyHashes)
}

//nolint:gocritic // the contract passes it by value
func (e Entry) validPolicy(op string) bool {
	if !e.exactlyOne(keyOwner, keyName) || e.has(keyVersion) != (op == kindRelease) ||
		e.has(keyValue) != (op == opRecover) {
		return false
	}

	return true
}

//nolint:gocritic // the contract passes it by value
func (e Entry) validQuarantine() bool {
	if e.has(keyOwner) {
		return !e.has(keyName) && !e.has(keyVersion) && !e.has(keyBlocks)
	}

	if !e.has(keyName) || !e.has(keyVersion) || !e.has(keyBlocks) {
		return false
	}

	return len(e.List(keyBlocks)) == 0 ||
		!slices.Contains([]string{"secret", "not-a-package"}, e.Text(keyReason))
}

//nolint:gocritic // the contract passes it by value
func (e Entry) validOrder(op string) bool {
	from, hasFrom := e.Number(keyFrom)
	//nolint:varnamelen // short name in a short scope
	to, hasTo := e.Number(keyTo)

	switch op {
	case "freeze":
		return e.has(keySince) && !hasFrom && !hasTo
	case "clear":
		return hasFrom && hasTo && from < to
	default:
		return !hasFrom && !hasTo
	}
}

//nolint:varnamelen // short name in a short scope
func validBy(by string) bool {
	if by == "hub" {
		return true
	}

	kind, rest, found := strings.Cut(by, ":")
	if !found {
		return false
	}

	switch kind {
	case keyKey, string(RoleOperator), string(RoleRelease), string(RoleJob):
		return validKeyID(rest)
	case "login":
		return validHash(rest)
	case "ci":
		_, err := ParsePublisher(by)

		return err == nil
	}

	return false
}

func validPublisher(text string) bool {
	_, err := ParsePublisher(text)

	return err == nil
}

func decimalID(text string) (uint64, bool) {
	if text == "" || (len(text) > 1 && text[0] == '0') {
		return 0, false
	}

	for index := range len(text) {
		if text[index] < '0' || text[index] > '9' {
			return 0, false
		}
	}

	id, err := strconv.ParseUint(text, 10, 64)

	return id, err == nil
}

//nolint:cyclop // one flat check for each part of the form
func ParsePublisher(text string) (Publisher, error) {
	if id, ok := strings.CutPrefix(text, "key:"); ok {
		if !validKeyID(id) {
			return Publisher{}, CodeBadEntry
		}

		return Publisher{Key: id, CI: nil}, nil
	}

	//nolint:varnamelen // short name in a short scope
	body, ok := strings.CutPrefix(text, ciPrefix)
	if !ok {
		return Publisher{}, CodeBadEntry
	}

	body, ok = strings.CutSuffix(body, ciSuffix)
	if !ok {
		return Publisher{}, CodeBadEntry
	}

	ids, workflow, ok := strings.Cut(body, ":")
	ownerText, repoText, split := strings.Cut(ids, "/")

	ownerID, ownerOK := decimalID(ownerText)
	repoID, repoOK := decimalID(repoText)

	if !ok || !split || !ownerOK || !repoOK || ownerID == 0 || repoID == 0 ||
		!validWorkflow(workflow) {
		return Publisher{}, CodeBadEntry
	}

	return Publisher{Key: "", CI: &Parts{
		Issuer:       "",
		OwnerID:      ownerID,
		RepositoryID: repoID,
		Workflow:     workflow,
		Ref:          "",
		Trigger:      "",
		SignedAt:     0,
	}}, nil
}

func validWorkflow(path string) bool {
	return len(path) <= maxText && workflowForm.MatchString(path)
}

//nolint:gocritic,varnamelen // the contract passes it by value; short name in a short scope
func CIPublisher(p Parts) string {
	rest, ok := strings.CutPrefix(p.Ref, refTagStart)
	if !ok || rest == "" || strings.Contains(rest, "/") {
		return ""
	}

	if p.Trigger != "push" && p.Trigger != kindRelease {
		return ""
	}

	if !validWorkflow(p.Workflow) || p.OwnerID == 0 || p.RepositoryID == 0 {
		return ""
	}

	owner := strconv.FormatUint(p.OwnerID, 10)
	repo := strconv.FormatUint(p.RepositoryID, 10)

	return ciPrefix + owner + "/" + repo + ":" + p.Workflow + ciSuffix
}
