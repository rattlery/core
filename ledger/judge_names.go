package ledger

import (
	"slices"
	"strings"
)

//nolint:cyclop // flat rule table, one branch per case of the spec
func (j *judgment) bind() string {
	name := j.entry.Text(fieldName)
	publisher := j.entry.Text(fieldPublisher)

	if !j.nameOK(name) {
		return codeBadTarget
	}

	if !j.who.account() || (j.snap.strict(name) && !j.who.own()) {
		return codeNoRight
	}

	waiting := j.pending(itemBindAdd, name, publisher)
	bound := j.snap.bind[nameKey{name: name, publisher: publisher}] != nil

	var arg args

	arg.name = name
	arg.publisher = publisher

	if j.entry.Text(fieldOp) == opAdd {
		keyed := strings.HasPrefix(publisher, keyPrefix)
		if keyed && !j.snap.inForce(strings.TrimPrefix(publisher, keyPrefix)) {
			return codeBadTarget
		}

		if bound || len(waiting) > 0 {
			return codeNoOp
		}

		j.add(itemBindAdd, j.delayed(), j.entry.By(), &arg)

		return ""
	}

	if !bound && len(waiting) == 0 {
		return codeNoOp
	}

	for _, itm := range waiting {
		j.kill(itm)
	}

	j.addNow(itemBindRemove, &arg)

	return ""
}

func cancelKinds(of string) []itemKind {
	switch of {
	case opAdd:
		return []itemKind{itemKeyAdd, itemBindAdd}
	case opRecover:
		return []itemKind{itemRecover}
	case opRevoke:
		return []itemKind{itemKeyRevoke, itemRetro}
	case kindRule:
		return []itemKind{itemRule}
	case kindWithdraw:
		return []itemKind{itemWithdraw}
	}

	return nil
}

func (j *judgment) cancelQuarantine(target string) string {
	if !j.who.isOperator() {
		return codeNoRight
	}

	for _, itm := range j.chain.byHash[target] {
		if !itm.dead {
			if itm.kind != itemQuarantine {
				return codeBadTarget
			}

			j.kill(itm)

			return ""
		}
	}

	return codeBadTarget
}

func (j *judgment) cancel() string {
	cancelled := j.entry.Text(fieldOf)
	target := j.entry.Text(fieldTarget)

	if cancelled == kindQuarantine {
		return j.cancelQuarantine(target)
	}

	kinds := cancelKinds(cancelled)

	var hit *item

	for _, itm := range j.chain.byHash[target] {
		if !itm.dead && itm.waits() && itm.done == 0 && containsKind(kinds, itm.kind) {
			hit = itm

			break
		}
	}

	if hit == nil {
		return codeBadTarget
	}

	if !j.cancelAllowed(hit, cancelled) {
		return codeNoRight
	}

	j.kill(hit)

	return ""
}

func containsKind(kinds []itemKind, kind itemKind) bool {
	return slices.Contains(kinds, kind)
}

func (j *judgment) cancelAllowed(hit *item, cancelled string) bool {
	strict := hit.arg.name != "" && j.snap.strict(hit.arg.name)

	switch {
	case hit.kind == itemRetro || hit.kind == itemRecover:
		return j.who.own()
	case cancelled == kindWithdraw || cancelled == kindRule || hit.kind == itemBindAdd:
		if strict {
			return j.who.own()
		}

		return j.who.account() || j.who.isLogin()
	}

	return j.who.account() || j.who.isLogin()
}

func (j *judgment) exists(name string) bool {
	return j.snap.verCount[name] > 0 || j.snap.bindCount[name] > 0 || j.chain.bindAdds[name] > 0
}

func (j *judgment) policy() string {
	name := j.entry.Text(fieldName)
	value := j.entry.Text(fieldValue)

	if !j.nameOK(name) {
		return codeBadTarget
	}

	if !j.exists(name) {
		return codeBadTarget
	}

	current := ruleLogin
	if j.snap.strict(name) {
		current = ruleKey
	}

	var arg args

	arg.name = name
	arg.value = value

	switch value {
	case ruleKey:
		if !j.who.account() && !j.who.isLogin() {
			return codeNoRight
		}

		if current == ruleKey {
			return codeNoOp
		}

		j.addNow(itemRule, &arg)
	case ruleLogin:
		return j.loosen(name, current, &arg)
	default:
		return codeBadTarget
	}

	return ""
}

func (j *judgment) loosen(name, current string, arg *args) string {
	if !j.who.own() && !j.who.isLogin() {
		return codeNoRight
	}

	waiting := j.pending(itemRule, name, "")
	if current == ruleLogin || len(waiting) > 0 {
		return codeNoOp
	}

	delay := delayAdd
	if j.who.isLogin() {
		delay = delayRegain
	}

	j.add(itemRule, delay, j.entry.By(), arg)

	return ""
}

func (j *judgment) publisherOK(name, publisher string) bool {
	if j.snap.bind[nameKey{name: name, publisher: publisher}] == nil {
		return false
	}

	if strings.HasPrefix(publisher, ciPrefix) {
		return true
	}

	return j.snap.inForce(strings.TrimPrefix(publisher, keyPrefix))
}

func (j *judgment) publish() string {
	name := j.entry.Text(fieldName)
	version := j.entry.Text(fieldVersion)

	if !j.nameOK(name) {
		return codeBadTarget
	}

	if !j.publisherOK(name, j.entry.By()) {
		return codeNoRight
	}

	if j.snap.versions[nameVersion{name: name, version: version}] != nil {
		return codeVersionExists
	}

	for _, file := range j.fact.Files {
		if j.chain.blocks.Blocked(file, j.fact.Index) {
			return codeBlocked
		}
	}

	var arg args

	arg.name = name
	arg.version = version
	arg.manifest = j.entry.Text(fieldManifest)

	j.addNow(itemPublish, &arg)

	return ""
}

//nolint:cyclop // flat rule table, one branch per case of the spec
func (j *judgment) withdraw() string {
	name := j.entry.Text(fieldName)
	version := j.entry.Text(fieldVersion)

	if !j.nameOK(name) {
		return codeBadTarget
	}

	if !j.who.account() || (j.snap.strict(name) && !j.who.own()) {
		return codeNoRight
	}

	pair := nameVersion{name: name, version: version}
	if j.snap.versions[pair] == nil {
		return codeBadTarget
	}

	roles := rolesOf(j.entry.Text(fieldRoles), j.entry.List(fieldRoles))
	have := map[string]bool{}

	for role := range j.snap.withdrawn[pair] {
		have[role] = true
	}

	for _, itm := range j.pending(itemWithdraw, name, version) {
		for _, role := range itm.arg.roles {
			have[role] = true
		}
	}

	covered := true

	for _, role := range roles {
		covered = covered && have[role]
	}

	if covered {
		return codeNoOp
	}

	var arg args

	arg.name = name
	arg.version = version
	arg.roles = roles

	j.add(itemWithdraw, delayWithdraw, j.entry.By(), &arg)

	return ""
}

//nolint:cyclop // flat rule table, one branch per case of the spec
func (j *judgment) label() string {
	name := j.entry.Text(fieldName)
	version := j.entry.Text(fieldVersion)
	verb := j.entry.Text(fieldOp)

	if !j.nameOK(name) {
		return codeBadTarget
	}

	byOwner := j.who.account() && (!j.snap.strict(name) || j.who.own())
	byPublisher := verb == opSet &&
		(strings.HasPrefix(j.entry.By(), keyPrefix) || strings.HasPrefix(j.entry.By(), ciPrefix)) &&
		j.publisherOK(name, j.entry.By())

	if !byOwner && !byPublisher {
		return codeNoRight
	}

	pair := nameVersion{name: name, version: version}
	if j.snap.versions[pair] == nil {
		return codeBadTarget
	}

	if (verb == opSet) == j.snap.yank[pair] {
		return codeNoOp
	}

	var arg args

	arg.name = name
	arg.version = version
	arg.value = verb

	j.addNow(itemYank, &arg)

	return ""
}
