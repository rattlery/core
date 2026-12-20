package ledger

import "strings"

//nolint:cyclop // one branch per owner kind
func (j *judgment) owner() string {
	claimant := j.entry.By()
	reserved := strings.HasPrefix(claimant, operatorTag)
	keyID := j.entry.Text(fieldKey)

	switch {
	case reserved:
		if !j.chain.operator(claimant, j.fact.Index) || keyID != "" {
			return codeNoRight
		}
	case strings.HasPrefix(claimant, loginPrefix):
		if keyID == "" {
			return codeNoRight
		}
	default:
		return codeNoRight
	}

	if j.snap.hasOwner {
		if !j.chain.released(j.snap, j.at) {
			return codeNameTaken
		}

		if !j.dry {
			j.chain.lapsed = append(
				j.chain.lapsed,
				Lapse{Tag: j.snap.tag, At: j.snap.claimAt + lapseClaim},
			)
			j.chain.resetItems()
		}
	}

	//nolint:exhaustruct_v5 // the other fields stay zero
	arg := args{reserved: reserved, key: keyID}
	if !reserved {
		arg.tag = strings.TrimPrefix(claimant, loginPrefix)
	}

	j.addNow(itemOwner, &arg)

	return ""
}

func (j *judgment) key() string {
	switch j.entry.Text(fieldOp) {
	case opAdd:
		return j.keyAdd()
	case opRevoke:
		return j.keyRevoke()
	case opRecover:
		return j.keyRecover()
	}

	return codeLater
}

func (j *judgment) keyAdd() string {
	target := j.entry.Text(fieldKey)

	var origin string

	delay := noDelay

	switch {
	case j.who.account():
		origin = j.who.origin
		delay = j.delayed()
	case j.who.isLogin():
		origin = originLogin
	case j.who.isOperator() && j.snap.reserved:
		if len(j.snap.keys) > 0 || len(j.pending(itemKeyAdd, "", "")) > 0 {
			return codeNoRight
		}

		origin = originOwn
		delay = delayAdd
	default:
		return codeNoRight
	}

	if j.snap.keys[target] != nil || j.waitingKey(target) {
		return codeNoOp
	}

	//nolint:exhaustruct_v5 // the other fields stay zero
	j.add(itemKeyAdd, delay, j.entry.By(), &args{key: target, origin: origin})

	return ""
}

func (j *judgment) waitingKey(target string) bool {
	return len(j.pending(itemKeyAdd, target, "")) > 0 ||
		len(j.pending(itemRecover, target, "")) > 0
}

func (j *judgment) othersLeft(target string) bool {
	for id, rec := range j.snap.keys {
		if !rec.ended && id != target {
			return true
		}
	}

	for _, it := range j.pending(itemKeyAdd, "", "") {
		if it.ask != keyPrefix+target && strings.HasPrefix(it.ask, keyPrefix) &&
			j.snap.inForce(strings.TrimPrefix(it.ask, keyPrefix)) {
			return true
		}
	}

	return false
}

func (j *judgment) revokeDelay(target string, rec *keyRec) int64 {
	if j.who.isLogin() {
		return noDelay
	}

	if j.who.key == target || (j.who.origin == originOwn && rec.origin == originLogin) {
		return noDelay
	}

	return delayRevoke
}

//nolint:cyclop // flat rule table, one branch per case of the spec
func (j *judgment) keyRevoke() string {
	if !j.who.account() && !j.who.isLogin() {
		return codeNoRight
	}

	target := j.entry.Text(fieldKey)

	rec := j.snap.keys[target]
	if rec == nil {
		return codeBadTarget
	}

	if rec.ended {
		return codeNoOp
	}

	waiting := j.pending(itemKeyRevoke, target, "")
	if len(waiting) > 0 && !j.who.isLogin() {
		return codeNoOp
	}

	from, hasFrom := j.entry.Number(fieldFrom)
	if hasFrom && from > j.fact.Index {
		return codeBadTarget
	}

	if !j.othersLeft(target) {
		return codeNoOp
	}

	delay := j.revokeDelay(target, rec)
	via := viaKey

	if j.who.isLogin() {
		via = viaLogin
	}

	for _, it := range waiting {
		j.kill(it)
	}

	low := j.fact.Index
	if hasFrom && delay != noDelay {
		low = min(from, low)
	}

	//nolint:exhaustruct_v5 // the other fields stay zero
	j.add(itemKeyRevoke, delay, j.entry.By(), &args{key: target, via: via, lo: low})

	if delay == noDelay && hasFrom && from < j.fact.Index {
		//nolint:exhaustruct_v5 // the other fields stay zero
		j.add(itemRetro, delayRevoke, j.entry.By(), &args{key: target, lo: from})
	}

	return ""
}

func (j *judgment) keyRecover() string {
	if !j.who.isLogin() {
		return codeNoRight
	}

	target := j.entry.Text(fieldKey)
	if j.snap.keys[target] != nil || j.waitingKey(target) {
		return codeNoOp
	}

	//nolint:exhaustruct_v5 // the other fields stay zero
	j.add(itemRecover, delayAdd, j.entry.By(), &args{key: target})

	return ""
}
