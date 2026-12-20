package ledger

import (
	"slices"
	"strings"

	"github.com/rattlery/core/translog"
)

type who struct {
	form    string
	key     string
	origin  string
	inForce bool
	login   bool
	role    bool
}

func (w *who) account() bool { return w.form == "key" && w.inForce }

func (w *who) own() bool { return w.account() && w.origin == originOwn }

func (w *who) isLogin() bool { return w.form == "login" && w.login }

func (w *who) isOperator() bool { return w.form == "operator" && w.role }

type judgment struct {
	chain *Chain
	fact  *Fact
	entry *translog.Entry
	snap  *state
	hash  string
	who   who
	at    int64
	dry   bool
}

func (c *Chain) whoIs(by string, snap *state, index int64) who {
	form, rest, _ := strings.Cut(by, ":")
	out := who{form: form, key: "", origin: "", inForce: false, login: false, role: false}

	switch form {
	case "key":
		out.key = rest
		if rec := snap.keys[rest]; rec != nil && !rec.ended {
			out.origin = rec.origin
			out.inForce = true
		}
	case "login":
		out.login = snap.tag != "" && !snap.reserved && rest == snap.tag
	case roleOperator, roleRelease:
		out.role = c.roles.Holds(form, rest, index)
	default:
	}

	return out
}

//nolint:cyclop // flat rule table, one branch per case of the spec
func (c *Chain) isLater(ent *translog.Entry) bool {
	switch ent.Kind() {
	case kindRecheck:
		return !c.isProduct()
	case kindPolicy:
		return ent.Text(fieldOp) != opRecover || ent.Text(fieldName) == ""
	case kindLabel:
		return ent.Text(fieldLabel) != labelYanked || ent.Text(fieldVersion) == "" ||
			ent.Text(fieldName) == ""
	case kindCancel:
		return ent.Text(fieldOf) == "unhold"
	case kindAdvisory:
		return ent.List(fieldHashes) != nil && !c.isProduct()
	case kindKey:
		return !slices.Contains([]string{opAdd, opRevoke, opRecover}, ent.Text(fieldOp))
	}

	return false
}

//nolint:cyclop // one branch per entry class
func (c *Chain) judge(fct *Fact, hash string, dry bool) string {
	entry := &fct.Entry

	switch {
	case entry.Chain() != c.name:
		return codeBadTarget
	case entry.Prev() != c.head:
		return codeBadLink
	case c.evidence[entry.Evidence()]:
		return codeReplayed
	}

	when := entryTime(entry)
	c.cache.fallback = false
	snap := c.advance(fct.Index, when)

	var nobody who

	jud := &judgment{
		chain: c,
		fact:  fct,
		entry: entry,
		snap:  snap,
		hash:  hash,
		who:   nobody,
		at:    when,
		dry:   dry,
	}

	if !c.isProduct() && entry.Kind() != kindOwner && (!snap.hasOwner || c.released(snap, when)) {
		return codeNoRight
	}

	switch {
	case c.isLater(entry):
		return codeLater
	case c.isProduct():
		return jud.product()
	case entry.Kind() == kindOwner:
		return jud.owner()
	}

	return jud.ownerKinds()
}

func (j *judgment) strictBar() bool {
	if j.entry.Kind() == kindPolicy && j.entry.Text(fieldValue) == ruleLogin &&
		j.snap.strict(j.entry.Text(fieldName)) {
		return false
	}

	loginBound := j.who.isLogin() || (j.who.account() && j.who.origin != originOwn)
	if !loginBound {
		return false
	}

	return j.snap.strictN > 0
}

//nolint:cyclop // flat rule table, one branch per case of the spec
func (j *judgment) ownerKinds() string {
	j.who = j.chain.whoIs(j.entry.By(), j.snap, j.fact.Index)
	if j.strictBar() {
		return codeNoRight
	}

	switch j.entry.Kind() {
	case kindKey:
		return j.key()
	case kindBind:
		return j.bind()
	case kindCancel:
		return j.cancel()
	case kindPolicy:
		return j.policy()
	case kindPublish:
		return j.publish()
	case kindWithdraw:
		return j.withdraw()
	case kindLabel:
		return j.label()
	case kindQuarantine:
		return j.quarantine()
	case kindAdvisory:
		return j.advisory()
	}

	return codeBadTarget
}

func (j *judgment) add(kind itemKind, delay int64, ask string, arg *args) {
	j.put(kind, delay, ask, arg, j.fact.Seal, j.fact.Counts)
}

func (j *judgment) addNow(kind itemKind, arg *args) {
	j.put(kind, noDelay, j.entry.By(), arg, -1, 0)
}

func (j *judgment) put(kind itemKind, delay int64, ask string, arg *args, seal, counts int64) {
	if j.dry {
		return
	}

	j.chain.push(&item{
		kind: kind, hash: j.hash, ask: ask, arg: *arg, idx: j.fact.Index, at: j.at,
		delay: delay, seal: seal, counts: counts, num: 0, done: 0, dead: false,
	})
}

func (j *judgment) kill(itm *item) {
	if !j.dry {
		j.chain.kill(itm)
	}
}

func (j *judgment) pending(kind itemKind, one, two string) []*item {
	return j.chain.pendingOf(kind, one, two)
}

func (j *judgment) nameOK(name string) bool {
	return ownerOf(name) == j.chain.ownerName()
}

func (j *judgment) delayed() int64 {
	if j.chain.published() {
		return delayAdd
	}

	return noDelay
}
