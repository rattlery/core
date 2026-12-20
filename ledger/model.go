package ledger

import "strings"

const (
	delayAdd      int64 = 259200
	delayRevoke   int64 = 259200
	delayWithdraw int64 = 2592000
	delayRegain   int64 = 2592000
	lapseClaim    int64 = 7776000
	reclaimWait   int64 = 2592000

	noDelay  int64 = -1
	maxIndex int64 = 1 << 62

	codeNoRight       = "no_right"
	codeNoOp          = "no_op"
	codeNameTaken     = "name_taken"
	codeVersionExists = "version_exists"
	codeBlocked       = "blocked"
	codeBadTarget     = "bad_target"
	codeBadLink       = "bad_link"
	codeReplayed      = "replayed"
	codeLater         = "later"
	codeBadVersion    = "bad_version"

	codeBadName  = "bad_name"
	codeBadOrder = "bad_order"
	codeBadFold  = "bad_fold"

	ownerPrefix   = "owner/"
	productPrefix = "product/"
	keyPrefix     = "key:"
	loginPrefix   = "login:"
	operatorTag   = "operator:"
	releasePrefix = "release:"
	jobPrefix     = "job:"
	ciPrefix      = "ci:"

	roleOperator = "operator"
	roleRelease  = "release"
	roleJob      = "job"

	originOwn   = "own"
	originLogin = "login"
	viaLogin    = "login"
	viaKey      = "key"

	ruleKey   = "key"
	ruleLogin = "login"

	kindOwner      = "owner"
	kindKey        = "key"
	kindBind       = "bind"
	kindCancel     = "cancel"
	kindPolicy     = "policy"
	kindPublish    = "publish"
	kindWithdraw   = "withdraw"
	kindLabel      = "label"
	kindQuarantine = "quarantine"
	kindAdvisory   = "advisory"
	kindRelease    = "release"
	kindRecheck    = "recheck"
	kindRule       = "rule"

	opAdd     = "add"
	opRevoke  = "revoke"
	opRecover = "recover"
	opRemove  = "remove"
	opSet     = "set"

	fieldName      = "name"
	fieldOwner     = "owner"
	fieldKey       = "key"
	fieldOp        = "op"
	fieldOf        = "of"
	fieldVersion   = "version"
	fieldVersions  = "versions"
	fieldHashes    = "hashes"
	fieldManifest  = "manifest"
	fieldTarget    = "target"
	fieldValue     = "value"
	fieldRoles     = "roles"
	fieldPublisher = "publisher"
	fieldBlocks    = "blocks"
	fieldFrom      = "from"
	fieldLabel     = "label"
	fieldCommit    = "commit"
	fieldChecksums = "checksums"

	stateInForce    = "in_force"
	stateRevoked    = "revoked"
	stateAvailable  = "available"
	stateQuarantine = "quarantined"
	labelAdvisory   = "advisory"
	labelPending    = "pending"
	labelYanked     = "yanked"

	roleOutput = "output"
	roleProof  = "proof"
	roleBoth   = "both"
)

type itemKind string

const (
	itemOwner      itemKind = "owner"
	itemKeyAdd     itemKind = "keyadd"
	itemKeyRevoke  itemKind = "keyrevoke"
	itemRetro      itemKind = "retro"
	itemRecover    itemKind = "recover"
	itemBindAdd    itemKind = "bindadd"
	itemBindRemove itemKind = "bindremove"
	itemRule       itemKind = "rule"
	itemPublish    itemKind = "publish"
	itemWithdraw   itemKind = "withdraw"
	itemYank       itemKind = "yank"
	itemQuarantine itemKind = "quarantine"
	itemAdvisory   itemKind = "advisory"
	itemRelease    itemKind = "release"
)

type nameVersion struct {
	name    string
	version string
}

type nameKey struct {
	name      string
	publisher string
}

//nolint:govet // grouped by meaning
type args struct {
	reserved  bool
	tag       string
	key       string
	origin    string
	via       string
	name      string
	publisher string
	value     string
	version   string
	manifest  string
	commit    string
	checksums string
	lo        int64
	roles     []string
	cover     []nameVersion
	versions  []string
	hashes    []string
	blocks    []string
}

type item struct {
	kind   itemKind
	hash   string
	ask    string
	arg    args
	idx    int64
	at     int64
	delay  int64
	seal   int64
	counts int64
	num    int
	done   uint8
	dead   bool
}

func (it *item) waits() bool { return it.delay != noDelay }

type keyRec struct {
	origin string
	via    string
	start  int64
	end    int64
	added  int64
	ended  bool
}

type bindRec struct {
	by    string
	start int64
	idx   int64
}

type boundRec struct {
	by  string
	idx int64
}

type verRec struct {
	by       string
	manifest string
	hash     string
	idx      int64
}

//nolint:govet // grouped by meaning
type state struct {
	keys      map[string]*keyRec
	bind      map[nameKey]*bindRec
	boundBy   map[nameKey]boundRec
	rule      map[string]string
	versions  map[nameVersion]*verRec
	withdrawn map[nameVersion]map[string]bool
	yank      map[nameVersion]bool
	advised   map[nameVersion]bool
	releases  []ReleaseView
	bindBy    map[string]map[nameKey]struct{}
	verCount  map[string]int
	bindCount map[string]int
	tag       string
	claimAt   int64
	cut       int64
	strictN   int
	reserved  bool
	hasOwner  bool
	ownerIdx  int64
}

func newState() *state {
	return &state{
		keys:      map[string]*keyRec{},
		bind:      map[nameKey]*bindRec{},
		boundBy:   map[nameKey]boundRec{},
		rule:      map[string]string{},
		versions:  map[nameVersion]*verRec{},
		withdrawn: map[nameVersion]map[string]bool{},
		yank:      map[nameVersion]bool{},
		advised:   map[nameVersion]bool{},
		releases:  nil,
		bindBy:    map[string]map[nameKey]struct{}{},
		verCount:  map[string]int{},
		bindCount: map[string]int{},
		tag:       "",
		claimAt:   0,
		cut:       -1,
		strictN:   0,
		reserved:  false,
		hasOwner:  false,
		ownerIdx:  0,
	}
}

func (snap *state) inForce(id string) bool {
	rec := snap.keys[id]

	return rec != nil && !rec.ended
}

func (snap *state) strict(name string) bool {
	return snap.rule[name] == ruleKey
}

func (snap *state) setRule(name, value string) {
	if snap.rule[name] == ruleKey {
		snap.strictN--
	}

	if value == ruleKey {
		snap.strictN++
	}

	snap.rule[name] = value
}

func (snap *state) setBind(pair nameKey, rec *bindRec) {
	snap.delBind(pair)
	snap.bind[pair] = rec
	snap.bindCount[pair.name]++

	if snap.bindBy[rec.by] == nil {
		snap.bindBy[rec.by] = map[nameKey]struct{}{}
	}

	snap.bindBy[rec.by][pair] = struct{}{}
}

func (snap *state) delBind(pair nameKey) {
	rec := snap.bind[pair]
	if rec == nil {
		return
	}

	delete(snap.bind, pair)
	delete(snap.bindBy[rec.by], pair)
	snap.bindCount[pair.name]--
}

func (snap *state) setVersion(pair nameVersion, rec *verRec) {
	if snap.versions[pair] == nil {
		snap.verCount[pair.name]++
	}

	snap.versions[pair] = rec
}

func (snap *state) unbind(key string, low int64) {
	for pair := range snap.bindBy[keyPrefix+key] {
		if snap.bind[pair].idx >= low {
			snap.delBind(pair)
		}
	}
}

func ownerOf(name string) string {
	owner, _, _ := strings.Cut(name, "/")

	return owner
}
