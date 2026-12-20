package ledger

import (
	"slices"
	"strings"

	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/translog"
)

type waitKey struct {
	kind itemKind
	one  string
	two  string
}

type Chain struct {
	roles       Roles
	blocks      Blocks
	evidence    map[string]bool
	waiting     map[waitKey][]*item
	byHash      map[string][]*item
	quars       map[nameVersion][]*item
	bindAdds    map[string]int
	advVersions map[string]bool
	advHashes   map[string]bool
	head        string
	name        string
	facts       []Fact
	findings    []Finding
	lapsed      []Lapse
	stamps      []stamp
	reach       []int64
	items       []*item
	memo        memo
	cache       cache
	last        int64
	publishes   int
	version     int
	rebuildAll  bool
}

type stamp struct {
	index int64
	at    int64
}

type memo struct {
	run     *sim
	index   int64
	upTo    int64
	version int
}

type noBlocks struct{}

func (noBlocks) Blocked(string, int64) bool { return false }

func newChain(name string, roles Roles, blocks Blocks) *Chain {
	if blocks == nil {
		blocks = noBlocks{}
	}

	chain := &Chain{
		roles:       roles,
		blocks:      blocks,
		evidence:    map[string]bool{},
		waiting:     nil,
		byHash:      nil,
		quars:       nil,
		bindAdds:    nil,
		advVersions: nil,
		advHashes:   nil,
		name:        name,
		head:        "",
		items:       nil,
		findings:    nil,
		lapsed:      nil,
		stamps:      nil,
		reach:       nil,
		facts:       nil,
		cache: cache{
			snap:     nil,
			events:   nil,
			awaiting: nil,
			last:     event{at: 0, class: 0, idx: 0, num: 0},
			index:    0,
			upTo:     0,
			folded:   false,
			valid:    false,
			fallback: false,
		},
		memo:       memo{run: nil, index: 0, upTo: 0, version: 0},
		last:       0,
		publishes:  0,
		version:    0,
		rebuildAll: false,
	}
	chain.resetItems()

	return chain
}

func validName(name string) bool {
	if rest, ok := strings.CutPrefix(name, ownerPrefix); ok {
		_, _, err := manifest.ParseName(rest + "/x")

		return err == nil
	}

	rest, ok := strings.CutPrefix(name, productPrefix)

	return ok && rest != "" && !strings.Contains(rest, "/")
}

func Reduce(name string, facts []Fact, roles Roles, blocks Blocks) (*Chain, error) {
	if !validName(name) {
		return nil, &Error{Code: codeBadName}
	}

	for idx := 1; idx < len(facts); idx++ {
		if facts[idx].Index <= facts[idx-1].Index {
			return nil, &Error{Code: codeBadOrder}
		}
	}

	chain := newChain(name, roles, blocks)
	for idx := range facts {
		chain.Apply(facts[idx])
	}

	return chain, nil
}

func (c *Chain) Sealed(index, seal, counts int64) {
	pos, found := slices.BinarySearchFunc(c.facts, index, func(fct Fact, want int64) int {
		return cmpInt(fct.Index, want)
	})
	if found && c.facts[pos].Seal < 0 {
		c.facts[pos].Seal = seal
		c.facts[pos].Counts = counts
	}

	start, _ := slices.BinarySearchFunc(c.items, index, func(itm *item, want int64) int {
		return cmpInt(itm.idx, want)
	})

	for _, itm := range c.items[start:] {
		if itm.idx != index {
			break
		}

		if itm.seal < 0 {
			itm.seal = seal
			itm.counts = counts

			if itm.waits() {
				c.sealedWait(itm)
			}
		}
	}

	c.version++
}

func (c *Chain) Findings() []Finding {
	return slices.Clone(c.findings)
}

//nolint:gocritic // the contract passes it by value
func (c *Chain) Check(fct Fact) string {
	code := c.judge(&fct, fct.Entry.Hash(), true)
	c.unstamped()

	return code
}

//nolint:gocritic // the contract passes it by value
func (c *Chain) Apply(fct Fact) string {
	hash := fct.Entry.Hash()
	code := c.judge(&fct, hash, false)
	outside := fct.Entry.Chain() != c.name

	if code == codeBadLink || code == codeBlocked || (code == codeBadTarget && outside) {
		c.record(&fct, hash, code)

		if code == codeBadLink {
			c.facts = append(c.facts, fct)
		}

		c.unstamped()
		c.version++

		return code
	}

	at := entryTime(&fct.Entry)
	c.head = hash
	c.stamps = append(c.stamps, stamp{index: fct.Index, at: at})
	c.reach = append(c.reach, max(at, c.lastReach()))
	c.last = fct.Index
	c.evidence[fct.Entry.Evidence()] = true
	c.facts = append(c.facts, fct)

	if code != "" {
		c.record(&fct, hash, code)
	}

	c.stamped()
	c.version++

	return code
}

func (c *Chain) resetItems() {
	c.items = nil
	c.waiting = map[waitKey][]*item{}
	c.byHash = map[string][]*item{}
	c.quars = map[nameVersion][]*item{}
	c.bindAdds = map[string]int{}
	c.advVersions = map[string]bool{}
	c.advHashes = map[string]bool{}
	c.publishes = 0
	c.cache.valid = false
	c.version++
}

func (c *Chain) lastReach() int64 {
	if len(c.reach) == 0 {
		return -maxIndex
	}

	return c.reach[len(c.reach)-1]
}

func (c *Chain) record(fct *Fact, hash, code string) {
	c.findings = append(c.findings, Finding{Entry: hash, Index: fct.Index, Code: code})
}

func entryTime(ent *translog.Entry) int64 {
	if ent.Carried() != nil && ent.Carryable() {
		return *ent.Carried()
	}

	return ent.Time()
}

func (c *Chain) isProduct() bool {
	return strings.HasPrefix(c.name, productPrefix)
}

func (c *Chain) ownerName() string {
	return strings.TrimPrefix(c.name, ownerPrefix)
}

func (c *Chain) operator(by string, index int64) bool {
	holder, ok := strings.CutPrefix(by, operatorTag)

	return ok && c.roles.Holds(roleOperator, holder, index)
}

func (c *Chain) maturing(when, index int64) int64 {
	pos, _ := slices.BinarySearchFunc(c.reach, when, cmpInt)
	if pos < len(c.stamps) {
		return c.stamps[pos].index
	}

	if index == maxIndex {
		return c.last
	}

	c.cache.fallback = true

	return index
}

func known(itm *item, index int64) bool {
	return !itm.waits() || (itm.seal >= 0 && itm.seal < index)
}

type event struct {
	at    int64
	class int
	idx   int64
	num   int
}

func compareEvent(left, right event) int {
	switch {
	case left.at != right.at:
		return cmpInt(left.at, right.at)
	case left.class != right.class:
		return cmpInt(int64(left.class), int64(right.class))
	case left.idx != right.idx:
		return cmpInt(left.idx, right.idx)
	}

	return cmpInt(int64(left.num), int64(right.num))
}

func cmpInt(left, right int64) int {
	switch {
	case left < right:
		return -1
	case left > right:
		return 1
	}

	return 0
}

type sim struct {
	snap    *state
	matured map[int]bool
	failed  map[int]bool
}

//nolint:cyclop // one loop over the event kinds
func (c *Chain) simulate(upTo int64) *sim {
	index := maxIndex

	if c.memo.run != nil && c.memo.version == c.version && c.memo.index == index &&
		c.memo.upTo == upTo {
		return c.memo.run
	}

	out := &sim{snap: newState(), matured: map[int]bool{}, failed: map[int]bool{}}
	events := make([]event, 0, len(c.items))

	for num, itm := range c.items {
		if itm.dead || !known(itm, index) {
			continue
		}

		evt := eventOf(itm)
		evt.num = num

		if evt.at <= upTo {
			events = append(events, evt)
		}
	}

	slices.SortFunc(events, compareEvent)

	for _, evt := range events {
		if c.step(out.snap, c.items[evt.num], evt.at, index) {
			out.matured[evt.num] = true
		} else {
			out.failed[evt.num] = true
		}
	}

	c.memo = memo{run: out, index: index, upTo: upTo, version: c.version}

	return out
}

func (c *Chain) pendingSim(sm *sim, keep func(*item) bool) []*item {
	var out []*item

	for num, itm := range c.items {
		if !itm.dead && itm.waits() && !sm.matured[num] && !sm.failed[num] && keep(itm) {
			out = append(out, itm)
		}
	}

	return out
}

func (c *Chain) askerHolds(snap *state, itm *item, when, index int64) bool {
	if itm.idx < snap.cut {
		return false
	}

	switch {
	case strings.HasPrefix(itm.ask, keyPrefix):
		rec := snap.keys[strings.TrimPrefix(itm.ask, keyPrefix)]
		if rec == nil || rec.ended {
			return false
		}

		return rec.origin == originOwn || snap.strictN == 0
	case strings.HasPrefix(itm.ask, operatorTag):
		return c.operator(itm.ask, c.maturing(when, index))
	}

	return true
}

func (c *Chain) released(snap *state, when int64) bool {
	if !snap.hasOwner || snap.reserved || snap.tag == "" || c.publishes > 0 {
		return false
	}

	return when >= snap.claimAt+lapseClaim
}

func (c *Chain) published() bool {
	return c.publishes > 0
}
