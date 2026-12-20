package ledger

import (
	"math"
	"slices"
)

type scheduled struct {
	itm *item
	evt event
}

type cache struct {
	snap     *state
	events   []scheduled
	awaiting []*item
	last     event
	index    int64
	upTo     int64
	folded   bool
	valid    bool
	fallback bool
}

func eventOf(itm *item) event {
	if itm.waits() {
		return event{at: itm.counts + itm.delay, class: 0, idx: itm.idx, num: itm.num}
	}

	return event{at: itm.at, class: 1, idx: itm.idx, num: itm.num}
}

func (c *Chain) rebuild(index int64) {
	cch := &c.cache
	*cch = cache{
		snap:     newState(),
		events:   nil,
		awaiting: nil,
		last:     event{at: 0, class: 0, idx: 0, num: 0},
		index:    index,
		upTo:     math.MinInt64,
		folded:   false,
		valid:    true,
		fallback: false,
	}
	c.waiting = map[waitKey][]*item{}

	for _, itm := range c.items {
		itm.done = 0

		if itm.dead {
			continue
		}

		if itm.waits() {
			c.enlist(itm)
		}

		switch {
		case !itm.waits() || known(itm, index):
			cch.events = append(cch.events, scheduled{itm: itm, evt: eventOf(itm)})
		case itm.seal >= 0:
			cch.awaiting = append(cch.awaiting, itm)
		default:
		}
	}

	slices.SortFunc(cch.events, func(left, right scheduled) int {
		return compareEvent(left.evt, right.evt)
	})
	slices.SortStableFunc(cch.awaiting, func(left, right *item) int {
		return cmpInt(left.seal, right.seal)
	})
}

func (c *Chain) schedule(itm *item) {
	cch := &c.cache
	evt := eventOf(itm)

	if cch.folded && compareEvent(evt, cch.last) < 0 {
		cch.valid = false

		return
	}

	pos, _ := slices.BinarySearchFunc(cch.events, evt, func(have scheduled, want event) int {
		return compareEvent(have.evt, want)
	})
	cch.events = slices.Insert(cch.events, pos, scheduled{itm: itm, evt: evt})
}

func (c *Chain) await(itm *item) {
	cch := &c.cache
	pos, _ := slices.BinarySearchFunc(cch.awaiting, itm.seal, func(have *item, want int64) int {
		return cmpInt(have.seal, want)
	})
	cch.awaiting = slices.Insert(cch.awaiting, pos, itm)
}

func (c *Chain) sealedWait(itm *item) {
	cch := &c.cache
	if !cch.valid {
		return
	}

	if itm.seal < cch.index {
		cch.valid = false

		return
	}

	c.await(itm)
}

//nolint:cyclop // one branch per way the cache can stay valid
func (c *Chain) advance(index, upTo int64) *state {
	cch := &c.cache

	switch {
	case c.rebuildAll || !cch.valid || index < cch.index || upTo < cch.upTo:
		c.rebuild(index)
	case index > cch.index:
		for len(cch.awaiting) > 0 && cch.awaiting[0].seal < index {
			itm := cch.awaiting[0]
			cch.awaiting = cch.awaiting[1:]

			if !itm.dead {
				c.schedule(itm)
			}
		}

		cch.index = index

		if !cch.valid {
			c.rebuild(index)
		}
	default:
	}

	c.drain(upTo)

	cch.upTo = max(cch.upTo, upTo)

	return cch.snap
}

func (c *Chain) drain(upTo int64) {
	cch := &c.cache

	for len(cch.events) > 0 && cch.events[0].evt.at <= upTo {
		next := cch.events[0]
		cch.events = cch.events[1:]

		if next.itm.dead {
			continue
		}

		cch.last = next.evt
		cch.folded = true

		if c.step(cch.snap, next.itm, next.evt.at, cch.index) {
			next.itm.done = 1
		} else {
			next.itm.done = 2
		}
	}
}

func (c *Chain) unstamped() {
	if c.cache.fallback {
		c.cache.valid = false
	}

	c.cache.fallback = false
}

func (c *Chain) stamped() {
	c.cache.fallback = false
}

func waitKeys(itm *item) []waitKey {
	all := waitKey{kind: itm.kind, one: "", two: ""}

	//nolint:exhaustive // the default covers every kind keyed by its key
	switch itm.kind {
	case itemBindAdd:
		return []waitKey{all, {kind: itm.kind, one: itm.arg.name, two: itm.arg.publisher}}
	case itemWithdraw:
		return []waitKey{all, {kind: itm.kind, one: itm.arg.name, two: itm.arg.version}}
	case itemRule:
		return []waitKey{all, {kind: itm.kind, one: itm.arg.name, two: ""}}
	default:
		return []waitKey{all, {kind: itm.kind, one: itm.arg.key, two: ""}}
	}
}

func (c *Chain) enlist(itm *item) {
	for _, key := range waitKeys(itm) {
		c.waiting[key] = append(c.waiting[key], itm)
	}
}

func (c *Chain) pendingOf(kind itemKind, one, two string) []*item {
	key := waitKey{kind: kind, one: one, two: two}
	list := c.waiting[key]
	out := list[:0]

	for _, itm := range list {
		if !itm.dead && itm.done == 0 {
			out = append(out, itm)
		}
	}

	clear(list[len(out):])
	c.waiting[key] = out

	return out
}

func (c *Chain) push(itm *item) {
	itm.num = len(c.items)
	c.items = append(c.items, itm)
	c.byHash[itm.hash] = append(c.byHash[itm.hash], itm)

	//nolint:exhaustive // the default covers the kinds that need no lookup
	switch itm.kind {
	case itemPublish:
		c.publishes++
	case itemBindAdd:
		c.bindAdds[itm.arg.name]++
	case itemQuarantine:
		for _, pair := range itm.arg.cover {
			c.quars[pair] = append(c.quars[pair], itm)
		}
	case itemAdvisory:
		for _, version := range itm.arg.versions {
			c.advVersions[version] = true
		}

		for _, hash := range itm.arg.hashes {
			c.advHashes[hash] = true
		}
	default:
	}

	if itm.waits() {
		c.enlist(itm)
	}

	c.version++
	c.place(itm)
}

func (c *Chain) place(itm *item) {
	if !c.cache.valid {
		return
	}

	switch {
	case !itm.waits():
		c.schedule(itm)
	case itm.seal >= 0:
		c.await(itm)
	default:
	}
}

func (c *Chain) kill(itm *item) {
	itm.dead = true

	if itm.kind == itemBindAdd {
		c.bindAdds[itm.arg.name]--
	}

	c.version++
}
