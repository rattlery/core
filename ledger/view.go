package ledger

import (
	"cmp"
	"slices"
	"strings"

	"github.com/rattlery/core/manifest"
)

func (c *Chain) Lapses(asOf int64) []Lapse {
	out := slices.Clone(c.lapsed)
	run := c.simulate(asOf)

	if c.released(run.snap, asOf) {
		out = append(out, Lapse{Tag: run.snap.tag, At: run.snap.claimAt + lapseClaim})
	}

	if out == nil {
		out = []Lapse{}
	}

	return out
}

func (c *Chain) Product(asOf int64) ProductView {
	run := c.simulate(asOf)
	releases := slices.Clone(run.snap.releases)

	if releases == nil {
		releases = []ReleaseView{}
	}

	slices.SortStableFunc(releases, func(left, right ReleaseView) int {
		return manifest.CompareVersions(left.Version, right.Version)
	})

	advisories := []AdvisoryView{}

	for _, itm := range c.items {
		if itm.kind == itemAdvisory && !itm.dead {
			advisories = append(advisories, AdvisoryView{
				Versions: nonNil(itm.arg.versions), Hashes: nonNil(itm.arg.hashes), Entry: itm.hash,
			})
		}
	}

	return ProductView{Chain: c.name, Releases: releases, Advisories: advisories}
}

func nonNil(list []string) []string {
	if list == nil {
		return []string{}
	}

	return slices.Clone(list)
}

func (c *Chain) Owner(asOf int64) OwnerView {
	run := c.simulate(asOf)
	snap := run.snap
	released := c.released(snap, asOf)

	view := OwnerView{
		Chain: c.name, Reserved: snap.reserved, Released: released, Tag: snap.tag,
		Keys: []KeyView{}, Waiting: []WaitView{}, Lapses: c.Lapses(asOf), Packages: []PackageView{},
	}

	if released {
		return view
	}

	view.Keys = keyViews(snap)
	view.Waiting = c.waitViews(run)
	view.Packages = c.packageViews(run)

	return view
}

func keyViews(snap *state) []KeyView {
	out := make([]KeyView, 0, len(snap.keys))

	for keyID, rec := range snap.keys {
		state := stateInForce
		ends := int64(0)

		if rec.ended {
			state = stateRevoked
			ends = rec.end
		}

		out = append(out, KeyView{
			ID:     keyID,
			Origin: rec.origin,
			State:  state,
			Added:  rec.added,
			Since:  rec.start,
			Ends:   ends,
			Via:    rec.via,
		})
	}

	slices.SortFunc(
		out,
		func(left, right KeyView) int { return strings.Compare(left.ID, right.ID) },
	)

	return out
}

func waitOf(kind itemKind) string {
	//nolint:exhaustive // every other kind is a withdraw here
	switch kind {
	case itemKeyAdd:
		return "add_key"
	case itemBindAdd:
		return "add_bind"
	case itemKeyRevoke:
		return "revoke"
	case itemRecover:
		return opRecover
	case itemRetro:
		return "retro"
	case itemRule:
		return kindRule
	}

	return "withdraw"
}

func waitSubject(itm *item) string {
	//nolint:exhaustive // every other kind is a withdraw here
	switch itm.kind {
	case itemKeyAdd, itemKeyRevoke, itemRetro, itemRecover:
		return itm.arg.key
	case itemBindAdd:
		return itm.arg.name + " " + itm.arg.publisher
	case itemRule:
		return itm.arg.name + " " + itm.arg.value
	}

	return itm.arg.name + " " + itm.arg.version
}

func (c *Chain) waitViews(run *sim) []WaitView {
	waiting := c.pendingSim(run, func(*item) bool { return true })
	out := make([]WaitView, 0, len(waiting))

	for _, itm := range waiting {
		counts := int64(0)
		if itm.seal >= 0 {
			counts = itm.counts + itm.delay
		}

		out = append(
			out,
			WaitView{
				Entry:   itm.hash,
				Index:   itm.idx,
				Of:      waitOf(itm.kind),
				Subject: waitSubject(itm),
				Counts:  counts,
			},
		)
	}

	slices.SortStableFunc(
		out,
		func(left, right WaitView) int { return cmp.Compare(left.Index, right.Index) },
	)

	return out
}

func (c *Chain) packageViews(run *sim) []PackageView {
	snap := run.snap
	pubs := map[string][]PublisherView{}
	vers := map[string][]verEntry{}

	for pair, rec := range snap.bind {
		pubs[pair.name] = append(
			pubs[pair.name],
			PublisherView{Publisher: pair.publisher, Bound: rec.idx, Since: rec.start},
		)
	}

	for pair, rec := range snap.versions {
		vers[pair.name] = append(vers[pair.name], verEntry{pair: pair, rec: rec})
	}

	names := map[string]bool{}

	for name := range pubs {
		names[name] = true
	}

	for name := range vers {
		names[name] = true
	}

	for _, itm := range c.pendingSim(run, func(it *item) bool { return it.kind == itemBindAdd }) {
		names[itm.arg.name] = true
	}

	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}

	slices.Sort(sorted)

	lab := c.labeller(run)
	out := make([]PackageView, 0, len(sorted))

	for _, name := range sorted {
		rule := ruleLogin
		if snap.strict(name) {
			rule = ruleKey
		}

		out = append(
			out,
			PackageView{
				Name:       name,
				Rule:       rule,
				Publishers: sortedPublishers(pubs[name]),
				Versions:   lab.versionViews(vers[name]),
			},
		)
	}

	return out
}

func sortedPublishers(list []PublisherView) []PublisherView {
	out := slices.Clone(list)
	if out == nil {
		out = []PublisherView{}
	}

	slices.SortFunc(
		out,
		func(left, right PublisherView) int { return strings.Compare(left.Publisher, right.Publisher) },
	)

	return out
}

type verEntry struct {
	rec  *verRec
	pair nameVersion
}

type revoker struct {
	itm *item
	num int
}

type labeller struct {
	chain   *Chain
	run     *sim
	revoked map[string][]revoker
}

func (c *Chain) labeller(run *sim) *labeller {
	lab := &labeller{chain: c, run: run, revoked: map[string][]revoker{}}

	for num, itm := range c.items {
		if itm.dead || (itm.kind != itemKeyRevoke && itm.kind != itemRetro) ||
			(itm.kind == itemKeyRevoke && !itm.waits()) {
			continue
		}

		lab.revoked[itm.arg.key] = append(lab.revoked[itm.arg.key], revoker{itm: itm, num: num})
	}

	return lab
}

func (lab *labeller) versionViews(list []verEntry) []VersionView {
	out := make([]VersionView, 0, len(list))

	for _, one := range list {
		info := lab.labels(one.pair, one.rec)
		out = append(out, VersionView{
			Version:   one.pair.version,
			Manifest:  one.rec.manifest,
			Publish:   one.rec.hash,
			Index:     one.rec.idx,
			By:        one.rec.by,
			State:     info.state,
			Labels:    info.labels,
			Withdrawn: len(lab.run.snap.withdrawn[one.pair]) > 0,
		})
	}

	slices.SortStableFunc(out, func(left, right VersionView) int {
		return manifest.CompareVersions(left.Version, right.Version)
	})

	return out
}

func (c *Chain) covered(pair nameVersion) bool {
	return slices.ContainsFunc(c.quars[pair], func(itm *item) bool { return !itm.dead })
}

type labelled struct {
	state  string
	labels []string
}

func (lab *labeller) reaching(pair nameVersion, rec *verRec) []revoker {
	var out []revoker

	snap := lab.run.snap
	seen := map[string]bool{}
	askers := []string{rec.by}

	if prov, ok := snap.boundBy[nameKey{name: pair.name, publisher: rec.by}]; ok {
		askers = append(askers, prov.by)
	}

	for _, asker := range askers {
		keyID, isKey := strings.CutPrefix(asker, keyPrefix)
		if !isKey || seen[keyID] {
			continue
		}

		seen[keyID] = true

		for _, one := range lab.revoked[keyID] {
			if revokeReaches(snap, one.itm, pair.name, rec) {
				out = append(out, one)
			}
		}
	}

	return out
}

//nolint:cyclop // one branch per label source
func (lab *labeller) labels(pair nameVersion, rec *verRec) labelled {
	snap := lab.run.snap
	set := map[string]bool{}
	revoked := false

	for _, one := range lab.reaching(pair, rec) {
		switch {
		case lab.run.matured[one.num]:
			revoked = true
		case !lab.run.failed[one.num]:
			set[labelPending] = true
		default:
		}
	}

	quarantined := lab.chain.covered(pair)
	state := stateAvailable

	switch {
	case quarantined:
		state = stateQuarantine
		set[stateQuarantine] = true
	case revoked:
		state = stateRevoked
	default:
	}

	if revoked {
		set[stateRevoked] = true
	}

	if snap.yank[pair] {
		set[labelYanked] = true
	}

	if snap.advised[pair] {
		set[labelAdvisory] = true
	}

	labels := make([]string, 0, len(set))
	for label := range set {
		labels = append(labels, label)
	}

	slices.Sort(labels)

	return labelled{state: state, labels: labels}
}

func revokeReaches(snap *state, itm *item, name string, rec *verRec) bool {
	key := itm.arg.key
	prov, ok := snap.boundBy[nameKey{name: name, publisher: rec.by}]

	through := ok && prov.by == keyPrefix+key && prov.idx >= itm.arg.lo
	if rec.by != keyPrefix+key && !through {
		return false
	}

	return rec.idx >= itm.arg.lo
}
