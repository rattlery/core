package ledger

import "slices"

//nolint:cyclop // flat rule table, one branch per case of the spec
func (c *Chain) step(snap *state, itm *item, when, index int64) bool {
	if itm.waits() && !c.askerHolds(snap, itm, when, index) {
		return false
	}

	switch itm.kind {
	case itemOwner:
		stepOwner(snap, itm, when)
	case itemKeyAdd:
		snap.keys[itm.arg.key] = &keyRec{
			origin: itm.arg.origin,
			via:    "",
			start:  when,
			end:    0,
			added:  itm.idx,
			ended:  false,
		}
	case itemKeyRevoke:
		return stepRevoke(snap, itm, when)
	case itemRetro:
		snap.unbind(itm.arg.key, itm.arg.lo)
	case itemRecover:
		stepRecover(snap, itm, when)
	case itemBindAdd:
		pair := nameKey{name: itm.arg.name, publisher: itm.arg.publisher}
		snap.setBind(pair, &bindRec{by: itm.ask, start: when, idx: itm.idx})
		snap.boundBy[pair] = boundRec{by: itm.ask, idx: itm.idx}
	case itemBindRemove:
		snap.delBind(nameKey{name: itm.arg.name, publisher: itm.arg.publisher})
	case itemRule:
		snap.setRule(itm.arg.name, itm.arg.value)
	case itemPublish:
		pair := nameVersion{name: itm.arg.name, version: itm.arg.version}
		snap.setVersion(pair, &verRec{
			by:       itm.ask,
			manifest: itm.arg.manifest,
			hash:     itm.hash,
			idx:      itm.idx,
		})
	case itemWithdraw:
		return stepWithdraw(snap, itm)
	case itemYank:
		stepYank(snap, itm)
	case itemAdvisory:
		for _, version := range itm.arg.versions {
			snap.advised[nameVersion{name: itm.arg.name, version: version}] = true
		}
	case itemRelease:
		snap.releases = append(snap.releases, ReleaseView{
			Version:   itm.arg.version,
			Commit:    itm.arg.commit,
			Checksums: itm.arg.checksums,
			Index:     itm.idx,
			Hash:      itm.hash,
		})
	case itemQuarantine:
		return true
	default:
	}

	return true
}

func stepOwner(snap *state, itm *item, when int64) {
	snap.reserved = itm.arg.reserved
	snap.tag = itm.arg.tag
	snap.claimAt = when
	snap.ownerIdx = itm.idx
	snap.hasOwner = true

	if itm.arg.key != "" {
		snap.keys[itm.arg.key] = &keyRec{
			origin: originOwn,
			via:    "",
			start:  when,
			end:    0,
			added:  itm.idx,
			ended:  false,
		}
	}
}

func stepRevoke(snap *state, itm *item, when int64) bool {
	rec := snap.keys[itm.arg.key]
	if rec == nil || rec.ended {
		return false
	}

	rec.ended = true
	rec.end = when
	rec.via = itm.arg.via
	snap.unbind(itm.arg.key, itm.arg.lo)

	return true
}

func stepRecover(snap *state, itm *item, when int64) {
	snap.cut = itm.idx

	for keyID, rec := range snap.keys {
		if !rec.ended {
			rec.ended = true
			rec.end = when
			rec.via = viaLogin

			snap.unbind(keyID, 0)
		}
	}

	snap.keys[itm.arg.key] = &keyRec{
		origin: originLogin,
		via:    "",
		start:  when,
		end:    0,
		added:  itm.idx,
		ended:  false,
	}
}

func stepWithdraw(snap *state, itm *item) bool {
	pair := nameVersion{name: itm.arg.name, version: itm.arg.version}
	if snap.versions[pair] == nil {
		return false
	}

	if snap.withdrawn[pair] == nil {
		snap.withdrawn[pair] = map[string]bool{}
	}

	for _, role := range itm.arg.roles {
		snap.withdrawn[pair][role] = true
	}

	return true
}

func stepYank(snap *state, itm *item) {
	pair := nameVersion{name: itm.arg.name, version: itm.arg.version}
	if itm.arg.value == opSet {
		snap.yank[pair] = true
	} else {
		delete(snap.yank, pair)
	}
}

func rolesOf(text string, list []string) []string {
	switch text {
	case roleOutput:
		return []string{roleOutput}
	case roleProof:
		return []string{roleProof}
	case roleBoth:
		return []string{roleOutput, roleProof}
	}

	return slices.Clone(list)
}
