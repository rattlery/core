package claims

type BuildChange struct {
	Added   []Hit
	Changed []Hit
	Foreign []Hit
	Unread  []Hit
}

func NewIn(older, newer *Code) (BuildChange, bool) {
	out := BuildChange{Added: nil, Changed: nil, Foreign: nil, Unread: nil}
	if older.Rules != newer.Rules || !older.whole() || !newer.whole() {
		return out, false
	}

	newCommands(older.Commands, newer.Commands, &out)

	if len(libraryHits(older.Foreign)) == 0 {
		out.Foreign = libraryHits(newer.Foreign)
	}

	unread := map[string]bool{}
	for idx := range older.Unread {
		unread[older.Unread[idx].File] = true
	}

	for idx := range newer.Unread {
		if !unread[newer.Unread[idx].File] {
			out.Unread = append(out.Unread, newer.Unread[idx])
		}
	}

	return out, true
}

func (c *Code) whole() bool {
	return !c.Partial && c.MoreCommands == 0 && c.MoreForeign == 0 && c.MoreUnread == 0
}

func libraryHits(hits []Hit) []Hit {
	var out []Hit

	for idx := range hits {
		if hits[idx].Where == InLibrary {
			out = append(out, hits[idx])
		}
	}

	return out
}

type stepKey struct{ file, step string }

func newCommands(older, newer []Hit, out *BuildChange) {
	hashes := map[stepKey]map[string]int{}

	for idx := range older {
		if hit := &older[idx]; hit.Where == InLibrary {
			key := stepKey{file: hit.File, step: hit.Step}
			if hashes[key] == nil {
				hashes[key] = map[string]int{}
			}

			hashes[key][hit.Hash]++
		}
	}

	said := map[stepKey]bool{}

	for idx := range newer {
		hit := newer[idx]
		key := stepKey{file: hit.File, step: hit.Step}

		switch {
		case hit.Where != InLibrary || said[key]:
		case hashes[key] == nil:
			out.Added, said[key] = append(out.Added, hit), true
		case hashes[key][hit.Hash] == 0:
			out.Changed, said[key] = append(out.Changed, hit), true
		default:
			hashes[key][hit.Hash]--
		}
	}
}
