package claims

// BuildChange is what a newer version does when it is built that an older one did not. A step
// that is only gone is not listed.
type BuildChange struct {
	// Added are commands of steps that the older version did not run for a library.
	Added []Hit
	// Changed are commands of steps that it did run, in another way or with other files.
	Changed []Hit
	// Foreign is code that is not Rattle, when the older version had none for a library.
	Foreign []Hit
	// Unread is what cannot be read in a file that the older reading had no trouble with.
	Unread []Hit
}

// NewIn compares two readings. It gives no answer for readings of different rules.
func NewIn(older, newer *Code) (BuildChange, bool) {
	out := BuildChange{Added: nil, Changed: nil, Foreign: nil, Unread: nil}
	if older.Rules != newer.Rules {
		return out, false
	}

	newCommands(older.Commands, newer.Commands, &out)

	if older.MoreForeign == 0 && len(libraryHits(older.Foreign)) == 0 {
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
