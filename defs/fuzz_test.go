package defs_test

import (
	"strings"
	"testing"

	"github.com/rattlery/core/defs"
)

func FuzzRead(f *testing.F) {
	f.Add(hexBuild, found, "ghost { use Rattle.hex.specs.A as a };", "a.one × specs.A.one")
	f.Add(hexBuild, twin, "ghost { from Rattle.std use List };", "List.nil × specs.byte")
	f.Fuzz(func(t *testing.T, build, text, source, contract string) {
		set := defs.Read(map[string][]byte{buildFile: []byte(build), ownFile: []byte(text)})

		all := set.Defs()
		for at := range all {
			if !strings.Contains(all[at].Text, all[at].Statement) {
				t.Errorf("statement %q is not in %q", all[at].Statement, all[at].Text)
			}

			set.Find(all[at].Name)
		}

		refs := set.Resolve("src/lib.rt", source, contract)[0]
		for at := range refs {
			ref := &refs[at]
			if !strings.HasPrefix(contract[ref.At:], ref.Text) ||
				(ref.Path == "") == (ref.Def.Name == "") {
				t.Errorf("got %+v", ref)
			}
		}

		set.Find(contract)
		set.Libraries()
		defs.Diff(set, set)
	})
}
