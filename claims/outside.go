package claims

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

// declaredDeps maps the module name of each dependency in the manifest to what it is.
func declaredDeps(root string) map[string]string {
	raw, err := os.ReadFile(filepath.Join(root, archive.ManifestName)) //nolint:gosec // the package
	if err != nil {
		return nil
	}

	man, code := manifest.Parse(raw)
	if code != "" {
		return nil
	}

	out := make(map[string]string, len(man.Deps))

	for _, dep := range man.Deps {
		owner, name, _ := strings.Cut(dep.Name, "/")
		out["rtly_"+owner+"_"+name] = dep.Name + " " + dep.Version
	}

	return out
}

// declared gives the manifest dependency that a label points into.
func (c *closure) declared(dep string) (string, bool) {
	rest, external := strings.CutPrefix(dep, "@")
	module, path, rooted := strings.Cut(rest, "//")
	found, listed := c.outside[module]

	if !external || !rooted || !listed {
		return "", false
	}

	_, plain := parseLabel("//"+path, "")

	return found, plain
}

// restsOn names the dependencies that the proofs of want use, directly or through own libraries.
func (c *closure) restsOn(want label) []string {
	reached := c.reached(want)
	out := make([]string, 0, len(reached))

	for _, lib := range reached {
		out = append(out, c.node(lib).rests...)
	}

	slices.Sort(out)

	return slices.Compact(out)
}

func restOn(props []Property, deps []string) {
	if len(deps) == 0 {
		return
	}

	for idx := range props {
		scope := "rests on " + strings.Join(deps, ", ")
		if props[idx].Scope != "" {
			scope = props[idx].Scope + "; " + scope
		}

		props[idx].Scope = clip(scope, maxName)
	}
}
