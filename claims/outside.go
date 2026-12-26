package claims

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

// declaredDeps maps each repository name of a dependency in the manifest to what it is, and
// tells which of them the author's MODULE.bazel states, none unless opts takes those.
func declaredDeps(
	root string,
	opts []Options,
) (whats map[string]string, stated map[string]bool) { //nolint:nonamedreturns // gocritic
	raw, err := os.ReadFile(filepath.Join(root, archive.ManifestName)) //nolint:gosec // the package
	if err != nil {
		return nil, nil
	}

	man, code := manifest.Parse(raw)
	if code != "" {
		return nil, nil
	}

	out := depModules(man.Deps)
	if !statedNames(opts) {
		return out, nil
	}

	stated = map[string]bool{}

	for repo, name := range DirRepoNames(root, man.Deps, opts...) {
		for _, dep := range man.Deps {
			if dep.Name == name {
				out[repo], stated[repo] = dep.Name+" "+dep.Version, true
			}
		}
	}

	return out, stated
}

// depModules also gives a dependency with a full name the module name it had before the move,
// unless another dependency has that name too.
func depModules(deps []manifest.Dep) map[string]string {
	out := make(map[string]string, len(deps))
	older := map[string][]string{}

	for _, dep := range deps {
		owner, name, err := manifest.ParseName(dep.Name)
		if err != nil {
			continue
		}

		what := dep.Name + " " + dep.Version
		out[manifest.ModuleName(owner, name)] = what

		account := manifest.Account(owner)
		if manifest.HasHost(owner) && !strings.Contains(account, "/") {
			short := manifest.ModuleName(account, name)
			older[short] = append(older[short], what)
		}
	}

	for module, found := range older {
		_, taken := out[module]
		if len(found) == 1 && !taken {
			out[module] = found[0]
		}
	}

	return out
}

// declared gives the manifest dependency that a label points into.
func (c *closure) declared(dep string) (string, bool) {
	rest, external := strings.CutPrefix(dep, "@")
	module, path, rooted := strings.Cut(rest, "//")
	found, listed := c.outside[module]

	// A label such as "@name" is the target of that name at the root of the repository.
	if external && !rooted && c.stated[module] {
		return found, true
	}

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

	rests := "rests on " + strings.Join(deps, ", ")

	for idx := range props {
		props[idx].Scope = noted(props[idx].Scope, rests)
	}
}
