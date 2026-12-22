package claims

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// Bundle is every library of one workspace.
type Bundle struct {
	root       string
	Libraries  []Plan
	Properties []Property
	Unproved   []string
}

// Package plans every rattle_library of the workspace at root.
func Package(root string) (Bundle, error) {
	found, err := scan(root)
	if err != nil {
		return Bundle{}, err
	}

	wanted, err := everyLibrary(found)
	if err != nil {
		return Bundle{}, err
	}

	claimed := make(map[label]bool, len(wanted))
	for _, want := range wanted {
		claimed[want] = true
	}

	return bundle(newClosure(root, claimed), wanted)
}

func bundle(walk *closure, wanted []label) (Bundle, error) {
	out := Bundle{Libraries: nil, Properties: nil, Unproved: []string{}, root: walk.root}

	for _, want := range wanted {
		plan, err := walk.plan(want)
		if err != nil {
			return Bundle{}, err
		}

		out.Libraries = append(out.Libraries, plan)
	}

	var modules []string

	for idx, want := range wanted {
		plan := &out.Libraries[idx]
		props, from := unqualified(plan.dir, &plan.pkg)
		relyOn(props, walk.openBelow(want))
		out.Properties, modules = append(out.Properties, props...), append(modules, from...)

		if len(out.Properties) > MaxProperties {
			break
		}

		for _, module := range plan.Unproved {
			if len(wanted) > 1 {
				module = plan.Library + "::" + module
			}

			out.Unproved = append(out.Unproved, module)
		}
	}

	out.Properties = qualify(out.Properties, modules)
	share(out.Libraries, out.Properties)

	return out, nil
}

func relyOn(props []Property, open []string) {
	if len(open) == 0 {
		return
	}

	scope := clip("assumes the unproved modules of "+strings.Join(open, ", "), maxName)
	for idx := range props {
		props[idx].Scope = scope
	}
}

func everyLibrary(found map[string][]string) ([]label, error) {
	if len(found) == 0 {
		return nil, refuse("there is no rattle_library")
	}

	wanted := make([]label, 0, len(found))
	taken := make(map[string]bool, len(found))

	for _, name := range slices.Sorted(maps.Keys(found)) {
		want, err := only(found, name)
		if err != nil {
			return nil, err
		}

		if !targetName.MatchString(name) {
			return nil, refuse("a rattle_library has no plain name")
		}

		if len(found) > 1 && len(name)+len("::"+memorySafe) > maxName {
			return nil, refuse("the name of the library %.60q is too long", name)
		}

		if taken[want.pkg] {
			return nil, refuse("two libraries share the sources of //%.100s", want.pkg)
		}

		taken[want.pkg] = true
		wanted = append(wanted, want)
	}

	return wanted, nil
}

func share(plans []Plan, props []Property) {
	if len(plans) == 1 {
		plans[0].Properties = props

		return
	}

	own := make(map[string][]Property, len(plans))

	for _, prop := range props {
		library, _, _ := strings.Cut(prop.Covers, "::")
		own[library] = append(own[library], prop)
	}

	for idx := range plans {
		plans[idx].Properties = own[plans[idx].Library]
	}
}

// Claims of a built workspace.
func (b *Bundle) Claims(root, hash string) ([]byte, error) {
	var listed []string

	for idx := range b.Libraries {
		rel, err := filepath.Rel(b.root, b.Libraries[idx].dir)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBad, err)
		}

		listed = append(listed, axiomLines(filepath.Join(
			root,
			"bazel-bin",
			rel,
			b.Libraries[idx].Library+".verdict.axioms",
		))...)
	}

	if len(b.Libraries) > 1 {
		slices.Sort(listed)
		listed = slices.Compact(listed)
	}

	return encodePlan(hash, b.Properties, b.Unproved, len(listed))
}

// Unbuilt claims assume every property.
func (b *Bundle) Unbuilt(hash string) ([]byte, error) {
	return encodePlan(hash, assume(slices.Clone(b.Properties)), b.Unproved, 0)
}
