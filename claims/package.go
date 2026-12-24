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
	// Warnings say which libraries are not claimed, and why.
	Warnings []string
}

// Package plans every rattle_library of the workspace at root that can be read, and warns about
// each one it leaves unclaimed.
func Package(root string, opts ...Options) (Bundle, error) {
	found, err := scan(root)
	if err != nil {
		return Bundle{}, err
	}

	found.opts = opts

	wanted := make([]label, 0, len(found.chosen))
	for _, name := range slices.Sorted(maps.Keys(found.chosen)) {
		wanted = append(wanted, label{pkg: found.chosen[name].pkg, name: name})
	}

	walk, wanted, err := readable(root, &found, wanted)
	if err != nil {
		return Bundle{}, err
	}

	out, err := bundle(walk, wanted)
	out.Warnings = slices.Concat(found.warnings, out.Warnings)

	if err != nil && len(found.warnings) > 0 {
		err = fmt.Errorf("%w. Left out: %s", err, leading(found.warnings))
	}

	return out, err
}

// leading gives the first warning, and how many more there are.
func leading(warnings []string) string {
	if len(warnings) == 1 {
		return warnings[0]
	}

	return fmt.Sprintf("%s (and %d more)", warnings[0], len(warnings)-1)
}

// readable drops the libraries that cannot be planned until the rest all can, since a library
// below another is checked again as a dependency once it is not claimed itself.
func readable(root string, found *libraries, wanted []label) (*closure, []label, error) {
	var first error

	for len(wanted) > 0 {
		walk, kept, err := found.pass(root, wanted)
		if first == nil {
			first = err
		}

		if len(kept) == len(wanted) {
			return walk, kept, nil
		}

		wanted = kept
	}

	switch {
	case first != nil:
		return nil, nil, first
	case len(found.warnings) > 0:
		return nil, nil, refuse("there is no rattle_library to claim: %s", leading(found.warnings))
	default:
		return nil, nil, refuse("there is no rattle_library")
	}
}

// pass plans each library once, and gives those that can be claimed together and the first
// failure among the others.
func (l *libraries) pass(root string, wanted []label) (*closure, []label, error) {
	claimed := make(map[label]bool, len(wanted))
	for _, want := range wanted {
		claimed[want] = true
	}

	walk := newClosure(root, claimed, l.opts...)
	kept := make([]label, 0, len(wanted))
	folders := map[string]Plan{}

	plans := make(map[label]Plan, len(wanted))

	var first error

	leave := func(want label, err error) {
		at := l.chosen[want.name]
		l.warnings = append(l.warnings, fmt.Sprintf(
			"%s: the rattle_library %.60q is not claimed: %v", at.place(), want.name, err,
		))

		if first == nil {
			first = err
		}
	}

	for _, want := range wanted {
		plan, err := walk.claim(want, len(wanted))
		if err != nil {
			leave(want, err)

			continue
		}

		plans[want] = plan
	}

	// The others are taken first, so that a late library never takes a folder from one of them.
	for _, group := range walk.split(wanted) {
		kept = append(kept, take(walk, group, plans, folders, leave)...)
	}

	slices.SortStableFunc(kept, func(a, b label) int { return strings.Compare(a.name, b.name) })

	return walk, l.apart(kept, folders), first
}

// take gives a folder to one of the planned libraries, the late ones or the others.
func take(
	walk *closure, wanted []label, plans map[label]Plan, folders map[string]Plan,
	leave func(label, error),
) []label {
	var kept []label

	for _, want := range wanted {
		plan, planned := plans[want]
		if !planned {
			continue
		}

		late := walk.late(want)

		// A late library must not get the whole package refused.
		if late {
			err := standing(walk, want, &plan, nil)
			if err != nil {
				leave(want, err)

				continue
			}
		}

		other, taken := folders[want.pkg]
		if !taken || !late && plan.pkg.proved && !other.pkg.proved {
			folders[want.pkg] = plan
		}

		kept = append(kept, want)
	}

	return kept
}

func (c *closure) claim(want label, among int) (Plan, error) {
	if !targetName.MatchString(want.name) {
		return Plan{}, refuse("a rattle_library has no plain name")
	}

	if among > 1 && len(want.name)+len("::"+memorySafe) > maxName {
		return Plan{}, refuse("the name of the library %.60q is too long", want.name)
	}

	return c.plan(want)
}

// apart keeps one library of each folder, since the claims of two there would cover the same files.
func (l *libraries) apart(wanted []label, folders map[string]Plan) []label {
	return slices.DeleteFunc(wanted, func(want label) bool {
		kept := folders[want.pkg].Library
		if kept == want.name {
			return false
		}

		at := l.chosen[want.name]
		l.warnings = append(l.warnings, fmt.Sprintf(
			"%s: the rattle_library %.60q is not claimed, as it shares the sources of %.60q",
			at.place(), want.name, kept,
		))

		return true
	})
}

func bundle(walk *closure, wanted []label) (Bundle, error) {
	out := Bundle{
		Libraries: nil, Properties: nil, Unproved: []string{}, Warnings: nil, root: walk.root,
	}

	for _, want := range wanted {
		plan, err := walk.plan(want)
		if err != nil {
			return Bundle{}, err
		}

		out.Libraries = append(out.Libraries, plan)
	}

	if !slices.ContainsFunc(out.Libraries, func(plan Plan) bool { return plan.pkg.proved }) {
		return Bundle{}, refuse(
			"every rattle_library that can be claimed sets proved = False, so nothing is proved: " +
				"set proved = True on one",
		)
	}

	var places []place

	early, kept := len(walk.split(wanted)[0]), 0

	for idx, want := range wanted {
		plan, late := &out.Libraries[idx], walk.late(want)
		read := unqualified(plan.dir, &plan.pkg)
		props := read.props
		relyOn(props, walk.openBelow(want))

		err := standing(walk, want, plan, props)
		if err != nil {
			return Bundle{}, err
		}

		restOn(props, walk.restsOn(want))

		kept += mark(read.places, walk.lateness(want))

		out.Properties, places = append(out.Properties, props...), append(places, read.places...)

		for _, why := range read.warnings {
			out.Warnings = append(out.Warnings, plan.Library+": "+why)
		}

		if kept > MaxProperties {
			break
		}

		among := map[bool]int{false: early, true: len(wanted)}
		out.Unproved = append(out.Unproved, leftUnproved(plan, among[late])...)
	}

	out.Properties = qualify(out.Properties, places)
	share(out.Libraries, out.Properties)

	return out, nil
}

// standing assumes every property of a library that is not proved, and says so beside each.
func standing(walk *closure, want label, plan *Plan, props []Property) error {
	if !plan.pkg.proved {
		scope := clip(notProved+plan.Library+" sets proved = False", maxName)
		for idx := range assume(props) {
			props[idx].Scope = scope
		}

		return nil
	}

	below := walk.below(want, func(lib node) bool { return lib.unproved })
	if len(below) > 0 {
		return refuse(
			"%s is proved but depends on %s, which sets proved = False, and Rattle cannot build that",
			plan.Library,
			strings.Join(below, ", "),
		)
	}

	return nil
}

func leftUnproved(plan *Plan, libraries int) []string {
	if !plan.pkg.proved {
		return []string{plan.Library + "::*"}
	}

	out := make([]string, 0, len(plan.Unproved))

	for _, module := range plan.Unproved {
		if libraries > 1 {
			module = plan.Library + "::" + module
		}

		out = append(out, module)
	}

	return out
}

func relyOn(props []Property, open []string) {
	if len(open) == 0 {
		return
	}

	scope := "assumes the unproved modules of " + strings.Join(open, ", ")
	for idx := range props {
		props[idx].Scope = noted(props[idx].Scope, scope)
	}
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

// split puts the late libraries apart from the others, which come first.
func (c *closure) split(wanted []label) [2][]label {
	var others, late []label

	for _, want := range wanted {
		if c.late(want) {
			late = append(late, want)
		} else {
			others = append(others, want)
		}
	}

	return [2][]label{others, late}
}

// lateness is what a place of the library says about its turn.
func (c *closure) lateness(want label) place {
	return place{module: "", repeat: false, late: c.late(want)}
}

// mark says of each place whether it is late, and counts those that the cap is for.
func mark(places []place, turn place) int {
	kept := 0

	for at := range places {
		places[at].late = turn.late
		if !turn.late && !places[at].repeat {
			kept++
		}
	}

	return kept
}
