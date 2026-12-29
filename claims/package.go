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
	// TestOnly names the unproved_tests modules that older claims list in unproved_modules.
	TestOnly []string
	// Warnings say which libraries are not claimed, and why.
	Warnings []string
	// Unchecked names what was not looked into: a dependency as "name version", or a source that
	// brings in code outside srcs. While it has any, memory safety without ForeignScope is not the whole answer.
	Unchecked []string
}

// Package plans every rattle_library of the workspace at root that can be read, and warns about
// each one it leaves unclaimed.
func Package(root string, opts ...Options) (Bundle, error) {
	found, err := scan(root)
	if err != nil {
		return Bundle{}, err
	}

	found.opts = opts
	before, missing := slices.Clip(found.warnings), slices.Clip(found.missing)
	found.warnings, found.missing = before, missing

	out, err := found.bundle(root)
	if err != nil {
		// Only here, so that a package claimed without lists keeps its claims.
		found.warnings, found.missing, found.laid = before, missing, globOrList
		out, err = found.bundle(root)
	}

	return out, err
}

func (l *libraries) bundle(root string) (Bundle, error) {
	wanted := make([]label, 0, len(l.chosen))
	for _, name := range slices.Sorted(maps.Keys(l.chosen)) {
		wanted = append(wanted, label{pkg: l.chosen[name].pkg, name: name})
	}

	walk, wanted, err := readable(root, l, wanted)
	if err != nil {
		return Bundle{}, err
	}

	out, err := bundle(walk, wanted, dependencySources(l.opts))

	out.Warnings = slices.Concat(l.warnings, out.Warnings)
	if err == nil {
		out.Warnings = append(out.Warnings, l.unlisted(walk, out.Libraries)...)
	}

	left := uncovered(l.missing)
	for idx := range out.Libraries {
		out.Libraries[idx].uncovered = left
	}

	if err != nil && len(l.warnings) > 0 {
		err = fmt.Errorf("%w. Left out: %s", err, leading(l.warnings))
	}

	return out, err
}

// maxTestWarnings is how many tests of a package are warned of one by one.
const maxTestWarnings = 20

// unlisted warns of the tests of a package that are listed for no library.
func (l *libraries) unlisted(walk *closure, plans []Plan) []string {
	out := l.untied(walk)
	for idx := range plans {
		out = append(out, plans[idx].pkg.unlisted...)
	}

	if left := len(out) - maxTestWarnings; left > 0 {
		out = append(out[:maxTestWarnings], fmt.Sprintf(
			"%d more warnings of tests that are not listed are left out", left,
		))
	}

	return out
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
	walk.laid = l.laid
	kept := make([]label, 0, len(wanted))
	folders := map[string]Plan{}

	var first error

	for _, want := range wanted {
		plan, err := walk.claim(want, len(wanted))
		if err != nil {
			at, name := l.chosen[want.name], quoted(want.name, quotedName)
			l.missing = append(l.missing, name)
			l.warnings = append(l.warnings, fmt.Sprintf(
				"%s: the rattle_library %s is not claimed: %v", at.place(), name, err,
			))

			if first == nil {
				first = err
			}

			continue
		}

		other, taken := folders[want.pkg]
		if !taken || plan.pkg.proved && !other.pkg.proved {
			folders[want.pkg] = plan
		}

		kept = append(kept, want)
	}

	return walk, l.apart(kept, folders), first
}

func (c *closure) claim(want label, among int) (Plan, error) {
	if !targetName.MatchString(want.name) {
		return Plan{}, refuse("a rattle_library has no plain name")
	}

	if among > 1 && len(want.name)+len("::"+memorySafe) > maxName {
		return Plan{}, refuse(
			"the name of the library %s is too long",
			quoted(want.name, quotedName),
		)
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

		at, name := l.chosen[want.name], quoted(want.name, quotedName)
		l.missing = append(l.missing, name)
		l.warnings = append(l.warnings, fmt.Sprintf(
			"%s: the rattle_library %s is not claimed, as it shares the sources of %s",
			at.place(), name, quoted(kept, quotedName),
		))

		return true
	})
}

func bundle(walk *closure, wanted []label, sources map[string]string) (Bundle, error) {
	out := Bundle{
		Libraries: nil, Properties: nil, Unproved: []string{}, Warnings: nil, Unchecked: nil,
		TestOnly: nil, root: walk.root,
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

	var (
		modules []string
		again   []int
	)

	for idx, want := range wanted {
		plan := &out.Libraries[idx]
		read := unqualified(plan.dir, &plan.pkg)
		props := read.props

		err := walk.scope(want, plan, props, sources)
		if err != nil {
			return Bundle{}, err
		}

		for _, at := range read.again[:min(len(read.again), MaxProperties+1-len(again))] {
			again = append(again, len(out.Properties)+at)
		}

		out.Properties, modules = append(out.Properties, props...), append(modules, read.modules...)

		for _, why := range read.warnings {
			out.Warnings = append(out.Warnings, plan.Library+": "+why)
		}

		if len(out.Properties) > MaxProperties {
			break
		}

		out.Unproved = append(out.Unproved, leftUnproved(plan, len(wanted))...)
		out.TestOnly = append(out.TestOnly, testOnly(plan, len(wanted))...)
	}

	out.Unchecked = uncheckedBy(out.Libraries)

	nameAll(&out, modules, again)

	return out, nil
}

func (c *closure) scope(
	want label, plan *Plan, props []Property, sources map[string]string,
) error {
	relyOn(props, c.openBelow(want))

	err := standing(c, want, plan, props)
	if err != nil {
		return err
	}

	restOn(props, c.restsOn(want))

	return c.assumed(want, plan, &props[0], sources)
}

func uncheckedBy(plans []Plan) []string {
	var out []string
	for idx := range plans {
		out = append(out, plans[idx].Unchecked...)
	}

	slices.Sort(out)

	return slices.Compact(out)
}

func nameAll(out *Bundle, modules []string, again []int) {
	props, own := qualify(out.Properties, modules, again)
	out.Properties = props
	share(out.Libraries, props)

	for idx := range out.Libraries {
		out.Libraries[idx].own = own
	}
}

// assumed gives the memory safety of a proved library ForeignScope. It comes after every clipped
// part of the scope, so that it is never cut. Rattle's own libraries are not judged.
func (c *closure) assumed(want label, plan *Plan, safe *Property, sources map[string]string) error {
	if c.standard || !plan.pkg.proved {
		return nil
	}

	got, err := c.foreign(want, sources)

	plan.pkg.foreign, plan.Unchecked = got.found, got.unchecked
	if got.found {
		noteForeign(safe)
	}

	return err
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

func listedModule(plan *Plan, module string, libraries int) string {
	if libraries > 1 {
		return plan.Library + "::" + module
	}

	return module
}

func testOnly(plan *Plan, libraries int) []string {
	var out []string

	for _, module := range plan.pkg.unproved[len(plan.pkg.open):] {
		if !slices.Contains(plan.pkg.open, module) {
			out = append(out, listedModule(plan, module, libraries))
		}
	}

	return out
}

func leftUnproved(plan *Plan, libraries int) []string {
	if !plan.pkg.proved {
		return []string{plan.Library + "::*"}
	}

	out := make([]string, 0, len(plan.Unproved))

	for _, module := range plan.Unproved {
		out = append(out, listedModule(plan, module, libraries))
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
