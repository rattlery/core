package claims

import (
	"cmp"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/rattlery/core/manifest"
)

// AuthorFile is where an unpacked package keeps the MODULE.bazel its author wrote, when that
// file declares dependencies.
const AuthorFile = "MODULE.bazel.authored"

const (
	moduleBazel   = "MODULE.bazel"
	maxAuthorDeps = 256
	maxStarlark   = 1 << 20
	ownerAndRepo  = 2
)

var (
	forgeAddress = regexp.MustCompile(
		`^(?:https?://|git://|ssh://git@|git@)(github\.com|gitlab\.com)[/:]([\w./-]+)`)
	statedName = regexp.MustCompile(`^[A-Za-z][-.\w]{0,99}$`)
)

// Options chooses how a package is read.
type Options struct {
	// Sources gives the unpacked folder of a dependency by its manifest name, where it is looked
	// into for ForeignScope.
	Sources map[string]string
	// StatedNames takes the repository names that Repository names in spec/recheck.md gives.
	// Without it they are ignored, which keeps the judgement of an entry logged before them.
	StatedNames bool
	// RepoRules also takes the names of repositories that use_repo_rule declares. The caller
	// sets it from the entry that first has it, so that earlier entries read as before.
	RepoRules bool
}

func dependencySources(opts []Options) map[string]string {
	out := map[string]string{}
	for _, one := range opts {
		maps.Copy(out, one.Sources)
	}

	return out
}

func statedNames(opts []Options) bool {
	return slices.ContainsFunc(opts, func(one Options) bool { return one.StatedNames })
}

// ModuleRepos gives each module one of the names of RepoNames, and no name to two modules. modules
// maps a dependency to the module it resolves to.
func ModuleRepos(names, modules map[string]string) map[string]string {
	out := map[string]string{}

	for _, repo := range slices.Sorted(maps.Keys(names)) {
		module := modules[names[repo]]
		if _, has := out[module]; !has && module != "" {
			out[module] = repo
		}
	}

	return out
}

// Repositories that a build of a package has beside its dependencies, or that claims trust.
func reservedRepo(name string) bool {
	switch name {
	case "rattle", "recheck", "checker_cc", "bazel_tools", "bazel_skylib", "platforms",
		"rules_cc", "rules_python", "rules_shell":
		return true
	default:
		return strings.HasPrefix(name, "rtly_")
	}
}

// ModuleFile is what a MODULE.bazel says about names.
type ModuleFile struct {
	Name string      `json:"name,omitempty"`
	Deps []StatedDep `json:"deps,omitempty"`
}

// StatedDep is one bazel_dep or repository rule of a MODULE.bazel.
type StatedDep struct {
	Module string `json:"module"`
	Repo   string `json:"repo"`
	// Source is the github.com or gitlab.com address that an override names.
	Source string `json:"source,omitempty"`
	// Rule says that a repository rule fetches it, so it gives way to a bazel_dep.
	Rule bool `json:"rule,omitempty"`
}

// ReadModuleFile reads the text and never evaluates it. It takes repository rules only with
// Options.RepoRules.
func ReadModuleFile(text string, opts ...Options) ModuleFile {
	tokens := starlarkTokens(text)
	file := ModuleFile{Name: "", Deps: nil}
	sources := map[string]string{}
	rules := repoRules(opts)
	depth := 0

	for idx, token := range tokens {
		depth += bracket(token)

		// The "(" after the word has not been counted yet.
		if depth != 0 || idx+1 >= len(tokens) || tokens[idx+1] != "(" {
			continue
		}

		switch token {
		case "module":
			file.Name = firstOf(callArgs(tokens[idx+1:])["name"])
		case "bazel_dep":
			file.addDep(callArgs(tokens[idx+1:]))
		case "git_override", "archive_override":
			addOverride(sources, callArgs(tokens[idx+1:]))
		default:
			file.addRule(rules, tokens, idx)
		}
	}

	for idx := range file.Deps {
		dep := &file.Deps[idx]
		dep.Source = cmp.Or(dep.Source, sources[dep.Module])
	}

	return file
}

// repoRules holds the words bound to repository rules, and is nil without Options.RepoRules.
func repoRules(opts []Options) map[string]bool {
	if slices.ContainsFunc(opts, func(one Options) bool { return one.RepoRules }) {
		return map[string]bool{}
	}

	return nil
}

// LabelRepos gives the repositories that the strings of a BUILD or .bzl file name.
func LabelRepos(text string) []string {
	var repos []string

	tokens := starlarkTokens(text)
	for idx, token := range tokens {
		if len(token) < len(`"@"`) || token[0] != '"' && token[0] != '\'' {
			continue
		}

		rest, external := strings.CutPrefix(tokenValue(tokens, idx), "@")
		if repo, _, _ := strings.Cut(rest, "//"); external && statedName.MatchString(repo) {
			repos = append(repos, repo)
		}
	}

	slices.Sort(repos)

	return slices.Compact(repos)
}

// packageModules gives the module names that a manifest dependency can be served under.
func packageModules(dep string) []string {
	owner, name, err := manifest.ParseName(dep)
	if err != nil {
		return nil
	}

	names := []string{manifest.ModuleName(owner, name)}

	account := manifest.Account(owner)
	if manifest.HasHost(owner) && !strings.Contains(account, "/") {
		names = append(names, manifest.ModuleName(account, name))
	}

	return names
}

// RepoNames gives, by repository name, the dependency that the labels of a package may use it
// for, by the rule in spec/recheck.md. used holds the LabelRepos of the package.
func RepoNames(file ModuleFile, used []string, deps []manifest.Dep) map[string]string {
	seen := tally(file, deps)
	out := map[string]string{}

	for repo, found := range seen.wanted {
		if seen.stated[repo] == 1 && len(seen.repos[found[0]]) == 1 &&
			statedName.MatchString(repo) && !reservedRepo(repo) && repo != file.Name {
			out[repo] = found[0]
		}
	}

	named := namedIn(out, used)

	maps.DeleteFunc(out, func(repo, dep string) bool {
		return !named[repo] || slices.ContainsFunc(packageModules(dep), func(module string) bool {
			return named[module]
		})
	})

	return out
}

// namedIn tells which repository and module names of found are among used, reading used once.
func namedIn(found map[string]string, used []string) map[string]bool {
	named := map[string]bool{}

	for repo, dep := range found {
		named[repo] = false
		for _, module := range packageModules(dep) {
			named[module] = false
		}
	}

	for _, name := range used {
		if _, asked := named[name]; asked {
			named[name] = true
		}
	}

	return named
}

// pairs counts the bazel_deps of each repository name, and pairs those that match one
// dependency both ways.
type pairs struct {
	stated        map[string]int
	wanted, repos map[string][]string
}

func tally(file ModuleFile, deps []manifest.Dep) pairs {
	out := pairs{
		stated: map[string]int{},
		wanted: map[string][]string{},
		repos:  map[string][]string{},
	}

	var fetched []StatedDep

	for _, dep := range file.Deps {
		if dep.Rule {
			fetched = append(fetched, dep)

			continue
		}

		out.add(dep, matching(dep, deps))
	}

	stated, repos := maps.Clone(out.stated), maps.Clone(out.repos)

	for _, dep := range fetched {
		found := matching(dep, deps)
		if stated[dep.Repo] == 0 && (len(found) != 1 || len(repos[found[0]]) == 0) {
			out.add(dep, found)
		}
	}

	return out
}

func (p pairs) add(dep StatedDep, found []string) {
	p.stated[dep.Repo]++

	if len(found) == 1 {
		p.wanted[dep.Repo] = append(p.wanted[dep.Repo], found[0])
		p.repos[found[0]] = append(p.repos[found[0]], dep.Repo)
	}
}

// DirRepoNames is RepoNames for the package in the folder root.
func DirRepoNames(root string, deps []manifest.Dep, opts ...Options) map[string]string {
	text := cmp.Or(
		readStart(filepath.Join(root, AuthorFile)),
		readStart(filepath.Join(root, moduleBazel)),
	)

	file := ReadModuleFile(text, opts...)
	if len(file.Deps) == 0 {
		return map[string]string{}
	}

	var used []string

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		name := entry.Name()
		if err == nil && entry.Type().IsRegular() &&
			(slices.Contains(buildNames(), name) || strings.HasSuffix(name, ".bzl")) {
			used = append(used, LabelRepos(readStart(path))...)
		}

		return nil
	})
	if err != nil {
		return map[string]string{}
	}

	return RepoNames(file, used, deps)
}

func readStart(path string) string {
	text, err := os.ReadFile(path) //nolint:gosec // the package folder
	if err != nil {
		return ""
	}

	return string(text[:min(len(text), maxStarlark)])
}

func (f *ModuleFile) addDep(args map[string][]string) {
	module := firstOf(args["name"])
	if module == "" {
		return
	}

	f.add(StatedDep{
		Module: module, Repo: cmp.Or(firstOf(args["repo_name"]), module), Source: "", Rule: false,
	})
}

// add keeps one cap for bazel_deps and one for rules, so that rules never push a bazel_dep out.
func (f *ModuleFile) add(dep StatedDep) {
	kept := 0

	for _, one := range f.Deps {
		if one.Rule == dep.Rule {
			kept++
		}
	}

	if kept < maxAuthorDeps {
		f.Deps = append(f.Deps, dep)
	}
}

// boundRepoRule gives the word that the use_repo_rule at idx binds to a rule of Bazel that
// fetches a repository.
func boundRepoRule(tokens []string, idx int) string {
	const before, after = 2, 6
	if idx < before || idx+after > len(tokens) || tokens[idx-1] != "=" {
		return ""
	}

	switch strings.Join(tokens[idx+2:idx+after-1], "") {
	case `"@bazel_tools//tools/build_defs/repo:git.bzl","git_repository"`,
		`"@bazel_tools//tools/build_defs/repo:http.bzl","http_archive"`:
		return tokens[idx-before]
	default:
		return ""
	}
}

func (f *ModuleFile) addRule(rules map[string]bool, tokens []string, idx int) {
	switch {
	case tokens[idx] == "use_repo_rule":
		if name := boundRepoRule(tokens, idx); name != "" && rules != nil {
			rules[name] = true
		}
	case rules[tokens[idx]]:
		f.addRepo(callArgs(tokens[idx+1:]))
	default:
	}
}

// addRepo takes a repository that a rule fetches, when it names a GitHub or GitLab address.
func (f *ModuleFile) addRepo(args map[string][]string) {
	name, source := firstOf(args["name"]), urlAddress(args)
	if name == "" || source == "" {
		return
	}

	f.add(StatedDep{Module: name, Repo: name, Source: source, Rule: true})
}

func addOverride(sources map[string]string, args map[string][]string) {
	if address := urlAddress(args); address != "" {
		sources[firstOf(args["module_name"])] = address
	}
}

func urlAddress(args map[string][]string) string {
	for _, url := range slices.Concat(args["remote"], args["urls"], args["url"]) {
		if address := sourceAddress(url); address != "" {
			return address
		}
	}

	return ""
}

func bracket(token string) int {
	switch token {
	case "(", "[", "{":
		return 1
	case ")", "]", "}":
		return -1
	default:
		return 0
	}
}

func firstOf(values []string) string {
	if len(values) == 0 {
		return ""
	}

	return values[0]
}

// callArgs gives the string arguments, and the strings of list arguments, of the call that
// tokens opens.
func callArgs(tokens []string) map[string][]string {
	args := map[string][]string{}
	depth, key := 0, ""

	for idx, token := range tokens {
		depth += bracket(token)

		switch {
		case depth == 0:
			return args
		case depth == 1 && token == ",":
			key = ""
		case depth == 1 && followedBy(tokens, idx, "="):
			key = token
		case key != "" && plainValue(tokens, idx, depth):
			args[key] = append(args[key], tokenValue(tokens, idx))
		default:
		}
	}

	return args
}

// plainValue tells a string that is a whole argument, or one that a list holds.
func plainValue(tokens []string, idx, depth int) bool {
	token := tokens[idx]
	if len(token) < 2 || (token[0] != '"' && token[0] != '\'') {
		return false
	}

	if depth > 1 {
		return true
	}

	return tokens[idx-1] == "=" && (followedBy(tokens, idx, ",") || followedBy(tokens, idx, ")"))
}

func followedBy(tokens []string, idx int, next string) bool {
	return idx+1 < len(tokens) && tokens[idx+1] == next
}

func sourceAddress(url string) string {
	found := forgeAddress.FindStringSubmatch(url)
	if found == nil {
		return ""
	}

	path, _, _ := strings.Cut(found[2], "/-/")
	parts := strings.Split(strings.TrimSuffix(strings.Trim(path, "/"), ".git"), "/")

	if found[1] == "github.com" && len(parts) > ownerAndRepo {
		parts = parts[:ownerAndRepo]
	}

	if len(parts) < ownerAndRepo {
		return ""
	}

	return found[1] + "/" + strings.TrimSuffix(strings.Join(parts, "/"), ".git")
}

// matching gives the dependencies at the address that an override names, or else those that the
// module name is that of.
func matching(stated StatedDep, deps []manifest.Dep) []string {
	var byAddress, byName []string

	for _, dep := range deps {
		owner, name, err := manifest.ParseName(dep.Name)
		if err != nil {
			continue
		}

		if !manifest.HasHost(owner) {
			owner = "github.com/" + owner
		}

		if strings.EqualFold(owner+"/"+name, stated.Source) {
			byAddress = append(byAddress, dep.Name)
		}

		if stated.Module == name || stated.Module == strings.ReplaceAll(name, "-", "_") ||
			slices.Contains(packageModules(dep.Name), stated.Module) {
			byName = append(byName, dep.Name)
		}
	}

	if len(byAddress) == 0 {
		return byName
	}

	return byAddress
}
