package ledger

import (
	"slices"
	"strconv"
	"strings"

	"github.com/rattlery/core/manifest"
)

func (j *judgment) quarantine() string {
	if !j.who.isOperator() {
		return codeNoRight
	}

	version := j.entry.Text(fieldVersion)
	if version == "" {
		return j.quarantineOwner()
	}

	name := j.entry.Text(fieldName)
	if !j.nameOK(name) || j.snap.versions[nameVersion{name: name, version: version}] == nil {
		return codeBadTarget
	}

	pair := nameVersion{name: name, version: version}
	blocks := j.entry.List(fieldBlocks)

	if j.coveredBy(pair, blocks) {
		return codeNoOp
	}

	//nolint:exhaustruct_v5 // the other fields stay zero
	j.addNow(itemQuarantine, &args{cover: []nameVersion{pair}, blocks: blocks})

	return ""
}

func (j *judgment) coveredBy(pair nameVersion, blocks []string) bool {
	held := map[string]bool{}
	live := false

	for _, itm := range j.chain.quars[pair] {
		if itm.dead {
			continue
		}

		live = true

		for _, file := range itm.arg.blocks {
			held[file] = true
		}
	}

	return live && !slices.ContainsFunc(blocks, func(file string) bool { return !held[file] })
}

func (j *judgment) quarantineOwner() string {
	if j.entry.Text(fieldOwner) != j.chain.ownerName() {
		return codeBadTarget
	}

	var cover []nameVersion

	for pair, rec := range j.snap.versions {
		if rec.idx < j.fact.Index {
			cover = append(cover, pair)
		}
	}

	//nolint:exhaustruct_v5 // the other fields stay zero
	j.addNow(itemQuarantine, &args{cover: cover, blocks: j.entry.List(fieldBlocks)})

	return ""
}

func (j *judgment) advisory() string {
	if !j.who.isOperator() {
		return codeNoRight
	}

	name := j.entry.Text(fieldName)
	if !j.nameOK(name) {
		return codeBadTarget
	}

	versions := j.entry.List(fieldVersions)
	for _, version := range versions {
		if j.snap.versions[nameVersion{name: name, version: version}] == nil {
			return codeBadTarget
		}
	}

	//nolint:exhaustruct_v5 // the other fields stay zero
	j.addNow(itemAdvisory, &args{name: name, versions: versions})

	return ""
}

func (j *judgment) operatorAsks() bool {
	return j.chain.operator(j.entry.By(), j.fact.Index)
}

func (j *judgment) product() string {
	switch j.entry.Kind() {
	case kindAdvisory:
		return j.productAdvisory()
	case kindRecheck:
		return j.productRecheck()
	case kindRelease:
		return j.productRelease()
	}

	return codeBadTarget
}

func (j *judgment) productAdvisory() string {
	if !j.operatorAsks() {
		return codeNoRight
	}

	versions := j.entry.List(fieldVersions)
	hashes := j.entry.List(fieldHashes)
	have := map[string]bool{}
	sums := map[string]bool{}

	for idx := range j.snap.releases {
		have[j.snap.releases[idx].Version] = true
		sums[j.snap.releases[idx].Checksums] = true
	}

	for _, version := range versions {
		if !have[version] {
			return codeBadTarget
		}
	}

	for _, hash := range hashes {
		if !sums[hash] {
			return codeBadTarget
		}
	}

	if len(versions) == 0 && len(hashes) == 0 {
		return codeBadTarget
	}

	//nolint:exhaustruct_v5 // the other fields stay zero
	j.addNow(itemAdvisory, &args{versions: versions, hashes: hashes})

	return ""
}

func (j *judgment) productRecheck() string {
	holder := strings.TrimPrefix(j.entry.By(), jobPrefix)

	if !strings.HasPrefix(j.entry.By(), jobPrefix) ||
		!j.chain.roles.Holds(roleJob, holder, j.fact.Index) {
		return codeNoRight
	}

	version := j.entry.Text(fieldVersion)
	sums := j.entry.Text(fieldManifest)

	for idx := range j.snap.releases {
		if j.snap.releases[idx].Version == version && j.snap.releases[idx].Checksums == sums {
			return ""
		}
	}

	return codeBadTarget
}

func major(version string) int {
	head, _, _ := strings.Cut(version, ".")
	head, _, _ = strings.Cut(head, "-")

	value, err := strconv.Atoi(head)
	if err != nil {
		return 0
	}

	return value
}

func (j *judgment) productRelease() string {
	by := j.entry.By()
	if !strings.HasPrefix(by, releasePrefix) ||
		!j.chain.roles.Holds(roleRelease, strings.TrimPrefix(by, releasePrefix), j.fact.Index) {
		return codeNoRight
	}

	version := j.entry.Text(fieldVersion)

	sums := j.entry.Text(fieldChecksums)
	if j.chain.advHashes[sums] {
		return codeBadVersion
	}

	var counted []string

	for idx := range j.snap.releases {
		rel := &j.snap.releases[idx]
		if rel.Checksums == sums {
			return codeBadVersion
		}

		if !j.chain.advVersions[rel.Version] && !j.chain.advHashes[rel.Checksums] {
			counted = append(counted, rel.Version)
		}
	}

	if !releaseOrdered(version, counted) {
		return codeBadVersion
	}

	//nolint:exhaustruct_v5 // the other fields stay zero
	j.addNow(
		itemRelease,
		&args{version: version, commit: j.entry.Text(fieldCommit), checksums: sums},
	)

	return ""
}

func releaseOrdered(version string, counted []string) bool {
	if len(counted) == 0 {
		return true
	}

	top := counted[0]
	highest := 0

	for _, other := range counted {
		if manifest.CompareVersions(other, top) > 0 {
			top = other
		}

		highest = max(highest, major(other))
	}

	return manifest.CompareVersions(version, top) > 0 && major(version) <= highest+1
}
