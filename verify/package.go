package verify

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/rattlery/core/accept"
	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/ledger"
	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/trust"
	"github.com/rattlery/core/trust/role"
)

const kindQuarantine = "quarantine"

//nolint:gochecknoglobals // zero values stand in for literals of other packages
var (
	noFields   role.Fields
	noManifest manifest.Manifest
	noResult   accept.Result
	noVersion  ledger.VersionView
)

//nolint:govet // the field order groups what belongs together
type reader struct {
	source  Source
	bundle  trust.Bundle
	keyless Keyless
	policy  accept.Policy
	now     int64
	check   translog.Checkpoint
	status  role.Fields
	stale   bool
	files   tiles
}

type resolved struct {
	hash    string
	man     manifest.Manifest
	result  accept.Result
	deps    []ref
	bytes   int64
	entries int64
}

func (r *reader) open(locked bool) error {
	raw, err := r.source.File(translog.Path(translog.PathCheckpoint))
	if err != nil {
		return through(err)
	}

	r.check, err = translog.VerifyCheckpoint(
		raw,
		r.bundle.Trust.Hub,
		r.bundle.Trust.Witnesses,
		r.now,
	)
	if err != nil {
		return through(err)
	}

	data, err := r.source.File(translog.Path(translog.PathStatus))
	if err != nil {
		return through(err)
	}

	fields, sig, signed, err := role.Parse("status", data)
	if err != nil {
		return through(err)
	}

	err = r.hubSigned(signed, sig)
	if err != nil {
		return err
	}

	r.status = fields

	stale, err := Freshness(
		r.now,
		cosignTime(r.check, r.bundle.Trust.Required),
		fields.Expires,
		locked,
		0,
	)
	if err != nil {
		return err
	}

	r.stale = stale || r.bundle.Stale

	return nil
}

func (r *reader) hubSigned(signed []byte, sig role.Signature) error {
	for _, span := range r.bundle.Trust.Hub {
		if span.Key.ID() == sig.KeyID && span.From <= r.check.Size &&
			(span.To == 0 || r.check.Size < span.To) {
			err := hybrid.Verify(span.Key, hybrid.ContextTUF, signed, sig.Sig)
			if err != nil {
				return translog.CodeBadStatus
			}

			return nil
		}
	}

	return translog.CodeBadStatus
}

//nolint:gocritic // other packages' values are passed whole
func findVersion(view ledger.OwnerView, full, version string) (ledger.VersionView, bool) {
	for _, pkg := range view.Packages {
		if pkg.Name != full && !strings.HasSuffix(pkg.Name, "/"+full) {
			continue
		}

		for _, item := range pkg.Versions {
			if item.Version == version {
				return item, true
			}
		}
	}

	return noVersion, false
}

func (r *reader) blob(hash string, entries func() ([]translog.Entry, error)) ([]byte, error) {
	digest, err := manifest.ParseHash(hash)
	if err != nil {
		return nil, fail(CodeBadFile, "hash")
	}

	name := hex.EncodeToString(digest[:])

	data, err := r.source.File(translog.Path(translog.PathBlob, name))
	if err == nil {
		return data, nil
	}

	if !errors.Is(err, ErrNotFound) {
		return nil, through(err)
	}

	return nil, r.tombstone(name, entries)
}

func (r *reader) tombstone(name string, entries func() ([]translog.Entry, error)) error {
	raw, err := r.source.File(translog.Path(translog.PathTombstone, name))
	if err != nil {
		return ErrUnavailable
	}

	stone, err := translog.ParseTombstone(raw)
	if err != nil {
		return ErrUnavailable
	}

	list, err := entries()
	if err != nil {
		return err
	}

	if !tombstoneBacked(stone, list, "sha256:"+name) {
		return fail(CodeBadTombstone, stone.Reason)
	}

	return fail(CodeGone, stone.Reason)
}

func tombstoneBacked(stone translog.Tombstone, list []translog.Entry, file string) bool {
	for _, entry := range list {
		if entry.Hash() != stone.Entry {
			continue
		}

		switch stone.Reason {
		case "withdrawn":
			return entry.Kind() == "withdraw"
		case "quarantined":
			return entry.Kind() == kindQuarantine
		case "blocked":
			return entry.Kind() == kindQuarantine && strings.HasPrefix(entry.By(), "operator:") &&
				slices.Contains(entry.List("blocks"), file)
		}
	}

	return false
}

//nolint:gocritic // other packages' values are passed whole
func (r *reader) stops(
	owner string,
	view ledger.VersionView,
	full string,
	man manifest.Manifest,
) ([]string, error) {
	chain := "owner/" + owner

	head, found, err := lookupHead(r.files, "sha256:"+r.status.Heads.Hash, chain)
	if err != nil {
		return nil, err
	}

	length := int64(0)
	if found {
		length = head.Length
	}

	above, err := entriesAbove(r.files, chain, length)
	if err != nil {
		return nil, err
	}

	var warnings []string

	for _, entry := range above {
		if entry.Class() != translog.ClassStop {
			continue
		}

		if ends(entry, owner, full, view, man) {
			return nil, fail(CodeUnseenStop, entry.Kind())
		}

		warnings = append(warnings, "unseen "+entry.Kind()+" "+entry.Text("op"))
	}

	return warnings, nil
}

//nolint:cyclop,gocritic // one ordered judgement; other packages' values are passed whole
func ends(
	entry translog.Entry,
	owner, full string,
	view ledger.VersionView,
	man manifest.Manifest,
) bool {
	switch entry.Kind() {
	case "key":
		return entry.Text("op") == "revoke" && "key:"+entry.Text("key") == view.By
	case "bind":
		return entry.Text("op") == "remove" && entry.Text("name") == full &&
			entry.Text("publisher") == view.By
	case kindQuarantine:
		if entry.Text("owner") == owner {
			return true
		}

		if entry.Text("name") == full && entry.Text("version") == view.Version {
			return true
		}

		for _, file := range man.Files {
			if slices.Contains(entry.List("blocks"), file.Hash) {
				return true
			}
		}
	default:
	}

	return false
}

//nolint:gocritic // other packages' values are passed whole
func (r *reader) publishEntry(view ledger.VersionView) (translog.Entry, error) {
	var none translog.Entry

	raw, err := entryAt(r.files, r.check, view.Index)
	if err != nil {
		return none, err
	}

	entry, err := translog.ParseEntry(raw)
	if err != nil {
		return none, through(err)
	}

	if entry.Hash() != view.Publish {
		return none, badEvidence("publish entry")
	}

	return entry, nil
}

//nolint:gocritic // other packages' values are passed whole
func (r *reader) evidence(entry translog.Entry) error {
	digest, err := manifest.ParseHash(entry.Evidence())
	if err != nil {
		return badEvidence("evidence")
	}

	wrapper, err := r.source.File(
		translog.Path(translog.PathEvidence, hex.EncodeToString(digest[:])),
	)
	if err != nil {
		return through(err)
	}

	var pub hybrid.PublicKey

	if id, keyed := keyedBy(entry.By()); keyed {
		raw, readErr := r.source.File(translog.Path(translog.PathKey, id))
		if readErr != nil {
			return through(readErr)
		}

		pub, readErr = hybrid.ParsePublicKey(raw)
		if readErr != nil {
			return badEvidence("key")
		}
	}

	return Evidence(entry, wrapper, pub, r.bundle, r.keyless)
}

//nolint:cyclop,funlen // one ordered judgement
func (r *reader) resolve(req Input) (resolved, error) {
	none := resolved{
		hash:    "",
		man:     noManifest,
		result:  noResult,
		deps:    nil,
		bytes:   0,
		entries: 0,
	}

	owner, _, err := manifest.ParseName(req.Name)
	if err != nil {
		return none, through(err)
	}

	chain, err := r.source.Chain("owner/" + owner)
	if err != nil {
		return none, through(err)
	}

	ownerView := chain.Owner(r.now)

	view, found := findVersion(ownerView, req.Name, req.Version)
	if !found {
		return none, ErrNotFound
	}

	if req.Manifest != "" && req.Manifest != view.Manifest {
		return none, fail(CodeLockMismatch, "")
	}

	var list []translog.Entry

	entries := func() ([]translog.Entry, error) {
		if list != nil {
			return list, nil
		}

		var verr error

		list, verr = translog.VerifyChain("owner/"+owner, r.check, r.files)

		return list, through(verr)
	}

	data, err := r.blob(view.Manifest, entries)
	if err != nil {
		return none, err
	}

	man, code := manifest.Parse(data)
	if code != "" {
		return none, through(code)
	}

	if man.Name != req.Name || man.Version != req.Version {
		return none, fail(CodeDepMismatch, req.Name)
	}

	warnings, err := r.stops(owner, view, req.Name, man)
	if err != nil {
		return none, err
	}

	entry, err := r.publishEntry(view)
	if err != nil {
		return none, err
	}

	err = r.evidence(entry)
	if err != nil {
		return none, err
	}

	result, err := accept.Check(data, Facts(view, ownerView, r.stale), r.policy)
	if err != nil {
		return none, through(err)
	}

	result.Warnings = append(result.Warnings, warnings...)

	out := resolved{hash: view.Manifest, man: man, result: result, deps: nil, bytes: 0, entries: 0}

	for _, dep := range man.Deps {
		out.deps = append(
			out.deps,
			ref{name: dep.Name, version: dep.Version, manifest: dep.Manifest},
		)
	}

	if !result.Accepted {
		return out, nil
	}

	for _, file := range man.Files {
		stats, fetchErr := r.fetchFile(file, entries)
		if fetchErr != nil {
			return none, fetchErr
		}

		out.bytes += file.Size
		out.entries += stats.Entries
	}

	return out, nil
}

func (r *reader) fetchFile(
	file manifest.File,
	entries func() ([]translog.Entry, error),
) (archive.Stats, error) {
	none := archive.Stats{Entries: 0, Bytes: 0}

	data, err := r.blob(file.Hash, entries)
	if err != nil {
		return none, err
	}

	if int64(len(data)) != file.Size {
		return none, fail(CodeBadFile, "size")
	}

	_, stats, err := archive.Validate(bytes.NewReader(data), file.Size)
	if err != nil {
		return none, through(err)
	}

	return stats, nil
}

//nolint:gocritic // other packages' values are passed whole
func newReader(
	source Source, bundle trust.Bundle, keyless Keyless, policy accept.Policy, now int64,
) *reader {
	return &reader{
		source: source, bundle: bundle, keyless: keyless, policy: policy, now: now,
		check:  translog.Checkpoint{Size: 0, Root: [32]byte{}, Cosign: nil},
		status: noFields, stale: false, files: tiles{source: source},
	}
}

//nolint:gocritic // the signature is the contract
func Package(
	input Input,
	source Source,
	bundle trust.Bundle,
	keyless Keyless,
	policy accept.Policy,
	now int64,
) (accept.Result, error) {
	read := newReader(source, bundle, keyless, policy, now)

	err := read.open(input.Manifest != "")
	if err != nil {
		return accept.Result{}, err
	}

	out, err := read.resolve(input)
	if err != nil {
		return accept.Result{}, err
	}

	return out.result, nil
}

//nolint:gocritic,funlen // the signature is the contract
func Tree(
	root Input, source Source, bundle trust.Bundle, keyless Keyless, policy accept.Policy,
	limits Limits, now int64,
) ([]Resolved, error) {
	read := newReader(source, bundle, keyless, policy, now)

	err := read.open(root.Manifest != "")
	if err != nil {
		return nil, err
	}

	seen := map[string]resolved{}

	load := func(dep ref) (string, node, error) {
		item, held := seen[dep.manifest]
		if !held {
			var resolveErr error

			item, resolveErr = read.resolve(
				Input{Name: dep.name, Version: dep.version, Manifest: dep.manifest},
			)
			if resolveErr != nil {
				return "", node{}, resolveErr
			}

			seen[item.hash] = item
		}

		if item.man.Name != dep.name || item.man.Version != dep.version {
			return "", node{}, fail(CodeDepMismatch, dep.name)
		}

		return item.hash, node{deps: item.deps, bytes: item.bytes, entries: item.entries}, nil
	}

	order, err := traverse(
		ref{name: root.Name, version: root.Version, manifest: root.Manifest},
		load,
		limits,
	)
	if err != nil {
		return nil, err
	}

	out := make([]Resolved, 0, len(order))

	for _, hash := range order {
		item := seen[hash]
		files := make(map[string]string, len(item.man.Files))

		for _, file := range item.man.Files {
			files[file.Role] = file.Hash
		}

		out = append(out, Resolved{
			Name:     item.man.Name,
			Version:  item.man.Version,
			Manifest: hash,
			Files:    files,
			Result:   item.result,
		})
	}

	return out, nil
}
