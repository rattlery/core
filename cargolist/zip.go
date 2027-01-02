package cargolist

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/rattlery/core/archive"
	"github.com/rattlery/core/manifest"
)

const (
	buildFile  = "BUILD.bazel"
	rattleFile = "Rattle.json"
	noticeFile = "NOTICE"
	zipVersion = 20
	rule       = "1"
	// The general rule adds this file, so that an author's NOTICE stays as it is.
	addedNotice = "RATTLERY-NOTICE"
	generalRule = "2"
	// A package's page never moves, and a NOTICE can never change.
	pageAddress = "https://rattlery.dev/packages/"

	maxMembers = 10000
	// The build files and Rattle.json are read into memory as trees of their own, many times their size.
	maxParsed = 256 << 10
	// The limits of the list's archive check on a name.
	maxEntryName = 200
	maxPart      = 64
	maxDepth     = 16
)

var errArchive = errors.New("cargolist: the archive is not the one the log names")

var gitNames = regexp.MustCompile(`(?i)^(\.git|\.gitmodules|git~[0-9]+|gitmod~[0-9]+|commondir)$`)

type crate struct {
	Path string   `json:"path"`
	Deps []string `json:"deps"`
}

type rattle struct { //nolint:govet // the field order is the key order of the written file
	Name    string           `json:"name"`
	Version string           `json:"version"`
	Crates  map[string]crate `json:"crates"`
}

func checkName(name string) error {
	parts := strings.Split(name, "/")
	if len(name) > maxEntryName-maxPart || len(parts) > maxDepth+1 {
		return hold(RowFileName, "a path is too long or too deep")
	}

	for _, part := range parts {
		if len(part) > maxPart || gitNames.MatchString(part) {
			return hold(RowFileName, part)
		}
	}

	return nil
}

// A folder with HEAD beside objects and refs is a repository to Git.
func checkBare(files map[string][]byte) error {
	seen := map[string]bool{}

	for name := range files {
		for dir := name; dir != "."; dir = path.Dir(dir) {
			seen[strings.ToLower(dir)] = true
		}
	}

	for name := range seen {
		dir := path.Dir(name)
		if path.Base(name) == "head" && seen[path.Join(dir, "objects")] &&
			seen[path.Join(dir, "refs")] {
			return hold(RowFileName, "a folder that Git reads as a repository")
		}
	}

	return nil
}

func unpack(data []byte, checksum string) (map[string][]byte, error) {
	if len(data) > MaxArchive {
		return nil, hold(RowSize, "the archive is too large")
	}

	sum, stats, err := archive.Validate(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errArchive, err)
	}

	if sum != "sha256:"+checksum {
		return nil, fmt.Errorf("%w: its hash differs", errArchive)
	}

	if stats.Entries > maxMembers || stats.Bytes > maxZip {
		return nil, hold(RowSize, "the archive is too large")
	}

	return members(data)
}

func parsedFile(name string) bool {
	base := path.Base(name)

	return base == buildFile || base == buildShort ||
		name == moduleFile || name == rattleFile || name == ignoreFile || name == repoFile
}

// The archive is a plain tar, so a file is a slice of it and needs no copy.
func fileOf(data []byte, rest *bytes.Reader, size int64) ([]byte, bool) {
	start := int64(len(data) - rest.Len())
	if size < 0 || size > int64(rest.Len()) {
		return nil, false
	}

	return data[start : start+size : start+size], true
}

func members(data []byte) (map[string][]byte, error) {
	files := map[string][]byte{}
	rest := bytes.NewReader(data)
	reader := tar.NewReader(rest)

	var parsed int64

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return files, checkBare(files)
		}

		if err != nil {
			return nil, fmt.Errorf("%w: %w", errArchive, err)
		}

		if header.Typeflag != tar.TypeReg {
			continue
		}

		if header.Size > maxZip {
			return nil, hold(RowSize, header.Name+" is over 32 MiB")
		}

		err = checkName(header.Name)
		if err != nil {
			return nil, err
		}

		if parsedFile(header.Name) {
			parsed += header.Size
		}

		if parsed > maxParsed {
			return nil, hold(RowSize, "its build files and Rattle.json are over 256 KiB together")
		}

		one, there := fileOf(data, rest, header.Size)
		if !there {
			return nil, fmt.Errorf("%w: %s ends early", errArchive, header.Name)
		}

		files[header.Name] = one
	}
}

func buildRule(name string) *regexp.Regexp {
	quoted := regexp.QuoteMeta(name)

	return regexp.MustCompile(
		`^load\("@rattle//bazel:rules\.bzl", "rattle_library"(, "rattle_test")?\) ` +
			`rattle_library\( name = "` + quoted + `", deps = \["@rattle//library/std"\], \)` +
			`( rattle_test\( name = "` + quoted + `_test", size = "small", crate = ":` + quoted + `", \))?$`,
	)
}

func plain(build []byte) string {
	var words []string

	for text := range strings.Lines(string(build)) {
		if !strings.HasPrefix(strings.TrimSpace(text), "#") {
			words = append(words, strings.Fields(text)...)
		}
	}

	return strings.Join(words, " ")
}

func bazelFile(name string) bool {
	switch strings.ToLower(path.Base(name)) {
	case "build", "build.bazel", "module.bazel", "repo.bazel", "workspace", "workspace.bazel":
		return true
	default:
		return strings.HasSuffix(strings.ToLower(name), ".bzl")
	}
}

// The sources name their own crate, so it keeps the folder's name under any package name.
func crateName(full string) string {
	return strings.ReplaceAll(path.Base(full), "-", "_")
}

func isPlain(src *source) bool {
	files := src.files

	if !buildRule(crateName(src.full)).MatchString(plain(files[buildFile])) ||
		files["src/lib.rt"] == nil && files["src/lib.rs"] == nil ||
		files[rattleFile] != nil || files[noticeFile] != nil {
		return false
	}

	for file := range files {
		if file != buildFile && bazelFile(file) {
			return false
		}
	}

	return true
}

func notice(src *source) []byte {
	return []byte(
		"This zip was made by Rattlery's rule " + rule + " from its signed archive of " +
			src.full + " " + src.version + ",\n" +
			"sha256 " + src.checksum + ".\n\n" +
			"Rule " + rule + " adds Rattle.json and this file and leaves BUILD.bazel out, " +
			"so that cargo rattle can read the package.\n" +
			"The package's page is " + pageAddress + src.full + "\n\n" +
			"What differs from that archive:\n" +
			"- Rattle.json is added.\n" +
			"- NOTICE, this file, is added.\n" +
			"- BUILD.bazel is left out.\n\n" +
			"No other file is changed. The zip itself is not signed by the author and is not in the Rattlery log.\n\n" +
			"To make this zip again from that archive: every entry is its top folder and its path, stored and not\n" +
			"compressed, in byte order of path. There are no folder entries, times, attributes, extra fields,\n" +
			"comments or data descriptors, and the creator and reader versions are 20.\n",
	)
}

func generalNotice(src *source, left []string) []byte {
	changed := "- Rattle.json is added.\n"
	if src.files[rattleFile] != nil {
		changed = "- Rattle.json is written again, with the list's name and the version.\n"
	}

	text := []byte(
		"This zip was made by Rattlery's rule " + generalRule + " from its signed archive of " +
			src.full + " " + src.version + ",\n" +
			"sha256 " + src.checksum + ".\n\n" +
			"Rule " + generalRule + " writes Rattle.json, adds this file and leaves out the files that Bazel reads,\n" +
			"so that cargo rattle can read the package.\n" +
			"The package's page is " + pageAddress + src.full + "\n\n" +
			"What differs from that archive:\n" + changed +
			"- " + addedNotice + ", this file, is added.\n",
	)

	for _, name := range left {
		text = append(text, "- "+name+" is left out.\n"...)
	}

	return append(text, "\nNo other file is changed. "+
		"The zip itself is not signed by the author and is not in the Rattlery log.\n\n"+
		"To make this zip again from that archive: every entry is its top folder and its path, stored and not\n"+
		"compressed, in byte order of path. There are no folder entries, times, attributes, extra fields,\n"+
		"comments or data descriptors, and the creator and reader versions are 20.\n"...)
}

// What the list's archive check refuses of a name and the signed archive's own rules allow.
func checkZipNames(folder string, files map[string][]byte) error {
	if len(folder) > maxPart {
		return hold(RowFileName, "the folder "+folder+" of the zip is over 64 bytes")
	}

	for _, name := range slices.Sorted(maps.Keys(files)) {
		if len(folder)+1+len(name) > maxEntryName || proofFlag(name) {
			return hold(RowFileName, "the name "+name)
		}
	}

	return nil
}

// Bazel would read such a name of a proof as a flag or a label.
func proofFlag(name string) bool {
	parts := strings.Split(name, "/")
	first := slices.IndexFunc(parts, func(part string) bool {
		return part == dirSpecs || part == dirLemmas || part == dirProofs
	})

	return first >= 0 && path.Ext(name) == proofExt &&
		slices.ContainsFunc(parts[first+1:], func(part string) bool {
			return strings.HasPrefix(part, "-") || strings.HasPrefix(part, "@")
		})
}

func translate(src *source) (translation, error) {
	if len(src.meta.Deps) != 0 {
		return translation{}, hold(RowNeedsPackage, "its manifest names dependencies")
	}

	if !isPlain(src) {
		return readBuild(src)
	}

	library := crateName(src.full)

	err := checkSources(src.files, map[string]string{library: "."})
	if err != nil {
		return translation{}, err
	}

	text, err := encode(rattle{
		Name:    src.short,
		Version: src.version,
		Crates:  map[string]crate{library: {Path: ".", Deps: []string{stdName}}},
	})
	if err != nil {
		return translation{}, err
	}

	files := maps.Clone(src.files)
	delete(files, buildFile)
	files[rattleFile], files[noticeFile] = text, notice(src)

	return translation{files: files, crates: []string{library}}, nil
}

// Files are stored, not compressed, so that no later Go release can change the bytes.
func zipped(folder string, files map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer

	// Both headers of an entry name it, and grown in steps the buffer would be held twice.
	const headers = 128

	size := headers
	for name, data := range files {
		size += len(data) + 2*(len(folder)+1+len(name)) + headers
	}

	buf.Grow(size)

	writer := zip.NewWriter(&buf)

	for _, name := range slices.Sorted(maps.Keys(files)) {
		data := files[name]

		header := new(zip.FileHeader)
		header.Name, header.Method = folder+"/"+name, zip.Store
		header.CreatorVersion, header.ReaderVersion = zipVersion, zipVersion
		header.CRC32 = crc32.ChecksumIEEE(data)
		header.CompressedSize64, header.UncompressedSize64 = uint64(len(data)), uint64(len(data))

		entry, err := writer.CreateRaw(header)
		if err != nil {
			return nil, fmt.Errorf("cargolist: zip %s: %w", name, err)
		}

		_, err = entry.Write(data)
		if err != nil {
			return nil, fmt.Errorf("cargolist: zip %s: %w", name, err)
		}
	}

	err := writer.Close()
	if err != nil {
		return nil, fmt.Errorf("cargolist: close zip: %w", err)
	}

	return buf.Bytes(), nil
}

func readSource(data []byte, full, short string, release *Release) (*source, error) {
	files, err := unpack(data, release.SHA256)
	if err != nil {
		return nil, err
	}

	meta, code := manifest.Parse(files["rattlery.json"])
	if code != "" {
		return nil, fmt.Errorf("%w: rattlery.json: %w", errArchive, code)
	}

	// Versions from before full names say the address without its host.
	if meta.Name != full && "github.com/"+meta.Name != full || meta.Version != release.Version {
		return nil, fmt.Errorf("%w: rattlery.json names another package or version", errArchive)
	}

	return &source{
		files:    files,
		full:     full,
		short:    short,
		version:  release.Version,
		checksum: release.SHA256,
		meta:     meta,
	}, nil
}
