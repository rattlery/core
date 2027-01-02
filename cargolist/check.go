package cargolist

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

type proposal struct {
	full, base           string
	old, updated         []byte
	oldSearch, newSearch []byte
	zip, archive, entry  []byte
	quarantined          bool
}

type seenEntry struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Yanked      bool   `json:"yanked"`
}

const keyVers = "vers"

var errCheck = errors.New("cargolist: the check refuses it")

var (
	checkSettings = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*=`)
	checkLibrary  = regexp.MustCompile(`@rattle//library/([A-Za-z0-9_-]*)`)
)

func fault(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errCheck, fmt.Sprintf(format, args...))
}

func alike(name string) string {
	name = strings.ReplaceAll(name, "rn", "m")
	name = strings.ReplaceAll(name, "-", "_")
	name = strings.ReplaceAll(name, "0", "o")

	return strings.ReplaceAll(name, "1", "l")
}

func checkText(text string) error {
	hidden := func(char rune) bool {
		return !unicode.IsPrint(char) || char == 0x2800 ||
			unicode.In(char, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
	}

	if text == "" || len([]rune(text)) > 280 || text != strings.TrimSpace(text) ||
		strings.IndexFunc(text, hidden) >= 0 {
		return fault("a text is empty, too long or not clean: %q", text)
	}

	return nil
}

type fields struct {
	values map[string]json.RawMessage
	keys   []string
}

func keysOf(line []byte) (fields, error) {
	out := fields{values: map[string]json.RawMessage{}, keys: nil}
	decoder := json.NewDecoder(bytes.NewReader(line))

	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return out, fault("a line is no object")
	}

	for decoder.More() {
		token, err := decoder.Token()
		key, isText := token.(string)

		if err != nil || !isText {
			return out, fault("a line is not JSON")
		}

		var value json.RawMessage

		err = decoder.Decode(&value)
		if err != nil || out.values[key] != nil {
			return out, fault("a line is not JSON, or has %q twice", key)
		}

		out.keys = append(out.keys, key)
		out.values[key] = value
	}

	return out, nil
}

func textsOf(values map[string]json.RawMessage, keys ...string) (map[string]string, error) {
	texts := map[string]string{}

	for _, key := range keys {
		var text string

		err := json.Unmarshal(values[key], &text)
		if err != nil {
			return nil, fault("%q is no text", key)
		}

		texts[key] = text
	}

	return texts, nil
}

func check(prop *proposal) error {
	parts := strings.Split(prop.full, "/")
	if len(parts) < 3 { //nolint:mnd // host, account and name
		return fault("%q has no account", prop.full)
	}

	short := parts[1] + "__" + parts[len(parts)-1]

	if strings.HasPrefix(alike(short), alike("rattlery__")) &&
		!strings.HasPrefix(prop.full, "github.com/rattlery/") {
		return fault("%s is a name of Rattlery's own packages", short)
	}

	if len(prop.updated) > 1<<20 || !bytes.HasPrefix(prop.updated, prop.old) ||
		len(prop.updated) > 0 && prop.updated[len(prop.updated)-1] != '\n' {
		return fault("the package file loses a line, is over 1 MiB or has no final newline")
	}

	err := checkSearch(prop, short)
	if err != nil {
		return err
	}

	return checkAdded(prop, short)
}

func checkAdded(prop *proposal, short string) error {
	added := prop.updated[len(prop.old):]

	if len(prop.old) == 0 {
		first := []byte(
			"{\"t\":\"owners\",\"github\":[{\"id\":371225965,\"login\":\"rattlery\"}]}\n",
		)
		if !bytes.HasPrefix(added, first) {
			return fault("the file does not begin with its owner")
		}

		added = added[len(first):]
	}

	versionAdded := false

	for line := range bytes.Lines(added) {
		isVersion, err := checkLine(prop, short, line)
		if err != nil {
			return err
		}

		if isVersion && versionAdded {
			return fault("two versions at once")
		}

		versionAdded = versionAdded || isVersion
	}

	if versionAdded != (prop.zip != nil) {
		return fault("a zip without a line, or a line without a zip")
	}

	return nil
}

func entriesOf(data []byte) ([]seenEntry, map[string]seenEntry, error) {
	var all []seenEntry

	if data != nil {
		err := json.Unmarshal(data, &all)
		if err != nil {
			return nil, nil, fault("a search.json is not JSON")
		}
	}

	byName := map[string]seenEntry{}
	for _, one := range all {
		byName[one.Name] = one
	}

	return all, byName, nil
}

func checkKept(prop *proposal, short string, one seenEntry, after map[string]seenEntry) error {
	next, still := after[one.Name]

	switch {
	case !still:
		return fault("search.json loses %s", one.Name)
	case one.Name == short:
		if !strings.HasSuffix(one.Description, "("+prop.full+")") {
			return fault("%s belongs to another address", short)
		}

		if len(prop.old) == 0 {
			return fault("%s is listed, and its file is taken as not there", short)
		}
	case next != one:
		return fault("search.json changes %s", one.Name)
	case alike(one.Name) == alike(short):
		return fault("%s looks like %s", short, one.Name)
	default:
	}

	return nil
}

func checkSearch(prop *proposal, short string) error {
	before, _, err := entriesOf(prop.oldSearch)
	if err != nil {
		return err
	}

	_, after, err := entriesOf(prop.newSearch)
	if err != nil {
		return err
	}

	for _, one := range before {
		err = checkKept(prop, short, one, after)
		if err != nil {
			return err
		}
	}

	if !strings.HasSuffix(after[short].Description, "("+prop.full+")") {
		return fault("the entry of %s does not name %s", short, prop.full)
	}

	return nil
}

func checkMark(prop *proposal, kind string, line fields) error {
	switch kind {
	case "yank":
		texts, err := textsOf(line.values, "reason")
		if err != nil || !slices.Equal(line.keys, []string{"t", keyVers, "reason"}) {
			return fault("a yank line with the keys %v", line.keys)
		}

		return checkText(texts["reason"])
	case "unyank":
		if prop.quarantined || !slices.Equal(line.keys, []string{"t", keyVers}) {
			return fault("an unyank of a quarantined package, or with other keys")
		}

		return nil
	default:
		return fault("a line of the kind %q", kind)
	}
}

func checkLine(prop *proposal, short string, text []byte) (bool, error) {
	if len(text) > 4096+1 {
		return false, fault("a line is over 4 KiB")
	}

	line, err := keysOf(text)
	if err != nil {
		return false, err
	}

	kind, err := textsOf(line.values, "t")
	if err != nil {
		return false, err
	}

	if kind["t"] == kindVersion {
		return true, checkVersion(prop, short, line)
	}

	return false, checkMark(prop, kind["t"], line)
}

func checkKeys(prop *proposal, line fields) error {
	keys, values := line.keys, line.values

	order := []string{
		"t",
		keyVers,
		"url",
		"sha256",
		"size",
		"crates",
		"requires",
		"description",
		"license",
	}
	if values["repository"] != nil {
		order = append(order, "repository")
	}

	imported := !strings.HasPrefix(prop.full, "github.com/rattlery/")
	if imported {
		order = append(order, "imported")
	}

	if !slices.Equal(keys, order) || imported && string(values["imported"]) != "true" {
		return fault("the keys %v of a version of %s", keys, prop.full)
	}

	if prop.quarantined || string(values["requires"]) != "{}" {
		return fault("a version of a quarantined package, or one with requires")
	}

	return nil
}

func checkArtifact(prop *proposal, folder, url string, values map[string]json.RawMessage) error {
	texts, err := textsOf(values, "url", "sha256")
	if err != nil {
		return err
	}

	sum := sha256.Sum256(prop.zip)
	path := prop.base + "archives/" + strings.Split(prop.full, "/")[1] + "/" + folder + ".zip"

	if url != path || texts["url"] != url || texts["sha256"] != hex.EncodeToString(sum[:]) ||
		string(values["size"]) != strconv.Itoa(len(prop.zip)) || len(prop.zip) > 32<<20 {
		return fault("the url, hash or size does not match the zip")
	}

	return nil
}

func checkVersion(prop *proposal, short string, line fields) error {
	err := checkKeys(prop, line)
	if err != nil {
		return err
	}

	texts, err := textsOf(line.values, keyVers, "url", "description", "license")
	if err != nil {
		return err
	}

	err = errors.Join(checkText(texts["description"]), checkText(texts["license"]))
	if err != nil || len(texts["license"]) > 128 ||
		!strings.HasSuffix(texts["description"], "("+prop.full+")") {
		return fault("the description or the licence of %s", prop.full)
	}

	vers := texts[keyVers]

	err = checkArtifact(prop, short+"-"+vers, texts["url"], line.values)
	if err != nil {
		return err
	}

	err = checkEntry(prop, vers)
	if err != nil {
		return err
	}

	var crates []string

	err = json.Unmarshal(line.values["crates"], &crates)
	if err != nil {
		return fault("the crates of %s", prop.full)
	}

	return checkContent(prop, short, vers, crates)
}

func checkContent(prop *proposal, short, vers string, crates []string) error {
	signed, err := signedFiles(prop.archive)
	if err != nil {
		return err
	}

	zipped, err := zipMembers(prop.zip, short+"-"+vers)
	if err != nil {
		return err
	}

	if zipped[checkNotice] != nil && signed[checkNotice] == nil {
		return checkGeneral(prop, short, vers, crates, zipped, signed)
	}

	own := strings.ReplaceAll(prop.full[strings.LastIndex(prop.full, "/")+1:], "-", "_")
	if !slices.Equal(crates, []string{own}) {
		return fault("the crates of %s", prop.full)
	}

	return checkPlain(prop, zipped, signed, fmt.Sprintf(
		"{\"name\":%q,\"version\":%q,\"crates\":{%q:{\"path\":\".\",\"deps\":[\"std\"]}}}\n",
		short,
		vers,
		own,
	))
}

func checkEntry(prop *proposal, version string) error {
	var entry struct {
		Kind    string `json:"kind"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Sha256  string `json:"sha256"`
	}

	err := json.NewDecoder(bytes.NewReader(prop.entry)).Decode(&entry)
	sum := sha256.Sum256(prop.archive)

	if err != nil || entry.Kind != "publish" ||
		entry.Name != prop.full && "github.com/"+entry.Name != prop.full ||
		entry.Version != version ||
		entry.Sha256 != hex.EncodeToString(sum[:]) {
		return fault("the log entry is not the publish of %s %s", prop.full, version)
	}

	return nil
}

func signedFiles(archive []byte) (map[string][]byte, error) {
	files := map[string][]byte{}
	rest := bytes.NewReader(archive)
	reader := tar.NewReader(rest)

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return files, nil
		}

		if err != nil {
			return nil, fault("the archive: %v", err)
		}

		if header.Typeflag != tar.TypeReg {
			continue
		}

		start := len(archive) - rest.Len()
		if header.Size < 0 || header.Size > int64(rest.Len()) {
			return nil, fault("the archive ends early")
		}

		files[header.Name] = archive[start : start+int(header.Size)]
	}
}

func checkBuild(build []byte) error {
	for line := range strings.Lines(string(build)) {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}

		for _, match := range checkSettings.FindAllStringSubmatch(line, -1) {
			if !slices.Contains([]string{keyName, keyDeps, "size", "crate"}, match[1]) {
				return fault("BUILD.bazel sets %s", match[1])
			}
		}

		for _, match := range checkLibrary.FindAllStringSubmatch(line, -1) {
			if match[1] != stdName {
				return fault("BUILD.bazel needs %s", match[1])
			}
		}
	}

	return nil
}

func zipMembers(data []byte, folder string) (map[string][]byte, error) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fault("the zip does not open: %v", err)
	}

	files := map[string][]byte{}

	for _, member := range reader.File {
		name, inside := strings.CutPrefix(member.Name, folder+"/")
		if !inside || files[name] != nil || member.Method != zip.Store ||
			member.UncompressedSize64 > 32<<20 {
			return nil, fault("the zip entry %q", member.Name)
		}

		files[name], err = storedMember(data, member)
		if err != nil {
			return nil, err
		}
	}

	return files, nil
}

// Rule 1: the signed files but for BUILD.bazel, with Rattle.json and NOTICE.
func checkPlain(prop *proposal, zipped, signed map[string][]byte, rattleText string) error {
	err := checkBuild(signed["BUILD.bazel"])
	if err != nil {
		return err
	}

	for name, data := range zipped {
		if !expected(prop, name, data, signed, rattleText) {
			return fault("the zip entry %q is not the signed file", name)
		}
	}

	if zipped["Rattle.json"] == nil || zipped["NOTICE"] == nil {
		return fault("the zip lacks Rattle.json or NOTICE")
	}

	for name := range signed {
		if zipped[name] == nil && name != buildFile {
			return fault("the zip lacks %q", name)
		}
	}

	return nil
}

// A stored entry is its bytes in the zip, so it needs no copy.
func storedMember(data []byte, member *zip.File) ([]byte, error) {
	start, err := member.DataOffset()
	size := int64(member.UncompressedSize64) //nolint:gosec // at most 32 MiB

	if err != nil || start < 0 || size > int64(len(data))-start {
		return nil, fault("the zip entry %q", member.Name)
	}

	out := data[start : start+size]
	if crc32.ChecksumIEEE(out) != member.CRC32 {
		return nil, fault("the zip entry %q has another checksum", member.Name)
	}

	return out, nil
}

func expected(
	prop *proposal,
	name string,
	data []byte,
	signed map[string][]byte,
	rattleText string,
) bool {
	original, was := signed[name]

	switch {
	case was:
		return name != buildFile && bytes.Equal(original, data)
	case name == "Rattle.json":
		return string(data) == rattleText
	default:
		return name == "NOTICE" && bytes.Contains(data, []byte(prop.full))
	}
}
