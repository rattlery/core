package cargolist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rattlery/core/manifest"
)

const (
	// The limits of the list's own validator.
	maxLine        = 4096
	maxPackageFile = 1 << 20
	maxZip         = 32 << 20
	maxText        = 280
	maxURL         = 1024

	maxSearch = 16 << 20

	kindVersion = "version"
	kindYank    = "yank"
	kindUnyank  = "unyank"

	yankedText      = "yanked on Rattlery"
	quarantinedText = "quarantined on Rattlery"

	ownerLogin = "rattlery"
	ownerID    = 371225965
)

var errServed = errors.New("cargolist: a served file can't be read")

// The characters that the list's validator takes in no text.
var unfit = regexp.MustCompile(
	`[\x00-\x1f\x7f-\x{a0}\x{ad}\x{34f}\x{61c}\x{115f}\x{1160}\x{1680}\x{17b4}\x{17b5}\x{180b}-\x{180f}` +
		`\x{2000}-\x{200f}\x{2028}-\x{202f}\x{205f}-\x{206f}\x{2800}\x{3000}\x{3164}\x{fe00}-\x{fe0f}\x{feff}` +
		`\x{ffa0}\x{fff9}-\x{fffb}\x{e000}-\x{f8ff}\x{e0000}-\x{e01ef}\x{f0000}-\x{10ffff}]`,
)

type none struct{}

type owner struct { //nolint:govet // the field order is the key order of the written line
	ID    int    `json:"id"`
	Login string `json:"login"`
}

type ownersLine struct {
	T      string  `json:"t"`
	Github []owner `json:"github"`
}

type versionLine struct { //nolint:govet // the field order is the key order of the written line
	T           string   `json:"t"`
	Vers        string   `json:"vers"`
	URL         string   `json:"url"`
	Sha256      string   `json:"sha256"`
	Size        int      `json:"size"`
	Crates      []string `json:"crates"`
	Requires    none     `json:"requires"`
	Description string   `json:"description"`
	License     string   `json:"license"`
	Repository  string   `json:"repository,omitempty"`
	Imported    bool     `json:"imported,omitempty"`
}

type yankLine struct {
	T      string `json:"t"`
	Vers   string `json:"vers"`
	Reason string `json:"reason"`
}

type unyankLine struct {
	T    string `json:"t"`
	Vers string `json:"vers"`
}

type found struct { //nolint:govet // the field order is the key order of the written file
	Name        string `json:"name"`
	Version     string `json:"version"`
	Yanked      bool   `json:"yanked"`
	Description string `json:"description"`
	From        string `json:"from,omitempty"`
}

type listed struct {
	descriptions map[string]string
	yanked       map[string]bool
}

func encode(value any) ([]byte, error) {
	var buf bytes.Buffer

	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)

	err := encoder.Encode(value)
	if err != nil {
		return nil, fmt.Errorf("cargolist: encode: %w", err)
	}

	return buf.Bytes(), nil
}

func parseFile(data []byte) (listed, error) {
	list := listed{descriptions: map[string]string{}, yanked: map[string]bool{}}

	if len(data) > 0 && data[len(data)-1] != '\n' {
		return list, fmt.Errorf("%w: its last line has no end", errServed)
	}

	for text := range bytes.Lines(data) {
		var record struct {
			T           string `json:"t"`
			Vers        string `json:"vers"`
			Description string `json:"description"`
		}

		err := json.Unmarshal(text, &record)
		if err != nil {
			return list, fmt.Errorf("%w: %w", errServed, err)
		}

		switch record.T {
		case kindVersion:
			list.descriptions[record.Vers] = record.Description
		case kindYank, kindUnyank:
			list.yanked[record.Vers] = record.T == kindYank
		default:
		}
	}

	return list, nil
}

func (l *listed) newest() (string, bool) {
	all := slices.SortedFunc(maps.Keys(l.descriptions), manifest.CompareVersions)
	for _, vers := range slices.Backward(all) {
		if !l.yanked[vers] {
			return vers, false
		}
	}

	if len(all) == 0 {
		return "", false
	}

	return all[len(all)-1], true
}

func (l *listed) wants(vers string) bool {
	if _, known := l.descriptions[vers]; known || vers == "" {
		return false
	}

	newest, yanked := l.newest()

	return newest == "" || yanked || manifest.CompareVersions(vers, newest) > 0
}

func clean(text string) string {
	return strings.TrimSpace(strings.Map(func(char rune) rune {
		if !unicode.IsGraphic(char) || unfit.MatchString(string(char)) {
			return ' '
		}

		return char
	}, text))
}

func cut(text string, most int) string {
	if utf8.RuneCountInString(text) <= most {
		return text
	}

	return strings.TrimSpace(string([]rune(text)[:max(most, 0)]))
}

func reason(release *Release) string {
	if text := cut(clean(release.Reason), maxText); text != "" {
		return text
	}

	return yankedText
}

func describe(description, full string) string {
	tail := "(" + full + ")"
	body := cut(clean(description), maxText-utf8.RuneCountInString(tail)-1)

	return strings.TrimSpace(body + " " + tail)
}

func addressOf(description string) string {
	at := strings.LastIndex(description, "(")
	if at < 0 || !strings.HasSuffix(description, ")") {
		return ""
	}

	return description[at+1 : len(description)-1]
}

func parseSearch(data []byte) (map[string]found, error) {
	var entries []found

	err := json.Unmarshal(data, &entries)
	if err != nil {
		return nil, fmt.Errorf("%w: search.json: %w", errServed, err)
	}

	all := make(map[string]found, len(entries))

	for _, entry := range entries {
		if !shortNames.MatchString(entry.Name) {
			return nil, fmt.Errorf("%w: search.json has a name that is none", errServed)
		}

		all[entry.Name] = entry
	}

	return all, nil
}

func searchText(entries map[string]found) ([]byte, []found, error) {
	all := make([]found, 0, len(entries))
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		all = append(all, entries[name])
	}

	text, err := encode(all)

	return text, all, err
}
