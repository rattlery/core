package ledger

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/rattlery/core/translog"
)

const foldFormat = 1

type foldFact struct {
	Entry  json.RawMessage `json:"entry"`
	Files  []string        `json:"files"`
	Index  int64           `json:"index"`
	Seal   int64           `json:"seal"`
	Counts int64           `json:"counts"`
}

type foldFile struct {
	Chains map[string][]foldFact `json:"chains"`
	Root   string                `json:"root"`
	Format int                   `json:"format"`
	Index  int64                 `json:"index"`
}

func quote(text string) string {
	out, err := json.Marshal(text)
	if err != nil {
		return `""`
	}

	return string(out)
}

func (h *Hub) Marshal(root string) []byte {
	var last int64

	out := []byte(`{"chains":{`)

	for pos, name := range h.names() {
		if pos > 0 {
			out = append(out, ',')
		}

		out = append(out, quote(name)+":["...)

		facts := h.chains[name].facts
		for pos := range facts {
			if pos > 0 {
				out = append(out, ',')
			}

			last = max(last, facts[pos].Index)
			out = append(out, foldText(&facts[pos])...)
		}

		out = append(out, ']')
	}

	out = append(
		out,
		`},"format":1,"index":`+strconv.FormatInt(last, 10)+`,"root":`+quote(root)+"}\n"...)

	return out
}

func foldText(fct *Fact) string {
	files := make([]string, 0, len(fct.Files))
	for _, file := range fct.Files {
		files = append(files, quote(file))
	}

	return `{"counts":` + strconv.FormatInt(
		fct.Counts,
		10,
	) + `,"entry":` + string(
		fct.Entry.Encode(),
	) +
		`,"files":[` + strings.Join(
		files,
		",",
	) + `],"index":` + strconv.FormatInt(
		fct.Index,
		10,
	) +
		`,"seal":` + strconv.FormatInt(
		fct.Seal,
		10,
	) + "}"
}

type placed struct {
	fact Fact
}

func LoadHub(data []byte, roles Roles, reserved []string) (*Hub, string, error) {
	var file foldFile

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	err := decoder.Decode(&file)
	if err != nil || decoder.More() || file.Format != foldFormat {
		return nil, "", &Error{Code: codeBadFold}
	}

	all, err := foldFacts(&file)
	if err != nil {
		return nil, "", err
	}

	hub := NewHub(roles, reserved)

	for idx := range all {
		hub.replay(&all[idx].fact)
	}

	if !bytes.Equal(hub.Marshal(file.Root), data) {
		return nil, "", &Error{Code: codeBadFold}
	}

	return hub, file.Root, nil
}

//nolint:cyclop // one branch per fold validation
func foldFacts(file *foldFile) ([]placed, error) {
	var all []placed

	names := make([]string, 0, len(file.Chains))
	for name := range file.Chains {
		names = append(names, name)
	}

	slices.Sort(names)

	for _, name := range names {
		facts := file.Chains[name]

		var before int64

		for pos := range facts {
			raw := &facts[pos]
			if pos > 0 && raw.Index <= before {
				return nil, &Error{Code: codeBadFold}
			}

			before = raw.Index

			if raw.Seal < -1 || raw.Seal >= raw.Index || raw.Counts < 0 ||
				(raw.Seal == -1 && raw.Counts != 0) {
				return nil, &Error{Code: codeBadFold}
			}

			entry, err := translog.ParseEntry(raw.Entry)
			if err != nil || entry.Chain() != name {
				return nil, &Error{Code: codeBadFold}
			}

			all = append(all, placed{fact: Fact{
				Entry: entry, Index: raw.Index, Seal: raw.Seal, Counts: raw.Counts,
				Files: nonNil(raw.Files),
			}})
		}
	}

	slices.SortStableFunc(
		all,
		func(left, right placed) int { return cmpInt(left.fact.Index, right.fact.Index) },
	)

	return all, nil
}
