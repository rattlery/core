package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/rattlery/core/manifest"
)

const KindReplace = "replace"

var ErrReplace = errors.New("the replace entry is not valid")

// ValidEntry reports whether a new release entry may carry this name and version: rtly, and a plain vX.Y.Z.
func ValidEntry(name, version string) bool {
	return name == string(Rtly) && plain(version)
}

func plain(version string) bool {
	number, found := strings.CutPrefix(version, "v")

	return found && !strings.ContainsAny(number, "-+") && manifest.ValidVersion(number)
}

// Replace marks an earlier release entry as replaced by a published version.
type Replace struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Version string `json:"version"`
	By      string `json:"by"`
	Reason  string `json:"reason"`
	Time    string `json:"time"`
	Index   int64  `json:"index"`
}

// ParseReplace reads a replace entry strictly.
func ParseReplace(line []byte) (Replace, error) {
	var rep Replace

	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()

	err := dec.Decode(&rep)
	if err != nil {
		return Replace{}, fmt.Errorf("%w: %w", ErrReplace, err)
	}

	if dec.More() {
		return Replace{}, fmt.Errorf("%w: trailing data", ErrReplace)
	}

	named := rep.Name != "" && rep.Version != "" && byOK(rep.By)

	if rep.Kind != KindReplace || rep.Index < 0 || !named {
		return Replace{}, fmt.Errorf("%w: %s", ErrReplace, line)
	}

	return rep, nil
}

func byOK(by string) bool {
	name, version, found := strings.Cut(by, "@")
	if !found {
		return false
	}

	_, _, err := manifest.ParseName(name)

	return err == nil && manifest.ValidVersion(version)
}
