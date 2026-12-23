// Package twin compares the Rattle accept twin with the Go rules on the same inputs.
package twin

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/rattlery/core/manifest"
)

var errReply = errors.New("twin: reply does not match the request")

const (
	verdictOK     = "ok"
	verdictRefuse = "refuse"
	hashRows      = "parse"
	hashColumns   = 3
)

// RuleHash and RuleName are the rules with a twin, as the request spells them.
const (
	RuleHash = "hash"
	RuleName = "name"
)

// Input is one text and the rule that judges it.
type Input struct {
	Rule string
	Text string
}

// Hashes gives the text of every parse row of hash.tsv and the variants of the first valid hash.
func Hashes(tsv string) []Input {
	var (
		texts []string
		valid string
	)

	for line := range strings.SplitSeq(tsv, "\n") {
		cols := strings.Split(line, "\t")
		if len(cols) < hashColumns || cols[0] != hashRows {
			continue
		}

		texts = append(texts, cols[1])

		if valid == "" && cols[2] == verdictOK {
			valid = cols[1]
		}
	}

	return inputs(RuleHash, append(texts, variants(valid)...))
}

// Names gives every part between slashes in names.tsv and the variants of each part.
func Names(tsv string) []Input {
	var texts []string

	for line := range strings.SplitSeq(tsv, "\n") {
		full, _, found := strings.Cut(line, "\t")
		if !found || strings.HasPrefix(line, "#") {
			continue
		}

		for part := range strings.SplitSeq(full, "/") {
			texts = append(texts, part)
			texts = append(texts, variants(part)...)
		}
	}

	return inputs(RuleName, texts)
}

func inputs(rule string, texts []string) []Input {
	seen := make(map[string]bool, len(texts))
	out := make([]Input, 0, len(texts))

	for _, text := range texts {
		if !seen[text] {
			seen[text] = true

			out = append(out, Input{Rule: rule, Text: text})
		}
	}

	return out
}

func variants(valid string) []string {
	if valid == "" {
		return nil
	}

	out := []string{""}

	for cut := range len(valid) {
		out = append(out, valid[:cut])
	}

	for _, tail := range []string{"0", "-", "\n", "\x00", "a0"} {
		out = append(out, valid+tail)
	}

	for pos := range len(valid) {
		for _, b := range []byte("\x00/019:@AFZ[`afgz{-\xff") {
			out = append(out, valid[:pos]+string([]byte{b})+valid[pos+1:])
		}
	}

	return out
}

// Request is what the twin reads: the rule and the text in hex, one input on each line.
func Request(all []Input) string {
	lines := make([]string, 0, len(all))

	for _, input := range all {
		lines = append(lines, input.Rule+" "+hex.EncodeToString([]byte(input.Text)))
	}

	return strings.Join(lines, "\n") + "\n"
}

func goVerdict(input Input) string {
	var err error

	if input.Rule == RuleName {
		_, _, err = manifest.ParseName("a/" + input.Text)
	} else {
		_, err = manifest.ParseHash(input.Text)
	}

	if err != nil {
		return verdictRefuse
	}

	return verdictOK
}

// Differences compares the twin's reply with the Go rules and lists every input they disagree on.
func Differences(all []Input, reply string) ([]string, error) {
	lines := strings.Split(strings.TrimSuffix(reply, "\n"), "\n")
	if len(lines) != len(all) {
		return nil, fmt.Errorf("%w: %d inputs, %d lines", errReply, len(all), len(lines))
	}

	var out []string

	for idx, input := range all {
		got := lines[idx]
		if got != verdictOK && got != verdictRefuse {
			return nil, fmt.Errorf("%w: line %d is %q", errReply, idx+1, got)
		}

		want := goVerdict(input)
		if got != want {
			out = append(
				out,
				fmt.Sprintf("%s %q: Go says %s, Rattle says %s", input.Rule, input.Text, want, got),
			)
		}
	}

	return out, nil
}
