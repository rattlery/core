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

// Texts gives the inputs of the run: the text of every parse row of hash.tsv and the one-byte
// changes, cuts and extensions of the first valid hash among them.
func Texts(tsv string) []string {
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

	return append(texts, variants(valid)...)
}

func variants(valid string) []string {
	if valid == "" {
		return nil
	}

	out := []string{""}

	for cut := range len(valid) {
		out = append(out, valid[:cut])
	}

	for _, tail := range []string{"0", "\n", "\x00", "a0"} {
		out = append(out, valid+tail)
	}

	for pos := range len(valid) {
		for _, b := range []byte{0x00, '0', '9', 'a', 'f', 'g', 'A', 'F', ':', '/', '@', '`', 0xff} {
			out = append(out, valid[:pos]+string([]byte{b})+valid[pos+1:])
		}
	}

	return out
}

// Request is what the twin reads: the input texts in hex, one on each line.
func Request(texts []string) string {
	lines := make([]string, 0, len(texts))

	for _, text := range texts {
		lines = append(lines, hex.EncodeToString([]byte(text)))
	}

	return strings.Join(lines, "\n") + "\n"
}

func goVerdict(text string) string {
	_, err := manifest.ParseHash(text)
	if err != nil {
		return verdictRefuse
	}

	return verdictOK
}

// Differences compares the twin's reply with manifest.ParseHash and lists every input they disagree on.
func Differences(texts []string, reply string) ([]string, error) {
	lines := strings.Split(strings.TrimSuffix(reply, "\n"), "\n")
	if len(lines) != len(texts) {
		return nil, fmt.Errorf("%w: %d inputs, %d lines", errReply, len(texts), len(lines))
	}

	var out []string

	for idx, text := range texts {
		got := lines[idx]
		if got != verdictOK && got != verdictRefuse {
			return nil, fmt.Errorf("%w: line %d is %q", errReply, idx+1, got)
		}

		want := goVerdict(text)
		if got != want {
			out = append(out, fmt.Sprintf("%q: Go says %s, Rattle says %s", text, want, got))
		}
	}

	return out, nil
}
