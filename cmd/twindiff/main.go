// Command twindiff runs the Rattle accept twin and the Go rules on the same inputs and fails on any difference.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"

	"github.com/rattlery/core/twin"
)

const (
	vectors = "testdata/manifest/hash.tsv"
	argc    = 2
)

var (
	errUsage  = errors.New("usage: twindiff TWIN-BINARY")
	errDiffer = errors.New("the twin differs from Go")
)

func run(binary string) error {
	tsv, err := os.ReadFile(vectors)
	if err != nil {
		return fmt.Errorf("read vectors: %w", err)
	}

	texts := twin.Texts(string(tsv))

	var reply bytes.Buffer

	cmd := exec.CommandContext( //nolint:gosec // the binary is the argument of this tool
		context.Background(),
		binary,
	)
	cmd.Stdin = bytes.NewBufferString(twin.Request(texts))
	cmd.Stdout = &reply
	cmd.Stderr = os.Stderr

	err = cmd.Run()
	if err != nil {
		return fmt.Errorf("run the twin: %w", err)
	}

	diffs, err := twin.Differences(texts, reply.String())
	if err != nil {
		return fmt.Errorf("read the reply: %w", err)
	}

	for _, line := range diffs {
		log.Println(line)
	}

	if len(diffs) > 0 {
		return fmt.Errorf("%w: %d of %d inputs", errDiffer, len(diffs), len(texts))
	}

	log.Printf("the twin agrees with Go on %d inputs", len(texts))

	return nil
}

func main() {
	log.SetFlags(0)

	if len(os.Args) != argc {
		log.Fatal(errUsage)
	}

	err := run(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
}
