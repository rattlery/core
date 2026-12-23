// Command twindiff proves and builds the Rattle accept twin, then fails if it differs from the Go rules on any input.
// Run it from the repository root on a builder. Given a TWIN-BINARY, it skips the build and compares that one.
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
	hashes  = "testdata/manifest/hash.tsv"
	names   = "testdata/manifest/names.tsv"
	built   = "twin/bazel-bin/cmd/twin"
	maxArgs = 2
)

var (
	errUsage  = errors.New("usage: twindiff [TWIN-BINARY]")
	errDiffer = errors.New("the twin differs from Go")
)

func build(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "bazel", "build", "//:accept", "//cmd:twin")
	cmd.Dir = "twin"
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	err := cmd.Run()
	if err != nil {
		return fmt.Errorf("prove and build the twin: %w", err)
	}

	return nil
}

func inputs() ([]twin.Input, error) {
	hashRows, err := os.ReadFile(hashes)
	if err != nil {
		return nil, fmt.Errorf("read vectors: %w", err)
	}

	nameRows, err := os.ReadFile(names)
	if err != nil {
		return nil, fmt.Errorf("read vectors: %w", err)
	}

	return append(twin.Hashes(string(hashRows)), twin.Names(string(nameRows))...), nil
}

func compare(ctx context.Context, binary string) error {
	all, err := inputs()
	if err != nil {
		return err
	}

	var reply bytes.Buffer

	cmd := exec.CommandContext( //nolint:gosec // the binary is the argument of this tool
		ctx,
		binary,
	)
	cmd.Stdin = bytes.NewBufferString(twin.Request(all))
	cmd.Stdout = &reply
	cmd.Stderr = os.Stderr

	err = cmd.Run()
	if err != nil {
		return fmt.Errorf("run the twin: %w", err)
	}

	diffs, err := twin.Differences(all, reply.String())
	if err != nil {
		return fmt.Errorf("read the reply: %w", err)
	}

	for _, line := range diffs {
		log.Println(line)
	}

	if len(diffs) > 0 {
		return fmt.Errorf("%w: %d of %d inputs", errDiffer, len(diffs), len(all))
	}

	log.Printf("the twin agrees with Go on %d inputs", len(all))

	return nil
}

func run(args []string) error {
	ctx := context.Background()

	if len(args) > maxArgs {
		return errUsage
	}

	if len(args) == maxArgs {
		return compare(ctx, args[1])
	}

	err := build(ctx)
	if err != nil {
		return err
	}

	return compare(ctx, built)
}

func main() {
	log.SetFlags(0)

	err := run(os.Args)
	if err != nil {
		log.Fatal(err)
	}
}
