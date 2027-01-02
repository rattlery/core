// Cargolist builds the cargo rattle list from the public log, or compares it with what is served.
//
//	cargolist build -out DIR [-cache DIR] [-files URL] [-api URL] [-first] [-hold NAMES]
//	cargolist compare [-cache DIR] [-files URL] [-api URL]
//
// build is a dry run: it reads the served list and writes what differs into DIR. It changes nothing else.
// -hold takes full package names, comma separated, that are never added.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
)

const (
	listFolder = "rattle-index/"
	perFile    = 0o600
	perFolder  = 0o750
)

var (
	errUsage   = errors.New("usage: cargolist build -out DIR, or cargolist compare")
	errDiffers = errors.New("cargolist: what is served differs")
	errFailed  = errors.New("cargolist: a package could not be read or written")
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := start(ctx, os.Args[1:], os.Stdout)

	stop()

	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)

		os.Exit(1)
	}
}

func start(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "build" && args[0] != "compare" {
		return errUsage
	}

	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	folder := flags.String("out", "", "the folder build writes into")
	cache := flags.String("cache", "", "a folder that keeps log entries and archives between runs")
	files := flags.String("files", "https://files.rattlery.com/", "the files host")
	api := flags.String("api", "https://api.rattlery.dev/", "the hub")
	first := flags.Bool("first", false, "the list has no search.json yet")
	hold := flags.String("hold", "", "full package names, comma separated, that build never adds")

	err := flags.Parse(args[1:])
	if err != nil {
		return fmt.Errorf("cargolist: %w", err)
	}

	if args[0] == "build" && *folder == "" {
		return errUsage
	}

	from := &source{files: *files, api: *api, cache: *cache}

	packages, err := from.packages(ctx)
	if err != nil {
		return err
	}

	if args[0] == "compare" {
		return compare(ctx, from, packages, out)
	}

	withhold(packages, *hold, out)

	return build(ctx, from, packages, *folder, *first, out)
}
