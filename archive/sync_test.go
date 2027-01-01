package archive_test

import (
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"

	"github.com/rattlery/core/archive"
)

var (
	errTwice = errors.New("done twice")
	errEarly = errors.New("early")
	errLate  = errors.New("late")
)

func TestFlushDoesEveryNameBeforeItReturns(t *testing.T) {
	t.Parallel()

	names := make([]string, 1000)
	for index := range names {
		names[index] = strconv.Itoa(index)
	}

	var done sync.Map

	err := archive.FlushAll(names, func(name string) error {
		_, twice := done.LoadOrStore(name, true)
		if twice {
			return fmt.Errorf("%w: %s", errTwice, name)
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range names {
		_, ok := done.Load(name)
		if !ok {
			t.Fatalf("%s left out", name)
		}
	}
}

func TestFlushReturnsTheEarliestFailure(t *testing.T) {
	t.Parallel()

	failed := make(chan struct{})

	err := archive.FlushAll([]string{"a", "b"}, func(name string) error {
		if name == "b" {
			defer close(failed)

			return errLate
		}

		<-failed

		return errEarly
	})
	if !errors.Is(err, errEarly) {
		t.Fatalf("got %v", err)
	}
}
