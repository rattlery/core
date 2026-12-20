package clock_test

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rattlery/core/translog/clock"
)

func TestHost(t *testing.T) {
	t.Parallel()

	reading := clock.Host(1797811200, 0)
	if reading.Seconds != 1797811200 || reading.Bound != 0 || !reading.Synced {
		t.Errorf("reading %+v", reading)
	}

	got, err := clock.Now(reading, 1797811200)
	if err != nil || got != 1797811200 {
		t.Errorf("now %d %v", got, err)
	}

	_, err = clock.Now(reading, 1797811201)
	if !errors.Is(err, clock.ErrBehind) {
		t.Errorf("floor above: %v", err)
	}
}

func TestNow(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../testdata/log/clock.tsv")
	if err != nil {
		t.Fatal(err)
	}

	for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}

		row := strings.Split(line, "\t")
		//nolint:errcheck // the value is a fixture or a fuzz probe
		seconds, _ := strconv.ParseInt(
			row[1],
			10,
			64,
		)
		//nolint:errcheck // the value is a fixture or a fuzz probe
		bound, _ := strconv.ParseInt(
			row[2],
			10,
			64,
		)
		//nolint:errcheck // the value is a fixture or a fuzz probe
		floor, _ := strconv.ParseInt(
			row[4],
			10,
			64,
		)
		//nolint:errcheck // the value is a fixture or a fuzz probe
		newest, _ := strconv.ParseInt(
			row[5],
			10,
			64,
		)
		reading := clock.Reading{
			Seconds: seconds,
			Bound:   time.Duration(bound) * time.Millisecond,
			Synced:  row[3] == "1",
			Newest:  newest,
		}

		got, nowErr := clock.Now(reading, floor)
		if nowErr != nil {
			if nowErr.Error() != row[6] {
				t.Errorf("%s: %v, want %s", row[0], nowErr, row[6])
			}

			continue
		}

		if strconv.FormatInt(got, 10) != row[6] {
			t.Errorf("%s: %d, want %s", row[0], got, row[6])
		}
	}
}
