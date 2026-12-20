package translog_test

import (
	"bytes"
	"testing"

	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/translog/note"
)

func seedLines(f *testing.F, names ...string) {
	f.Helper()

	for _, name := range names {
		for _, line := range logLines(f, name) {
			f.Add(line)
		}
	}
}

func FuzzParseEntry(f *testing.F) {
	seedLines(f, "scan/log", "witness/pass-basic/log", "witness/pass-opening-carried-stop/log")
	f.Add([]byte("{}"))

	f.Fuzz(func(t *testing.T, data []byte) {
		entry, err := translog.ParseEntry(data)
		if err != nil {
			return
		}

		again, err := translog.ParseEntry(entry.Encode())
		if err != nil || !bytes.Equal(again.Encode(), entry.Encode()) {
			t.Fatalf("entry does not round-trip: %v", err)
		}
	})
}

func FuzzParseStatement(f *testing.F) {
	f.Add([]byte("{}"))
	f.Add([]byte(read(f, "statement/advisory.json")))

	f.Fuzz(func(_ *testing.T, data []byte) {
		//nolint:errcheck // the value is a fixture or a fuzz probe
		_, _ = translog.ParseStatement(
			data,
		)
	})
}

func FuzzParseNote(f *testing.F) {
	for _, row := range table(f, "note.tsv").rows {
		f.Add([]byte(read(f, row[1])))
	}

	f.Fuzz(func(_ *testing.T, data []byte) {
		//nolint:errcheck // the value is a fixture or a fuzz probe
		_, _ = note.Parse(
			data,
		)
		//nolint:errcheck // the value is a fixture or a fuzz probe
		_, _ = translog.VerifyHub(
			data,
			nil,
		)
	})
}

func FuzzParseKey(f *testing.F) {
	for _, row := range table(f, "keys.tsv").rows {
		f.Add(row[2])
	}

	f.Fuzz(func(_ *testing.T, text string) {
		//nolint:errcheck // the value is a fixture or a fuzz probe
		_, _, _ = note.ParseKey(text)
	})
}

func FuzzParseTombstone(f *testing.F) {
	f.Add([]byte("{}"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		//nolint:errcheck // the value is a fixture or a fuzz probe
		_, _ = translog.ParseTombstone(
			data,
		)
	})
}

func FuzzParsePublisher(f *testing.F) {
	f.Add("key:abc")
	f.Add("ci:github.com/1/2/w/r/t")

	f.Fuzz(func(_ *testing.T, text string) {
		//nolint:errcheck // the value is a fixture or a fuzz probe
		_, _ = translog.ParsePublisher(
			text,
		)
	})
}

func FuzzPath(f *testing.F) {
	f.Add("tile", "0", "1", "256")
	f.Add("chain", "owner/acme", "0", "")

	f.Fuzz(func(t *testing.T, kind, one, two, three string) {
		first := translog.Path(translog.PathKind(kind), one, two, three)
		second := translog.Path(translog.PathKind(kind), one, two, three)

		if first != second {
			t.Fatal("path is not deterministic")
		}
	})
}

func FuzzVerifyReceipt(f *testing.F) {
	for _, row := range table(f, "receipt.tsv").rows {
		f.Add([]byte(read(f, row[1])))
	}

	hub := hubRanges(f)
	witnesses := witnessSet(f, "w1,w2", "1")

	f.Fuzz(func(_ *testing.T, data []byte) {
		//nolint:errcheck // the value is a fixture or a fuzz probe
		_, _, _, _ = translog.VerifyReceipt(
			data,
			hub,
			witnesses,
			0,
		)
	})
}
