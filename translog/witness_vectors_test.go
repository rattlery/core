package translog_test

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"maps"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/manifest"
	"github.com/rattlery/core/translog"
	"github.com/rattlery/core/translog/note"
	"github.com/rattlery/core/translog/translogtest"
)

var errStatusRow = errors.New("status row")

const scanWindow = 4097

func parseStatusRow(data []byte) (translog.StatusRole, error) {
	parts := strings.Split(string(data), "\t")
	if len(parts) != 5 {
		return translog.StatusRole{}, errStatusRow
	}

	size, errSize := strconv.ParseInt(parts[0], 10, 64)
	cosigned, errCosigned := strconv.ParseInt(parts[2], 10, 64)
	root, errRoot := hex.DecodeString(parts[1])

	if errSize != nil || errCosigned != nil || errRoot != nil || len(root) != len([32]byte{}) {
		return translog.StatusRole{}, errStatusRow
	}

	return translog.StatusRole{
		Size:     size,
		Root:     [32]byte(root),
		Cosigned: cosigned,
		Heads:    parts[3],
		Prev:     parts[4],
	}, nil
}

func statusChain(rows [][]string, saved string) [][]byte {
	out := make([][]byte, len(rows))
	prev := ""

	if saved != "-" {
		prev = saved
	}

	for position, row := range rows {
		link := ""

		switch row[4] {
		case "link":
			link = prev
		case "wrong":
			link = manifest.Hash([]byte("wrong"))
		default:
		}

		out[position] = []byte(strings.Join(append(slices.Clone(row[:4]), link), "\t"))
		prev = manifest.Hash(out[position])
	}

	return out
}

//nolint:cyclop,funlen,revive // one flat replay, and opened is data from the case file
func replayState(
	tb testing.TB,
	lines [][]byte,
	size, startSize int64,
	opened bool,
) translog.WitnessState {
	tb.Helper()

	lines = lines[:min(size, int64(len(lines)))]
	size = int64(len(lines))

	state := translog.WitnessState{
		Last:     translog.Checkpoint{Size: size, Root: rootOf(lines[:size]), Cosign: nil},
		Newest:   0,
		Time:     0,
		Times:    nil,
		Seal:     0,
		SealSize: 0,
		SealAt:   0,
		Advance:  0,
		Heads:    map[string]translog.Head{},
		Status:   "",
		Openings: nil,
		Open:     false,
		Floor:    0,
	}

	seen := false

	for index, line := range lines[:size] {
		entry, err := translog.ParseEntry(line)
		if err != nil {
			continue
		}

		if opened && startSize > 0 && int64(index) == startSize {
			state.Open, state.Floor = true, state.Time
			state.Openings = []int64{startSize}
		} else if state.Open && entry.XKind() != kindSealText && entry.XCarried() == nil {
			state.Open, state.Floor = false, 0
		}

		state.Time = entry.XTime()
		state.Times = append(state.Times, entry.XTime())

		if len(state.Times) > scanWindow {
			state.Times = state.Times[len(state.Times)-scanWindow:]
		}

		if entry.XKind() == kindSealText {
			sealSize, _ := entry.XNumber("size")
			if !seen || sealSize > state.SealSize {
				state.Advance = int64(index)
			}

			seen = true
			state.Seal = int64(index)
			state.SealSize = sealSize
			state.SealAt, _ = entry.XNumber("at")
		}

		if chain := entry.Chain(); chain != "" {
			head := state.Heads[chain]
			state.Heads[chain] = translog.Head{Length: head.Length + 1, Hash: entry.Hash()}
		}
	}

	return state
}

func rootOf(lines [][]byte) [32]byte {
	return treeRoot(
		//nolint:exhaustruct_v5 // the other fields stay zero
		&translogtest.LogFetcher{Log: lines},
		int64(len(lines)),
	)
}

func kvRows(tb testing.TB, name string) map[string]string {
	tb.Helper()

	out := map[string]string{}
	for _, row := range table(tb, name).rows {
		out[row[0]] = row[1]
	}

	return out
}

func statusRows(tb testing.TB, name string) [][]string {
	tb.Helper()

	return table(tb, name).rows
}

func evidenceFiles(tb testing.TB, dir string) map[string][]byte {
	tb.Helper()

	files := map[string][]byte{}

	entries, err := fs.ReadDir(vectors(), dir)
	if err != nil {
		return files
	}

	for _, item := range entries {
		data, readErr := fs.ReadFile(vectors(), path.Join(dir, item.Name()))
		if readErr != nil {
			tb.Fatal(readErr)
		}

		files[translog.Path(translog.PathEvidence, item.Name())] = data
	}

	return files
}

func intOf(tb testing.TB, text string) int64 {
	tb.Helper()

	number, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		tb.Fatal(err)
	}

	return number
}

func TestWitnessCases(t *testing.T) {
	t.Parallel()

	dirs, err := fs.ReadDir(vectors(), "witness")
	if err != nil {
		t.Fatal(err)
	}

	for _, dir := range dirs {
		runWitnessCase(t, dir.Name())
	}
}

//nolint:funlen // one flat sequence of the format checks
func runWitnessCase(t *testing.T, name string) {
	t.Helper()

	base := path.Join("witness", name)
	values := kvRows(t, path.Join(base, "case.tsv"))
	lines := logLines(t, path.Join(base, "log"))
	size, saved := intOf(t, values["size"]), intOf(t, values["saved"])
	files := evidenceFiles(t, path.Join(base, "notes"))

	hub := hubRanges(t)
	startSize := int64(0)

	if values["start"] != "-" {
		data := files[translog.Path(translog.PathEvidence, strings.TrimPrefix(values["start"], "sha256:"))]

		parsed, parseErr := note.Parse(data)
		if parseErr != nil {
			t.Fatal(parseErr)
		}

		startSize = parsed.Size
		hub[0].Start = &translog.Start{
			Note:    values["start"],
			Version: 1,
			Until:   intOf(t, values["until"]),
		}
	}

	maps.Copy(files, headsFilesOf(t, lines[:size]))

	state := replayState(t, lines, saved, startSize, values["opened"] == yes)
	state.Status = ""

	if values["saved status"] != "-" {
		state.Status = values["saved status"]
	}

	state.Last.Size = saved
	state.Last.Root = [32]byte(hexBytes(t, values["saved root"]))

	rows := statusRows(t, path.Join(base, "status.tsv"))
	status := statusChain(rows, values["saved status"])

	witness := translog.Witness{
		State: state,
		Files: translogtest.NewLogFetcher(lines[:size], files),
		Hub:   hub,
		Witnesses: witnessSet(
			t,
			"w1,w2",
			values["required"],
		),
		Now:   intOf(t, values["now"]),
		Parse: parseStatusRow,
	}

	next := translog.Checkpoint{
		Size:   size,
		Root:   [32]byte(hexBytes(t, values["root"])),
		Cosign: nil,
	}
	_, stepErr := witness.Step(next, status)

	wantCode(t, name, stepErr, values["want"])
}

func hexBytes(tb testing.TB, text string) []byte {
	tb.Helper()

	data, err := hex.DecodeString(text)
	if err != nil {
		tb.Fatal(err)
	}

	return data
}

func headsOf(lines [][]byte) map[string]translog.Head {
	heads := map[string]translog.Head{}

	for _, line := range lines {
		entry, err := translog.ParseEntry(
			line,
		)
		if err == nil {
			if chain := entry.Chain(); chain != "" {
				head := heads[chain]
				heads[chain] = translog.Head{Length: head.Length + 1, Hash: entry.Hash()}
			}
		}
	}

	return heads
}

func headsFilesOf(tb testing.TB, lines [][]byte) map[string][]byte {
	tb.Helper()

	_, files := translog.XHeadsFiles(maps.All(headsOf(lines)))
	out := map[string][]byte{}

	for hash, data := range files {
		out["heads/sha256/"+strings.TrimPrefix(hash, "sha256:")] = data
	}

	return out
}

func TestScanSteps(t *testing.T) {
	t.Parallel()

	lines := logLines(t, "scan/log")

	for _, row := range table(t, "scan.tsv").rows {
		if row[1] != "step" {
			continue
		}

		size := intOf(t, row[2])
		heads := translog.HeadsRoot(maps.All(headsOf(lines[:size])))
		root := rootOf(lines[:size])
		//nolint:errcheck // the value is a fixture or a fuzz probe
		last, _ := translog.ParseEntry(
			lines[size-1],
		)

		next := translog.Checkpoint{Size: size, Root: root, Cosign: nil}
		witness := translog.Witness{
			//nolint:exhaustruct_v5 // the other fields stay zero
			State: translog.WitnessState{
				Last: translog.Checkpoint{Size: 0, Root: translog.XEmptyRoot(), Cosign: nil},
			},
			Files: translogtest.NewLogFetcher(
				lines[:size],
				headsFilesOf(t, lines[:size]),
			),
			Hub:       hubRanges(t),
			Witnesses: witnessSet(t, "w1", "1"),
			Now:       last.XTime(),
			Parse:     parseStatusRow,
		}
		status := statusChain([][]string{{row[2], hex.EncodeToString(root[:]), "0", heads, "none"}}, "-")[0]

		_, err := witness.Step(next, [][]byte{status})
		wantCode(t, row[0], err, row[3])
	}
}

func extraWitness(set translog.Witnesses, key hybrid.PublicKey) translog.Witnesses {
	set.Keys["wx"] = []translog.KeyRange{{Key: key, From: 0, To: 0, Start: nil}}

	return set
}

//nolint:cyclop,funlen // one flat sequence of the format checks
func TestResumeEqualsReplay(t *testing.T) {
	t.Parallel()

	dirs, err := fs.ReadDir(vectors(), "witness")
	if err != nil {
		t.Fatal(err)
	}

	for _, dir := range dirs {
		base := path.Join("witness", dir.Name())
		values := kvRows(t, path.Join(base, "case.tsv"))

		if !strings.HasPrefix(dir.Name(), "pass-") {
			continue
		}

		lines := logLines(t, path.Join(base, "log"))
		size := intOf(t, values["size"])
		rows := statusRows(t, path.Join(base, "status.tsv"))
		chainBytes := statusChain(rows, values["saved status"])
		last := chainBytes[len(chainBytes)-1]
		files := evidenceFiles(t, path.Join(base, "notes"))
		next := translog.Checkpoint{
			Size:   size,
			Root:   [32]byte(hexBytes(t, values["root"])),
			Cosign: nil,
		}
		hub := hubRanges(t)
		start := ""
		before := translog.WitnessState{
			Last:     translog.Checkpoint{Size: 0, Root: translog.XEmptyRoot(), Cosign: nil},
			Newest:   0,
			Time:     0,
			Times:    nil,
			Advance:  0,
			Openings: nil,
			Open:     false,
			Floor:    0,
			Seal:     0,
			SealSize: 0,
			SealAt:   0,
			Heads:    nil,
			Status:   "",
		}

		if values["saved status"] != "-" {
			before.Status = values["saved status"]
		}

		if values["start"] != "-" {
			start = values["start"]
			saved := intOf(t, values["saved"])
			data := files[translog.Path(translog.PathEvidence, strings.TrimPrefix(start, "sha256:"))]

			parsed, parseErr := note.Parse(data)
			if parseErr != nil {
				t.Fatal(parseErr)
			}

			hub[0].Start = &translog.Start{
				Note:    start,
				Version: 1,
				Until:   intOf(t, values["until"]),
			}
			before = replayState(t, lines, saved, parsed.Size, values["opened"] == yes)
			before.Status = ""

			if values["saved status"] != "-" {
				before.Status = values["saved status"]
			}

			before.Last.Size = saved
			before.Last.Root = [32]byte(hexBytes(t, values["saved root"]))
		}

		maps.Copy(files, headsFilesOf(t, lines[:size]))

		witness := translog.Witness{
			State: before,
			Files: translogtest.NewLogFetcher(lines[:size], files),
			Hub:   hub,
			Witnesses: witnessSet(
				t,
				"w1,w2",
				values["required"],
			),
			Now:   intOf(t, values["now"]),
			Parse: parseStatusRow,
		}

		replayed, stepErr := witness.Step(next, chainBytes)
		if stepErr != nil {
			t.Fatalf("%s: %v", dir.Name(), stepErr)
		}

		maps.Copy(files, headsFilesOf(t, lines[:replayed.Seal]))

		_, hubSigner, genErr := hybrid.Generate()
		if genErr != nil {
			t.Fatal(genErr)
		}

		_, witnessSigner, genErr := hybrid.Generate()
		if genErr != nil {
			t.Fatal(genErr)
		}

		body := note.Checkpoint(size, next.Root)

		signed, signErr := note.Sign(hubSigner, body)
		if signErr != nil {
			t.Fatal(signErr)
		}

		cosigned, signErr := note.Cosignature(witnessSigner, "wx", body, witness.Now)
		if signErr != nil {
			t.Fatal(signErr)
		}

		resumer := translog.Witness{
			State: translog.WitnessState{
				Last:     translog.Checkpoint{Size: 0, Root: [32]byte{}, Cosign: nil},
				Newest:   0,
				Time:     0,
				Times:    nil,
				Advance:  0,
				Openings: nil,
				Open:     false,
				Floor:    0,
				Seal:     0,
				SealSize: 0,
				SealAt:   0,
				Heads:    nil,
				Status:   "",
			},
			Files: translogtest.NewLogFetcher(lines[:size], files),
			Hub: append(
				hubRanges(t),
				translog.KeyRange{Key: hubSigner.Public(), From: 0, To: 0, Start: nil},
			),
			Witnesses: extraWitness(
				witnessSet(t, "w1,w2", "1"),
				witnessSigner.Public(),
			),
			Now:   witness.Now,
			Parse: parseStatusRow,
		}

		resumed, resumeErr := resumer.Resume(
			note.Assemble(signed, cosigned),
			last,
			start,
		)
		if resumeErr != nil {
			t.Fatalf("%s: %v", dir.Name(), resumeErr)
		}

		replayed.Last.Cosign = resumed.Last.Cosign
		replayed.Newest = resumed.Newest

		if !reflect.DeepEqual(replayed, resumed) {
			t.Errorf("%s: replay %+v, resume %+v", dir.Name(), replayed, resumed)
		}
	}
}
