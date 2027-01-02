// Package cargolist builds and checks the list of packages that cargo rattle reads.
package cargolist

// TableVersion goes up when a row changes, so that held packages are judged again.
const TableVersion = 2

type Row string

const (
	RowNeedsPackage Row = "needs-package"
	RowSetting      Row = "setting"
	RowForeignCode  Row = "foreign-code"
	RowBuildFile    Row = "build-file"
	RowLayout       Row = "layout"
	RowDataFile     Row = "data-file"
	RowName         Row = "version-or-name"
	RowSize         Row = "size"
	RowFileName     Row = "file-name"
	RowLibrary      Row = "library-or-licence"
	RowTakenName    Row = "taken-name"
	RowQuarantined  Row = "quarantined"
)

type Rule struct {
	Row  Row
	Text string
	Held bool
}

func Rules() []Rule {
	return []Rule{
		{Row: RowNeedsPackage, Held: true, Text: "It needs another package."},
		{
			Row:  RowSetting,
			Held: true,
			Text: "It uses a build setting that Rattle.json does not have.",
		},
		{
			Row:  RowForeignCode,
			Held: true,
			Text: "It uses C or Rust code from outside, its own build rules or macros.",
		},
		{Row: RowBuildFile, Held: true, Text: "Its build file cannot be read in full."},
		{
			Row:  RowLayout,
			Held: true,
			Text: "Two libraries share a folder, or its sources are not at src/lib.",
		},
		{Row: RowDataFile, Held: true, Text: "It reads a file that cargo rattle leaves out."},
		{
			Row:  RowName,
			Held: true,
			Text: "Its version is not three numbers, or it has no legal short name.",
		},
		{
			Row:  RowSize,
			Held: true,
			Text: "It is too large: a zip over 32 MiB, a line over 4 KiB, a file over 1 MiB or build files over 256 KiB.",
		},
		{
			Row:  RowFileName,
			Held: true,
			Text: "It has a file name that the list's archive check refuses.",
		},
		{Row: RowLibrary, Held: true, Text: "It has no library, or no licence in SPDX form."},
		{
			Row:  RowTakenName,
			Held: true,
			Text: "Its short name belongs to another package, or looks like one that does.",
		},
		{Row: RowQuarantined, Held: true, Text: "It is quarantined."},
	}
}

type HoldError struct {
	Detail string
	Rule   Rule
}

func (h *HoldError) Error() string {
	return "held: " + h.Rule.Text + " " + h.Detail
}

func hold(row Row, detail string) *HoldError {
	for _, rule := range Rules() {
		if rule.Row == row {
			return &HoldError{Rule: rule, Detail: detail}
		}
	}

	return &HoldError{Rule: Rule{Row: row, Held: true, Text: string(row)}, Detail: detail}
}
