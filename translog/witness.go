package translog

type Tombstone struct {
	Entry  string
	Reason string
	Index  int64
}

//nolint:govet // the field order is the contract
type WitnessState struct {
	Last     Checkpoint
	Newest   int64
	Time     int64
	Times    []int64
	Seal     int64
	SealSize int64
	SealAt   int64
	Advance  int64
	Heads    map[string]Head
	Status   string
	Openings []int64
	Open     bool
	Floor    int64
}

//nolint:govet // the field order is the contract
type StatusRole struct {
	Size     int64
	Root     [32]byte
	Cosigned int64
	Heads    string
	Prev     string
}

type StatusParser func(data []byte) (StatusRole, error)

type TileReader interface {
	Tile(level, index int64, width int) ([]byte, error)
	Entries(index int64, width int) ([]byte, error)
}

type Fetcher interface {
	TileReader
	File(path string) ([]byte, error)
}

//nolint:govet // the field order is the contract
type Witness struct {
	State     WitnessState
	Files     Fetcher
	Hub       []KeyRange
	Witnesses Witnesses
	Now       int64
	Parse     StatusParser
}
