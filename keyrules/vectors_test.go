package keyrules_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/keyrules"
)

type listVector struct {
	SeedHex   string  `json:"seedHex"`
	PublicKey string  `json:"publicKey"`
	Owner     string  `json:"owner"`
	File      string  `json:"file"`
	Entries   []int64 `json:"entries"`
	Size      int64   `json:"size"`
}

type messageVector struct {
	Action  string `json:"action"`
	Owner   string `json:"owner"`
	KeyID   string `json:"keyId"`
	Message string `json:"message"`
	Since   int64  `json:"since"`
	Signed  int64  `json:"signed"`
}

func read(t *testing.T, name string, into any) {
	t.Helper()

	path := filepath.Join("..", "testdata", "keyrules", filepath.Base(name))

	raw, err := os.ReadFile(path) //nolint:gosec // a vector file of this module
	if err != nil {
		t.Fatal(err)
	}

	err = json.Unmarshal(raw, into)
	if err != nil {
		t.Fatal(err)
	}
}

func TestMessageVectors(t *testing.T) {
	t.Parallel()

	var rows []messageVector

	read(t, "message.json", &rows)

	if len(rows) == 0 {
		t.Fatal("no vectors")
	}

	for _, row := range rows {
		got := keyrules.Message(row.Action, row.Owner, row.KeyID, row.Signed)
		if row.Action == "compromised" {
			got = keyrules.CompromisedMessage(row.Owner, row.KeyID, row.Since, row.Signed)
		}

		if string(got) != row.Message {
			t.Errorf("%s: %q", row.Action, got)
		}
	}
}

//nolint:ireturn // the hybrid package gives the interface
func listSigner(t *testing.T, vec *listVector) hybrid.Signer {
	t.Helper()

	seed, err := hex.DecodeString(vec.SeedHex)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := hybrid.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}

	return signer
}

func TestListVector(t *testing.T) {
	t.Parallel()

	var vec listVector

	read(t, "list.json", &vec)

	hub := listSigner(t, &vec).Public()

	text, err := hub.MarshalText()
	if err != nil || string(text) != vec.PublicKey {
		t.Fatalf("public key: %v", err)
	}

	list, err := keyrules.OpenList([]byte(vec.File), hub, vec.Owner)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(list.Entries, vec.Entries) || list.Size != vec.Size {
		t.Errorf("%+v", list)
	}

	for name, file := range map[string]string{
		"a changed line":  strings.Replace(vec.File, "415", "416", 1),
		"no signature":    vec.File[:strings.IndexByte(vec.File, '\n')],
		"an empty file":   "",
		"not a signature": "{}\n{}\n",
	} {
		_, err = keyrules.OpenList([]byte(file), hub, vec.Owner)
		if err == nil {
			t.Errorf("opened %s", name)
		}
	}

	_, err = keyrules.OpenList([]byte(vec.File), hub, "github.com/other")
	if err == nil {
		t.Error("opened the list of another owner")
	}
}

func TestListNumbers(t *testing.T) {
	t.Parallel()

	var vec listVector

	read(t, "list.json", &vec)

	signer := listSigner(t, &vec)

	for _, entries := range [][]int64{nil, {-1}, {4, 4}, {5, 4}} {
		_, err := keyrules.SealList(signer, vec.Owner, entries, 10)
		if err == nil {
			t.Errorf("sealed %v", entries)
		}
	}

	list := keyrules.List{Entries: vec.Entries, Format: 1, Owner: vec.Owner, Size: vec.Size}

	if !list.Below(913) || list.Below(912) {
		t.Error("below the checkpoint")
	}

	if !list.Holds([]int64{412, 912}) || !list.Holds(nil) || list.Holds([]int64{412, 413}) {
		t.Error("saved numbers")
	}
}
