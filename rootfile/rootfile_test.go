package rootfile_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/rattlery/core/hybrid"
	"github.com/rattlery/core/rootfile"
)

type keyPair struct {
	signer hybrid.Signer
	text   string
}

func newPair(t *testing.T) keyPair {
	t.Helper()

	_, signer, err := hybrid.Generate()
	if err != nil {
		t.Fatal(err)
	}

	text, err := signer.Public().MarshalText()
	if err != nil {
		t.Fatal(err)
	}

	return keyPair{signer: signer, text: string(text)}
}

func document(root, hub, release keyPair, edit func(string) string) string {
	doc := `{"format":1,"version":2,"root":{"keys":["` + root.text + `"]},"hub":{"origin":"rattlery.dev/log","keys":["` +
		hub.text + `"]},"recheck":{"keys":[]},"release":{"keys":["` + release.text +
		`"]},"witnesses":{"keys":[],"required":0},` +
		`"sources":[{"api":"https://api.example.dev","static":"https://files.example.com"}]}`
	if edit != nil {
		doc = edit(doc)
	}

	return doc
}

func sign(
	t *testing.T,
	author keyPair,
	context hybrid.Context,
	doc string,
) string {
	t.Helper()

	sig, err := hybrid.Sign(author.signer, context, []byte(doc))
	if err != nil {
		t.Fatal(err)
	}

	line, err := json.Marshal(map[string]any{
		"format": 1,
		"key":    author.signer.Public().ID(),
		"sig":    base64.StdEncoding.EncodeToString(sig),
	})
	if err != nil {
		t.Fatal(err)
	}

	return doc + "\n" + string(line) + "\n"
}

func trusted(pairs ...keyPair) []hybrid.PublicKey {
	out := make([]hybrid.PublicKey, 0, len(pairs))
	for _, pair := range pairs {
		out = append(out, pair.signer.Public())
	}

	return out
}

func retired(doc, key string, below int) string {
	return strings.Replace(doc, `"origin":`,
		`"retired":[{"key":"`+key+`","below":`+strconv.Itoa(below)+`}],"origin":`, 1)
}

// A rotation file: a signature by the new root key first, then one by the key the reader knows.
func TestARotationFileWithNewFieldsIsRead(t *testing.T) {
	t.Parallel()

	oldRoot, newRoot, hub, former := newPair(t), newPair(t), newPair(t), newPair(t)
	doc := retired(document(newRoot, hub, newRoot, nil), former.text, 5)
	doc = strings.Replace(doc, `"format":1,`, `"format":1,"added later":true,`, 1)

	_, second, _ := strings.Cut(sign(t, oldRoot, hybrid.ContextRoot, doc), "\n")

	parsed, err := rootfile.Parse(
		[]byte(sign(t, newRoot, hybrid.ContextRoot, doc)+second),
		trusted(oldRoot),
	)
	if err != nil {
		t.Fatal(err)
	}

	if len(parsed.Hub) != 1 || len(parsed.Retired) != 1 || parsed.Retired[0].Below != 5 ||
		parsed.Retired[0].Key.ID() != former.signer.Public().ID() {
		t.Fatalf("parsed: %+v", parsed)
	}
}

func TestOneKeyMayHoldTwoRoles(t *testing.T) {
	t.Parallel()

	root, hub := newPair(t), newPair(t)

	parsed, err := rootfile.Parse(
		[]byte(sign(t, root, hybrid.ContextRoot, document(root, hub, root, nil))),
		trusted(root),
	)
	if err != nil {
		t.Fatal(err)
	}

	if parsed.Version != 2 || parsed.Origin != "rattlery.dev/log" || len(parsed.Hub) != 1 ||
		len(parsed.Sources) != 1 || parsed.Sources[0].API != "https://api.example.dev" ||
		parsed.Root[0].ID() != root.signer.Public().
			ID() ||
		parsed.Release[0].ID() != root.signer.Public().ID() ||
		parsed.Witnesses.Active() {
		t.Fatalf("parsed: %+v", parsed)
	}
}

func TestParseRefusals(t *testing.T) { //nolint:funlen // a table of cases
	t.Parallel()

	root, hub, other := newPair(t), newPair(t), newPair(t)
	good := document(root, hub, root, nil)

	cases := map[string]struct {
		data string
		by   []hybrid.PublicKey
	}{
		"signed by an untrusted key":   {sign(t, other, hybrid.ContextRoot, good), trusted(root)},
		"signed under another context": {sign(t, root, hybrid.ContextRelease, good), trusted(root)},
		"document changed after signing": {
			strings.Replace(
				sign(t, root, hybrid.ContextRoot, good),
				`"version":2`,
				`"version":3`,
				1,
			),
			trusted(root),
		},
		"no signature line": {good + "\n", trusted(root)},
		"extra line":        {sign(t, root, hybrid.ContextRoot, good) + "x\n", trusted(root)},
		"a retired key with no limit": {
			sign(t, root, hybrid.ContextRoot, retired(good, other.text, 0)), trusted(root),
		},
		"a key both current and retired": {
			sign(t, root, hybrid.ContextRoot, retired(good, hub.text, 5)), trusted(root),
		},
		"format 2": {
			sign(t, root, hybrid.ContextRoot, strings.Replace(good, `"format":1`, `"format":2`, 1)),
			trusted(root),
		},
		"version 0": {
			sign(
				t,
				root,
				hybrid.ContextRoot,
				strings.Replace(good, `"version":2`, `"version":0`, 1),
			),
			trusted(root),
		},
		"no hub key": {
			sign(t, root, hybrid.ContextRoot, strings.Replace(good, hub.text, "", 1)),
			trusted(root),
		},
		"a role lists a key twice": {
			sign(t, root, hybrid.ContextRoot, document(root, hub, root, func(doc string) string {
				return strings.Replace(
					doc,
					`"release":{"keys":["`+root.text+`"`,
					`"release":{"keys":["`+root.text+`","`+root.text+`"`,
					1,
				)
			})),
			trusted(root),
		},
		"a key that is not a key": {
			sign(t, root, hybrid.ContextRoot, strings.Replace(good, hub.text, "AAAA", 1)),
			trusted(root),
		},
		"required above the witnesses": {
			sign(
				t,
				root,
				hybrid.ContextRoot,
				strings.Replace(good, `"required":0`, `"required":1`, 1),
			),
			trusted(root),
		},
		"no sources": {
			sign(
				t,
				root,
				hybrid.ContextRoot,
				strings.Replace(
					good,
					`[{"api":"https://api.example.dev","static":"https://files.example.com"}]`,
					"[]",
					1,
				),
			),
			trusted(root),
		},
		"a source over http": {
			sign(
				t,
				root,
				hybrid.ContextRoot,
				strings.Replace(good, "https://files", "http://files", 1),
			),
			trusted(root),
		},
	}

	for name, tc := range cases {
		_, err := rootfile.Parse([]byte(tc.data), tc.by)
		if !errors.Is(err, rootfile.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	_, err := rootfile.Parse([]byte(sign(t, root, hybrid.ContextRoot, good)), nil)
	if !errors.Is(err, rootfile.ErrNoTrust) {
		t.Errorf("no trusted key: %v", err)
	}
}

func TestANewRootIsSignedByTheOldKey(t *testing.T) {
	t.Parallel()

	oldRoot, newRoot, hub := newPair(t), newPair(t), newPair(t)

	_, err := rootfile.Parse(
		[]byte(sign(t, oldRoot, hybrid.ContextRoot, document(newRoot, hub, newRoot, nil))),
		trusted(oldRoot),
	)
	if err != nil {
		t.Fatal(err)
	}
}

func TestNotOlder(t *testing.T) {
	t.Parallel()

	root := rootfile.Root{Version: 2} //nolint:exhaustruct_v5 // only the named fields matter here

	if root.NotOlder(2) != nil || root.NotOlder(1) != nil ||
		!errors.Is(root.NotOlder(3), rootfile.ErrOld) {
		t.Fatal("version rule")
	}
}

type rootKeys struct {
	Keys []string `json:"keys"`
}

func TestTheShippedRootFile(t *testing.T) { //nolint:cyclop // a linear test of one file
	t.Parallel()

	data, err := os.ReadFile("../testdata/v0/root-shipped.json")
	if err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Root rootKeys `json:"root"`
	}

	line, _, _ := strings.Cut(string(data), "\n")

	err = json.Unmarshal([]byte(line), &doc)
	if err != nil {
		t.Fatal(err)
	}

	var key hybrid.PublicKey

	err = key.UnmarshalText([]byte(doc.Root.Keys[0]))
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := rootfile.Parse(data, []hybrid.PublicKey{key})
	if err != nil {
		t.Fatal(err)
	}

	if parsed.Version != 1 || parsed.Origin != "rattlery.dev/log" || len(parsed.Hub) != 1 ||
		len(parsed.Recheck) != 1 ||
		len(parsed.Root) != 1 ||
		len(parsed.Sources) != 1 ||
		parsed.Witnesses.Active() {
		t.Fatalf("shipped root: %+v", parsed)
	}
}
