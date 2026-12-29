package envfile_test

import (
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/envfile"
	"github.com/rattlery/core/internal/bounds"
)

const (
	vectors = "../testdata/envfile/"
	user    = "tiny"
)

func read(t *testing.T, name string) []byte {
	t.Helper()

	data, err := os.ReadFile(vectors + name) //nolint:gosec // a vector
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func TestParseJtrefryFile(t *testing.T) {
	t.Parallel()

	file, ignored, reason := envfile.Parse(read(t, "jtrefry.json"))
	want := envfile.File{
		Image: "docker.io/library/postgres:17",
		Env: map[string]string{
			"POSTGRES_USER": user, "POSTGRES_PASSWORD": user, "POSTGRES_DB": user,
			"POSTGRES_INITDB_ARGS": "--auth-host=scram-sha-256",
		},
		KeepCommand: true,
		Steps: []envfile.Step{{Key: "postStartCommand", Name: "", Argv: []string{
			"/bin/sh", "-c", "until pg_isready -h 127.0.0.1 -U tiny -d tiny; do sleep 1; done",
		}}},
	}

	if reason != "" || len(ignored) != 0 || !reflect.DeepEqual(file, want) {
		t.Errorf("got %#v, %v, %q", file, ignored, reason)
	}
}

func TestParseVectors(t *testing.T) {
	t.Parallel()

	var cases []struct {
		Name   string         `json:"name"`
		Input  string         `json:"input"`
		Image  string         `json:"image"`
		Reason envfile.Reason `json:"reason"`
	}

	err := json.Unmarshal(read(t, "cases.json"), &cases)
	if err != nil || len(cases) == 0 {
		t.Fatal(len(cases), err)
	}

	for _, one := range cases {
		file, _, reason := envfile.Parse([]byte(one.Input))
		if file.Image != one.Image || reason != one.Reason {
			t.Errorf("%s: got %q, %q", one.Name, file.Image, reason)
		}
	}
}

func TestParseUnsupportedKeys(t *testing.T) {
	t.Parallel()

	for _, key := range []string{"build", "dockerFile", "dockerComposeFile", "features"} {
		_, _, reason := envfile.Parse([]byte(`{"image":"alpine","` + key + `":{}}`))
		if reason != envfile.ReasonUnsupported {
			t.Errorf("%s: got %q", key, reason)
		}
	}
}

func TestParseIgnoredKeys(t *testing.T) {
	t.Parallel()

	keys := []string{
		"initializeCommand", "mounts", "runArgs", "privileged", "capAdd", "securityOpt",
		"workspaceMount", "workspaceFolder", "remoteUser", "containerUser", "remoteEnv", "Image",
	}
	members := map[string]any{"image": "alpine"}

	for _, key := range keys {
		members[key] = []string{"--privileged"}
	}

	data, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}

	file, ignored, reason := envfile.Parse(data)

	slices.Sort(keys)

	if reason != "" || !slices.Equal(ignored, keys) || len(file.Steps) != 0 || file.KeepCommand {
		t.Errorf("got %#v, %v, %q", file, ignored, reason)
	}
}

func TestParseCommandForms(t *testing.T) {
	t.Parallel()

	file, _, reason := envfile.Parse([]byte(`{"image":"alpine",
		"postStartCommand":"d","postCreateCommand":{"b":["c","2"],"a":"c1"},
		"updateContentCommand":["b"],"onCreateCommand":"a","overrideCommand":true}`))

	got := make([]string, 0, len(file.Steps))

	for _, step := range file.Steps {
		got = append(got, step.Key+" "+step.Name+" "+strings.Join(step.Argv, "|"))
	}

	want := []string{
		"onCreateCommand  /bin/sh|-c|a", "updateContentCommand  b",
		"postCreateCommand a /bin/sh|-c|c1", "postCreateCommand b c|2",
		"postStartCommand  /bin/sh|-c|d",
	}

	if reason != "" || !slices.Equal(got, want) || file.KeepCommand {
		t.Errorf("got %q, %q", got, reason)
	}
}

func TestParseSizeLimit(t *testing.T) {
	t.Parallel()

	short := `{"image":"alpine"}`
	full := short + strings.Repeat(" ", envfile.MaxSize-len(short))

	_, _, atLimit := envfile.Parse([]byte(full))
	_, _, over := envfile.Parse([]byte(full + " "))

	if atLimit != "" || over != envfile.ReasonUnreadable {
		t.Errorf("got %q and %q", atLimit, over)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"image":"a","containerEnv":{"a":"b"},"postCreateCommand":{"a":["b"]},}`))
	f.Add([]byte(`{/*//*/"image":"\\"`))

	f.Fuzz(func(t *testing.T, data []byte) {
		bounds.Check(t, len(data), func() {
			file, ignored, reason := envfile.Parse(data)
			if reason != "" {
				return
			}

			if !strings.Contains(file.Image, "/") || strings.HasPrefix(file.Image, "-") ||
				slices.Contains(
					ignored,
					"image",
				) || slices.Contains(slices.Collect(maps.Keys(file.Env)), "") {
				t.Errorf("%q gave %#v", data, file)
			}
		})
	})
}
