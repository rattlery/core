package envrun_test

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/rattlery/core/envrun"
)

func TestRunPassesProxyToSetupOnly(t *testing.T) {
	t.Parallel()

	proxy := "http://" + url.UserPassword("me", "pw").String() + "@proxy:3128"

	for _, engine := range []string{"podman version 5.4.2", dockerVersion} {
		rig := newBench(t, answer{Match: versionMatch, Say: engine, Code: 0, Wait: 0})
		rig.config.Proxy = map[string]string{"HTTPS_PROXY": proxy}
		rig.run("")

		var given []string

		for _, made := range rig.calls() {
			line := strings.Join(made.Args, " ")
			if strings.Contains(line, proxy) {
				t.Errorf("%s: the login stands in %q", engine, line)
			}

			if made.Taken["HTTPS_PROXY"] == proxy {
				given = append(given, line)
			}
		}

		if len(given) != 1 || !strings.Contains(given[0], setupMatch) ||
			!strings.HasPrefix(given[0], execVerb) {
			t.Errorf("%s: the proxy went to %q", engine, given)
		}
	}
}

func TestRunMissingRunfilesFailsThatTestOnly(t *testing.T) {
	t.Parallel()

	rig := newBench(t)
	unbuilt := rig.config.Tests[0]
	unbuilt.Label, unbuilt.Runfiles = "//:unbuilt", unbuilt.Runfiles+"-none"
	rig.config.Tests = append(slices.Clone(rig.config.Tests), unbuilt)

	got := rig.run(envrun.ReasonTestsFailed)

	if len(got.Tests) != 2 || !got.Tests[0].Passed || got.Tests[1].Passed {
		t.Errorf("got %v", got.Tests)
	}
}

func TestRunPullFaultOnThisMachine(t *testing.T) {
	t.Parallel()

	for _, said := range []string{
		"error getting credentials: exec: docker-credential-x: executable file not found in $PATH",
		"permission denied while trying to connect to the Docker daemon socket",
	} {
		newBench(t, answer{Match: pullVerb, Say: said, Code: 1, Wait: 0}).run(envrun.ReasonOurFault)
	}
}
