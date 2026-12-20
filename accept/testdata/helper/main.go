// Command helper is a fake rattlery-accept that the tests of package accept build.
package main

import (
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/rattlery/core/accept"
)

const okLine = "accept signed key\n"

func main() {
	if len(os.Args) > 1 {
		time.Sleep(time.Hour)

		return
	}

	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(2)
	}

	data, facts, policy, err := accept.DecodeInput(input)
	if err != nil {
		os.Exit(2)
	}

	mode, arg, _ := strings.Cut(string(data), ":")

	switch mode {
	case "flood":
		os.Stdout.WriteString(strings.Repeat("x", 300) + "\n")
	case "hang":
		time.Sleep(time.Hour)
	case "disagree":
		os.Stdout.WriteString("reject UNSIGNED\n")
	case "exit3":
		os.Exit(3)
	case "garbage":
		os.Stdout.WriteString("nonsense\n")
	case "nolf":
		os.Stdout.WriteString(strings.TrimSuffix(okLine, "\n"))
	case "env":
		if len(os.Environ()) <= 1 && (runtime.GOOS == "windows" || len(os.Environ()) == 0) {
			os.Stdout.WriteString(okLine)
		} else {
			os.Stdout.WriteString("reject HELD\n")
		}
	case "grandchild", "escape":
		leave(mode == "escape", arg)
		os.Stdout.WriteString(okLine)
	default:
		result, err := accept.Check(data, facts, policy)
		if err != nil {
			os.Exit(2)
		}

		os.Stdout.WriteString(result.String() + "\n")
	}
}

func leave(escape bool, pidFile string) {
	child := exec.Command(os.Args[0], "sleep")
	child.Stdout = os.Stdout

	if escape {
		detach(child)
	}

	if child.Start() != nil {
		os.Exit(2)
	}

	os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)), 0o600)
}
