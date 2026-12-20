// Command helper is a fake rattlery-accept that the tests of package accept build.
package main

import (
	"io"
	"os"
	"strings"
	"time"

	"github.com/rattlery/core/accept"
)

func main() {
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(2)
	}

	data, facts, policy, err := accept.DecodeInput(input)
	if err != nil {
		os.Exit(2)
	}

	switch string(data) {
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
	default:
		result, err := accept.Check(data, facts, policy)
		if err != nil {
			os.Exit(2)
		}

		os.Stdout.WriteString(result.String() + "\n")
	}
}
