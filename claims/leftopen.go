package claims

import "strings"

// LeftOpen starts the scope of a claim that a hub found left unproved in the source.
const LeftOpen = "left unproved by the source"

func MarkOpen(scope string) string { return also(LeftOpen, DropOpen(scope)) }

func DropOpen(scope string) string {
	for {
		rest, marked := strings.CutPrefix(scope, LeftOpen)
		if !marked {
			return scope
		}

		scope = strings.TrimPrefix(rest, "; ")
	}
}
