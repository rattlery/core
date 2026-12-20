//go:build !unix

package accept

import "os/exec"

func ownGroup(*exec.Cmd) {}
