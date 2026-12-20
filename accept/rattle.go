package accept

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

type Checker interface {
	Check(ctx context.Context, data []byte, facts Facts, policy Policy) (Result, error)
}

var ErrChecker = errors.New("accept: checker failed")

//nolint:errname // the type name is the contract
type Mismatch struct{ Go, Other string }

func (e *Mismatch) Error() string {
	return fmt.Sprintf("accept: checkers differ: go %q other %q", e.Go, e.Other)
}

type rattle struct{ binary string }

type capped struct {
	cancel context.CancelFunc
	buf    []byte
	over   bool
}

func (c *capped) Write(chunk []byte) (int, error) {
	if len(c.buf)+len(chunk) > maxCheckOut {
		c.over = true
		c.cancel()

		return len(chunk), nil
	}

	c.buf = append(c.buf, chunk...)

	return len(chunk), nil
}

//nolint:ireturn // the contract returns the interface
func Rattle(binary string) Checker {
	return rattle{binary: binary}
}

func (r rattle) Check(
	ctx context.Context,
	data []byte,
	facts Facts,
	policy Policy,
) (Result, error) {
	input, err := EncodeInput(data, facts, policy)
	if err != nil {
		return reject(""), fmt.Errorf("%w: %w", ErrChecker, err)
	}

	ctx, cancel := context.WithTimeout(ctx, maxCheckMS*time.Millisecond)
	defer cancel()

	out := &capped{cancel: cancel, buf: nil, over: false}
	cmd := exec.CommandContext(ctx, r.binary) //nolint:gosec // the caller pins the binary
	cmd.Env = []string{}
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout = out
	cmd.WaitDelay = time.Second
	ownGroup(cmd)

	err = cmd.Run()

	switch {
	case out.over:
		return reject(""), fmt.Errorf("%w: output over %d bytes", ErrChecker, maxCheckOut)
	case err != nil:
		return reject(""), fmt.Errorf("%w: %w", ErrChecker, err)
	}

	line, found := bytes.CutSuffix(out.buf, []byte{'\n'})
	if !found || bytes.Contains(line, []byte{'\n'}) {
		return reject(""), fmt.Errorf("%w: output is not one line", ErrChecker)
	}

	result, err := ParseResult(string(line))
	if err != nil {
		return reject(""), fmt.Errorf("%w: %w", ErrChecker, err)
	}

	return result, nil
}

func Both(
	ctx context.Context,
	other Checker,
	data []byte,
	facts Facts,
	policy Policy,
) (Result, error) {
	own, err := Check(data, facts, policy)
	if err != nil {
		return reject(""), err
	}

	theirs, err := other.Check(ctx, data, facts, policy)
	if err != nil {
		if errors.Is(err, ErrChecker) {
			return reject(""), err
		}

		return reject(""), fmt.Errorf("%w: %w", ErrChecker, err)
	}

	if own.String() != theirs.String() {
		return reject(""), &Mismatch{Go: own.String(), Other: theirs.String()}
	}

	return own, nil
}
