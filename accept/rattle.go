package accept

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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

const waitDelay = 250 * time.Millisecond

//nolint:gochecknoglobals // the tests lower the time cap
var checkTimeout = maxCheckMS * time.Millisecond

func (c *capped) Write(chunk []byte) (int, error) {
	room := maxCheckOut - len(c.buf)
	if len(chunk) > room {
		c.buf = append(c.buf, chunk[:room]...)
		c.over = true
		c.cancel()

		return len(chunk), nil
	}

	c.buf = append(c.buf, chunk...)

	return len(chunk), nil
}

func drop(closer io.Closer) {
	err := closer.Close()
	if err != nil {
		return
	}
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

	if !filepath.IsAbs(r.binary) {
		return reject(""), fmt.Errorf("%w: the path is not absolute", ErrChecker)
	}

	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	out, err := r.run(ctx, cancel, input)
	if out != nil && out.over {
		return reject(""), fmt.Errorf("%w: output over %d bytes", ErrChecker, maxCheckOut)
	}

	if err != nil {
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

func (r rattle) run(ctx context.Context, cancel context.CancelFunc, input []byte) (*capped, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("pipe: %w", err)
	}

	out := &capped{cancel: cancel, buf: nil, over: false}
	cmd := exec.CommandContext(ctx, r.binary) //nolint:gosec // the caller pins the binary
	cmd.Env = []string{}
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout = writer
	cmd.WaitDelay = waitDelay
	ownGroup(cmd)

	err = cmd.Start()

	drop(writer)

	if err != nil {
		drop(reader)

		return nil, fmt.Errorf("start: %w", err)
	}

	copied := make(chan struct{})

	go func() {
		defer close(copied)

		_, copyErr := io.Copy(out, reader)
		if copyErr != nil {
			return
		}
	}()

	waitErr := cmd.Wait()

	endGroup(cmd)

	timer := time.AfterFunc(waitDelay, func() { drop(reader) })

	<-copied
	timer.Stop()
	drop(reader)

	if waitErr != nil {
		return out, fmt.Errorf("wait: %w", waitErr)
	}

	return out, nil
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

	if other == nil {
		return reject(""), ErrChecker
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
