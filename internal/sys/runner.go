// Package sys holds OS specifics and the command runner.
package sys

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode/utf16"
)

// Cmd describes one external command.
type Cmd struct {
	Name    string
	Args    []string
	Dir     string
	Timeout time.Duration
}

func (c Cmd) String() string {
	parts := []string{c.Name}
	for _, a := range c.Args {
		if a == "" || strings.ContainsAny(a, " \t\"'{}|&;<>") {
			a = fmt.Sprintf("%q", a)
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

// Result is the outcome of a command. Err is nil only when it exited with code 0.
type Result struct {
	Cmd      string
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
	Start    time.Time
	Duration time.Duration
}

// Error returns the command failure with the original output, or nil.
func (r Result) Error() error {
	if r.Err == nil {
		return nil
	}
	msg := strings.TrimSpace(r.Stderr)
	if msg == "" {
		msg = strings.TrimSpace(r.Stdout)
	}
	if len(msg) > 2000 {
		msg = "..." + msg[len(msg)-2000:]
	}
	return fmt.Errorf("lệnh `%s` lỗi (exit %d): %w: %s", r.Cmd, r.ExitCode, r.Err, msg)
}

// CommandRunner is injected into detectors and the executor so they can be tested.
type CommandRunner interface {
	Run(ctx context.Context, c Cmd) Result
	LookPath(name string) (string, error)
}

// ExecRunner runs real processes.
type ExecRunner struct{}

func (ExecRunner) LookPath(name string) (string, error) { return exec.LookPath(name) }

func (ExecRunner) Run(ctx context.Context, c Cmd) Result {
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	cmd.Dir = c.Dir
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	cmd.WaitDelay = 10 * time.Second
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	r := Result{Cmd: c.String(), Start: time.Now()}
	err := cmd.Run()
	r.Duration = time.Since(r.Start)
	r.Stdout, r.Stderr = DecodeText(out.Bytes()), DecodeText(errb.Bytes())
	if err != nil {
		r.ExitCode = -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			r.ExitCode = ee.ExitCode()
		}
		if ctx.Err() != nil {
			err = fmt.Errorf("%w (%v)", ctx.Err(), err)
		}
		r.Err = err
	}
	return r
}

// DecodeText turns command/log output into UTF-8: UTF-16 with BOM is decoded,
// otherwise NUL bytes are removed (wsl.exe writes UTF-16-ish text).
func DecodeText(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = b[2:]
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
		return string(utf16.Decode(u))
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	return string(bytes.ReplaceAll(b, []byte{0}, nil))
}
