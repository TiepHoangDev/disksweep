package report

import (
	"context"

	"disksweep/internal/sys"
)

type runner struct {
	inner sys.CommandRunner
	r     *Report
}

// Runner wraps a command runner so that every command is recorded.
func (r *Report) Runner(inner sys.CommandRunner) sys.CommandRunner { return runner{inner, r} }

func (w runner) LookPath(name string) (string, error) { return w.inner.LookPath(name) }

func (w runner) Run(ctx context.Context, c sys.Cmd) sys.Result {
	res := w.inner.Run(ctx, c)
	w.r.Command(res)
	return res
}
