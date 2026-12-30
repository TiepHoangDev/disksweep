package clean

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"disksweep/internal/detect"
	"disksweep/internal/report"
	"disksweep/internal/scan"
	"disksweep/internal/sys"
)

// Event reports progress of the execution.
type Event struct {
	Index, Total int
	Title        string
	Sub          string // current sub-step
	Done         bool
	Outcome      string
	Err          error
}

// Drive is the free space of one drive around the execution.
type Drive struct {
	Path          string
	Before, After int64
}

// Summary is the result of an execution.
type Summary struct {
	Steps    []Event
	Drives   []Drive
	Failures int // paths that could not be deleted
	Errors   int // failed steps
}

// Executor runs items in their order.
type Executor struct {
	Env     *detect.Env
	DryRun  bool
	OnEvent func(Event)

	current Event
}

var errDryRun = errors.New("dry-run: không thực hiện")

func (x *Executor) emit(ev Event) {
	if x.OnEvent != nil {
		x.OnEvent(ev)
	}
}

func (x *Executor) sub(name string) {
	ev := x.current
	ev.Sub = name
	x.emit(ev)
}

// Run executes the items; one failure never stops the others.
func (x *Executor) Run(ctx context.Context, items []detect.Item) Summary {
	rep := x.Env.Report
	items = append([]detect.Item(nil), items...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].Order < items[j].Order })

	var s Summary
	for _, d := range x.Env.Drives {
		free, _, err := sys.FreeSpace(d)
		if err != nil {
			rep.Error("không đo được dung lượng trống", "drive", d, "error", err)
			free = -1
		}
		s.Drives = append(s.Drives, Drive{Path: d, Before: free, After: -1})
	}
	failuresBefore := rep.Failures()
	for i, it := range items {
		x.current = Event{Index: i + 1, Total: len(items), Title: it.Title}
		x.emit(x.current)
		name := it.ID
		end := rep.Step(name)
		var err error
		if cerr := ctx.Err(); cerr != nil {
			err = fmt.Errorf("người dùng huỷ: %w", cerr)
		} else {
			err = x.runSafe(ctx, it)
		}
		done := x.current
		done.Done, done.Outcome = true, report.OK
		switch {
		case errors.Is(err, errDryRun):
			done.Outcome = report.Skipped
		case err != nil:
			done.Outcome, done.Err = report.Failed, err
			s.Errors++
		}
		end(done.Outcome, err)
		s.Steps = append(s.Steps, done)
		x.emit(done)
	}
	s.Failures = rep.Failures() - failuresBefore
	for i, d := range s.Drives {
		free, _, err := sys.FreeSpace(d.Path)
		if err != nil {
			rep.Error("không đo được dung lượng trống", "drive", d.Path, "error", err)
			continue
		}
		s.Drives[i].After = free
		rep.FreeSpace(d.Path, free, true)
	}
	return s
}

func (x *Executor) runSafe(ctx context.Context, it detect.Item) (err error) {
	defer func() {
		if v := recover(); v != nil {
			x.Env.Report.Panic("thực hiện "+it.ID, v, debug.Stack())
			err = fmt.Errorf("panic: %v", v)
		}
	}()
	return x.run(ctx, it)
}

func (x *Executor) run(ctx context.Context, it detect.Item) error {
	rep := x.Env.Report
	if it.Protected != "" {
		return fmt.Errorf("từ chối, mục được bảo vệ: %s", it.Protected)
	}
	switch it.Action.Kind {
	case detect.ActDelete:
		return x.delete(ctx, it)
	case detect.ActTrash:
		return x.emptyFolders(ctx, it)
	case detect.ActTemp:
		return x.temp(ctx, it)
	case detect.ActCommand:
		c := sys.Cmd{Name: it.Action.Argv[0], Args: it.Action.Argv[1:], Dir: x.Env.Home, Timeout: time.Hour}
		return x.command(ctx, c)
	case detect.ActDocker:
		return x.docker(ctx, it)
	case detect.ActCompact:
		return x.compact(ctx, it)
	}
	rep.Error("loại hành động không biết", "kind", it.Action.Kind)
	return fmt.Errorf("loại hành động không biết: %q", it.Action.Kind)
}

// command runs a destructive command, or only logs it in dry-run.
func (x *Executor) command(ctx context.Context, c sys.Cmd) error {
	if x.DryRun {
		x.Env.Report.Info("dry-run: sẽ chạy", "cmd", c.String())
		x.Env.Report.Block("Dry-run, lệnh sẽ chạy", c.String())
		return errDryRun
	}
	return x.Env.Runner.Run(ctx, c).Error()
}

func (x *Executor) deleter(step string, failed *error) *Deleter {
	return &Deleter{Protect: x.Env.Protect, OnFail: func(path string, err error) {
		x.Env.Report.DeleteFailure(step, path, err)
		if *failed == nil {
			*failed = fmt.Errorf("%s: %w", path, err)
		}
	}}
}

func failedErr(n int, first error) error {
	if n == 0 {
		return nil
	}
	return fmt.Errorf("không xoá được %d đường dẫn, lỗi đầu tiên: %w", n, first)
}

func (x *Executor) delete(ctx context.Context, it detect.Item) error {
	if x.DryRun {
		x.Env.Report.Block("Dry-run, sẽ xoá ("+it.SizeText()+")", strings.Join(it.Paths, "\n"))
		return errDryRun
	}
	var first error
	d := x.deleter(it.ID, &first)
	n := 0
	for _, p := range it.Paths {
		x.sub(p)
		n += d.Delete(ctx, p)
	}
	return failedErr(n, first)
}

func (x *Executor) emptyFolders(ctx context.Context, it detect.Item) error {
	if x.DryRun {
		x.Env.Report.Block("Dry-run, sẽ xoá nội dung", strings.Join(it.Paths, "\n"))
		return errDryRun
	}
	var first error
	d := x.deleter(it.ID, &first)
	n := 0
	for _, dir := range it.Paths {
		if v := x.Env.Protect.Check(dir); v.Protected() {
			return fmt.Errorf("từ chối %s: %s", dir, v.Reason)
		}
		fi, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if sys.IsLink(fi.Mode()) {
			return fmt.Errorf("từ chối: %s là link", dir)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			n += d.Delete(ctx, filepath.Join(dir, e.Name()))
		}
	}
	return failedErr(n, first)
}

func (x *Executor) temp(ctx context.Context, it detect.Item) error {
	rep := x.Env.Report
	dir := it.Paths[0]
	if v := x.Env.Protect.Check(dir); v.Protected() {
		return fmt.Errorf("từ chối %s: %s", dir, v.Reason)
	}
	var stats scan.Stats
	files, dirs, err := scan.Old(ctx, dir, time.Now().Add(-detect.TempAge), x.Env.OS != "windows", &stats)
	if err != nil {
		return err
	}
	if x.DryRun {
		rep.Block("Dry-run, tệp tạm", fmt.Sprintf("sẽ xoá %d mục trong %s", len(files), dir))
		return errDryRun
	}
	var first error
	n := 0
	d := &Deleter{Protect: x.Env.Protect, OnFail: func(path string, err error) {
		if sys.IsInUse(err) {
			rep.SkippedPath(it.ID, path, err)
			return
		}
		n++
		rep.DeleteFailure(it.ID, path, err)
		if first == nil {
			first = fmt.Errorf("%s: %w", path, err)
		}
	}}
	for _, f := range files {
		// Listed without crossing links below the checked folder.
		d.remove(ctx, f.Path)
	}
	kept := 0
	for _, sub := range dirs { // only removes folders that are now empty
		if x.Env.Protect.CheckEntry(sub).Protected() {
			continue
		}
		if err := os.Remove(sub); err != nil {
			kept++
			rep.Info("giữ thư mục tạm", "path", sub, "error", err)
		}
	}
	rep.Info("dọn tệp tạm xong", "files", len(files), "failed", n, "keptDirs", kept)
	return failedErr(n, first)
}

func (x *Executor) docker(ctx context.Context, it detect.Item) error {
	a := it.Action
	if len(a.Argv) > 1 && a.Argv[0] == "volume" {
		// Record what is about to be lost; without the list nothing is removed.
		r := x.Env.Runner.Run(ctx, detect.DockerCmd(a.Distro, a.User, 2*time.Minute, "volume", "ls", "-qf", "dangling=true"))
		if r.Err != nil {
			return fmt.Errorf("không liệt kê được volume nên không xoá: %w", r.Error())
		}
		x.Env.Report.Block("Volume sẽ bị xoá ("+it.ID+")", strings.TrimSpace(r.Stdout))
	}
	return x.command(ctx, detect.DockerCmd(a.Distro, a.User, time.Hour, a.Argv...))
}
