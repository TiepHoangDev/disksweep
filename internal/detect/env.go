package detect

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"disksweep/internal/protect"
	"disksweep/internal/report"
	"disksweep/internal/scan"
	"disksweep/internal/sys"
)

// Env is everything detectors need to know about the machine.
type Env struct {
	OS       string
	Runner   sys.CommandRunner
	Report   *report.Report
	Protect  *protect.Protector
	Home     string
	Getenv   func(string) string
	Drives   []string
	Distros  []sys.Distro
	UserID   string
	Elevated bool
	Scanned  *Scanned // nil without a folder walk
	MFT      bool     // scan roots from the NTFS MFT (Windows, administrator)
	MFTOff   string   // why not, for the report
}

// Detector finds candidates of one kind.
type Detector struct {
	Name    string
	Timeout time.Duration
	Run     func(ctx context.Context) ([]Item, error)
}

// Detectors returns all detectors for this machine.
func (e *Env) Detectors() []Detector {
	d := e.dockerDetectors()
	d = append(d, e.recycleDetectors()...)
	d = append(d, e.tempDetector())
	d = append(d, e.cacheDetectors()...)
	if e.OS == "windows" {
		d = append(d, e.compactDetectors()...)
	} else {
		d = append(d, e.linuxDetectors()...)
	}
	return d
}

// RunDetectors runs them in parallel. A failing detector is reported, never fatal.
// onDone (may be nil) receives the items of each detector as it finishes.
func RunDetectors(ctx context.Context, rep *report.Report, dets []Detector, onDone func([]Item)) []Item {
	type res struct {
		items []Item
		err   error
	}
	var wg sync.WaitGroup
	out := make([][]Item, len(dets))
	for i, d := range dets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			dctx, cancel := context.WithTimeout(ctx, d.Timeout)
			defer cancel()
			ch := make(chan res, 1)
			go func() {
				defer func() {
					if v := recover(); v != nil {
						rep.Panic("bộ dò "+d.Name, v, debug.Stack())
						ch <- res{err: fmt.Errorf("panic: %v", v)}
					}
				}()
				items, err := d.Run(dctx)
				ch <- res{items, err}
			}()
			var r res
			select {
			case r = <-ch:
			case <-dctx.Done():
				r.err = fmt.Errorf("quá thời gian %s hoặc bị huỷ: %w", d.Timeout, dctx.Err())
			}
			out[i] = r.items
			rep.Detector(d.Name, time.Since(start), len(r.items), r.err)
			if onDone != nil {
				onDone(r.items)
			}
		}()
	}
	wg.Wait()
	var all []Item
	for _, items := range out {
		all = append(all, items...)
	}
	return all
}

// sizeOf walks path and returns its size; unreadable parts are logged.
func (e *Env) sizeOf(ctx context.Context, path string) (int64, scan.Flags, error) {
	if e.Scanned != nil {
		if size, flags, ok := e.Scanned.Size(ctx, path); ok {
			return size, flags, nil
		}
	}
	w := &scan.Walker{OnPanic: e.Report.Panic}
	n, err := w.Scan(ctx, path)
	if n == nil {
		return 0, 0, err
	}
	if s := w.Stats; s.PermDenied+s.OtherErrors > 0 {
		e.Report.Info("đo dung lượng thiếu một phần", "path", path, "permissionDenied", s.PermDenied,
			"otherErrors", s.OtherErrors, "samples", append(s.PermSamples, s.OtherSamples...))
	}
	return n.Size, n.Flags, err
}

// protectedReason returns the first protection that applies to paths.
func (e *Env) protectedReason(paths []string) string {
	for _, p := range paths {
		if v := e.Protect.Check(p); v.Protected() {
			return v.Reason
		}
	}
	return ""
}
