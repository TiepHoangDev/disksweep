package detect

import (
	"context"
	"errors"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"disksweep/internal/report"
	"disksweep/internal/scan"
)

// Options of a collection.
type Options struct {
	Roots   []string
	MinSize int64
	Top     int
	NoScan  bool
}

// Found is everything the collection produced.
type Found struct {
	Smart, Big []Item
	Trees      []*scan.Node
	Duration   time.Duration
}

// All returns both sections.
func (f Found) All() []Item { return append(append([]Item(nil), f.Smart...), f.Big...) }

// Collect runs the detectors and the folder walk side by side.
func Collect(ctx context.Context, e *Env, o Options) Found {
	start := time.Now()
	env := *e
	if !o.NoScan {
		env.Scanned = NewScanned(o.Roots, &sync.Mutex{})
	}
	detected := make(chan []Item, 1)
	go func() {
		var items []Item
		defer func() { detected <- items }()
		defer e.Report.Recover("bộ dò")
		items = RunDetectors(ctx, e.Report, env.Detectors(), nil)
	}()

	var f Found
	if !o.NoScan {
		roots := e.ScanRoots(ctx, o.Roots, nil, func(i int, r RootScan) { env.Scanned.Set(i, r.Tree) })
		env.Scanned.Close()
		for _, r := range roots {
			if r.Tree != nil {
				f.Trees = append(f.Trees, r.Tree)
			}
		}
	}
	f.Smart, f.Big = e.Assemble(<-detected, f.Trees, o, true)
	f.Duration = time.Since(start)
	for _, it := range f.All() {
		e.Report.Info("ứng viên", "id", it.ID, "size", it.Size, "safety", it.Safety.String(), "protected", it.Protected)
	}
	return f
}

// Assemble turns detector results and scanned trees into the two lists. logDrops
// is off for the intermediate lists of the web interface.
func (e *Env) Assemble(detected []Item, trees []*scan.Node, o Options, logDrops bool) (smart, big []Item) {
	smart = tidy(detected, e, logDrops)
	var claimed []string
	for _, it := range smart {
		if it.Action.Kind != ActTemp { // temp only removes old files
			claimed = append(claimed, it.Paths...)
		}
	}
	func() {
		defer func() {
			if v := recover(); v != nil {
				e.Report.Panic("phân tích cây thư mục", v, debug.Stack())
			}
		}()
		for _, it := range Patterns(trees, claimed, e.Protect, time.Now()) {
			smart = append(smart, it)
			claimed = append(claimed, it.Paths...)
		}
		big = BigItems(trees, o.MinSize, o.Top, claimed, e.Protect)
	}()
	SortBySize(smart)
	return smart, big
}

// RootScan is the result of walking one root.
type RootScan struct {
	Root     string
	Tree     *scan.Node
	Duration time.Duration
	Err      error
}

// ScanRoots walks all roots at once over one worker pool. progress (nil, or one
// per root) is updated live; onDone (may be nil) is called as each root finishes.
func (e *Env) ScanRoots(ctx context.Context, roots []string, progress []*scan.Progress, onDone func(int, RootScan)) []RootScan {
	start := time.Now()
	done := e.Report.Step("quét thư mục")
	stats := &scan.Stats{}
	w := &scan.Walker{Stats: stats, OnPanic: e.Report.Panic}
	if progress == nil {
		for range roots {
			progress = append(progress, &scan.Progress{})
		}
	}
	out := make([]RootScan, len(roots))
	var wg sync.WaitGroup
	for i, root := range roots {
		out[i] = RootScan{Root: root, Err: errors.New("quét bị dừng do lỗi nghiêm trọng")}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer e.Report.Recover("quét " + root)
			began := time.Now()
			n, err := w.ScanWith(ctx, root, progress[i])
			out[i] = RootScan{Root: root, Tree: n, Duration: time.Since(began), Err: err}
			if err != nil {
				e.Report.Error("quét lỗi", "root", root, "error", err)
			}
			if onDone != nil {
				onDone(i, out[i])
			}
		}()
	}
	wg.Wait()
	info := report.ScanInfo{
		Duration: time.Since(start), PermDenied: stats.PermDenied, PermSamples: stats.PermSamples,
		OtherErrors: stats.OtherErrors, OtherSamples: stats.OtherSamples,
		Links: stats.SkippedLinks.Load(), Mounts: stats.SkippedMounts.Load(),
	}
	var firstErr error
	for i, r := range out {
		files, bytes := progress[i].Files.Load(), progress[i].Bytes.Load()
		info.Files += files
		info.Bytes += bytes
		info.Roots = append(info.Roots, report.RootInfo{Root: r.Root, Duration: r.Duration, Files: files, Bytes: bytes})
		if firstErr == nil {
			firstErr = r.Err
		}
	}
	e.Report.Scan(info)
	if firstErr != nil {
		done(report.Failed, firstErr)
	} else {
		done(report.OK, nil)
	}
	return out
}

// tidy drops docker items of a daemon seen twice (Docker Desktop seen from
// Windows and from WSL) and compactions not worth a restart.
func tidy(items []Item, e *Env, logDrops bool) []Item {
	seen := map[string]bool{}
	docker := map[string]int64{} // reclaimable per distro
	var out []Item
	for _, it := range items {
		if it.daemon != "" {
			kind, _, _ := strings.Cut(it.ID, "@")
			key := it.daemon + "/" + kind
			if seen[key] {
				if logDrops {
					e.Report.Info("bỏ mục trùng cùng docker daemon", "id", it.ID)
				}
				continue
			}
			seen[key] = true
		}
		if it.Action.Kind == ActDocker {
			docker[it.Action.Distro] += it.Size
		}
		out = append(out, it)
	}
	kept := out[:0]
	for _, it := range out {
		// Space pruned by docker in the same distro becomes compactable too.
		if it.Action.Kind == ActCompact && it.Size+docker[it.Action.Distro] < CompactThreshold {
			if logDrops {
				e.Report.Info("ổ ảo còn quá ít để nén", "id", it.ID, "size", it.Size)
			}
			continue
		}
		kept = append(kept, it)
	}
	return kept
}
