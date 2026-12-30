package detect

import (
	"context"
	"errors"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"disksweep/internal/mft"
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
		now := time.Now()
		for _, it := range Patterns(trees, claimed, e.Protect, now) {
			smart = append(smart, it)
			claimed = append(claimed, it.Paths...)
		}
		big = BigItems(trees, o.MinSize, o.Top, claimed, e.Protect, now)
	}()
	SortBySize(smart)
	return smart, big
}

// RootScan is the result of scanning one root.
type RootScan struct {
	Root     string
	Tree     *scan.Node
	Duration time.Duration
	Err      error
	Scanner  string // "mft" or "walker"
	Why      string // why the fast scanner was not used
}

// Scanner names.
const (
	ScannerMFT    = "mft"
	ScannerWalker = "walker"
)

// ScanRoots scans all roots at once, from the MFT where e.MFT allows it and by
// walking the folders otherwise. progress (nil, or one per root) is updated
// live; onDone (may be nil) is called as each root finishes.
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
			r := RootScan{Root: root, Scanner: ScannerWalker, Why: e.MFTOff}
			if e.MFT {
				res, err := e.scanMFT(ctx, root, progress[i])
				if err == nil {
					r.Tree, r.Scanner = res.Tree, ScannerMFT
					stats.SkippedLinks.Add(int64(res.Links))
				} else {
					r.Why = err.Error()
					e.Report.Warn("không quét được bằng MFT, chuyển sang duyệt thư mục", "root", root, "error", err)
					progress[i].Files.Store(0)
					progress[i].Bytes.Store(0)
				}
			}
			if r.Tree == nil {
				r.Tree, r.Err = w.ScanWith(ctx, root, progress[i])
			}
			r.Duration = time.Since(began)
			out[i] = r
			if r.Err != nil {
				e.Report.Error("quét lỗi", "root", root, "error", r.Err)
			}
			if onDone != nil {
				onDone(i, r)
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
		info.Roots = append(info.Roots, report.RootInfo{Root: r.Root, Duration: r.Duration, Files: files, Bytes: bytes,
			Scanner: r.Scanner, Why: r.Why})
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

// scanMFT reads one root from the MFT and records what the table holds beyond the tree.
func (e *Env) scanMFT(ctx context.Context, root string, p *scan.Progress) (*mft.Result, error) {
	done := e.Report.Step("đọc MFT " + root)
	res, err := mft.ScanVolume(ctx, root, mft.Options{Progress: p, OnPanic: e.Report.Panic})
	if err != nil {
		done(report.Failed, err)
		return nil, err
	}
	done(report.OK, nil)
	e.Report.Info("mft", "root", root, "records", res.Records, "read", res.Read.String(), "total", res.Total.String(),
		"corrupt", res.Corrupt, "links", res.Links, "orphans", res.Orphans, "orphanBytes", res.OrphanBytes,
		"metaBytes", res.MetaBytes, "hardlinkNames", res.HardlinkFiles, "hardlinkBytes", res.HardlinkBytes)
	if res.Corrupt > 0 {
		e.Report.Warn("bỏ qua bản ghi MFT không đọc được", "root", root, "count", res.Corrupt,
			"samples", strings.Join(res.CorruptSamples, "; "))
	}
	if res.Orphans > 0 {
		e.Report.Info("tệp/thư mục không xác định được thư mục cha", "root", root, "count", res.Orphans, "bytes", res.OrphanBytes)
	}
	return res, nil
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
