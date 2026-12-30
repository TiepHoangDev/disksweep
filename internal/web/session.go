package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"disksweep/internal/clean"
	"disksweep/internal/detect"
	"disksweep/internal/report"
	"disksweep/internal/scan"
	"disksweep/internal/sys"
)

const (
	maxRows = 500 // children of one folder sent to the page
	confirm = "XOA"
)

type root struct {
	path     string
	progress *scan.Progress
	tree     *scan.Node // set when finished
	start    time.Time
	elapsed  time.Duration
	err      string
	done     bool
}

// session is the state behind the page. mu guards every field, including the trees.
type session struct {
	ctx context.Context
	cfg Config
	wg  sync.WaitGroup

	mu       sync.Mutex
	scanID   int
	cancel   context.CancelFunc
	scanning bool
	roots    []*root
	detected []detect.Item
	items    []detect.Item // smart list, pattern folders included
	big      []detect.Item
	version  int // of items
	busy     bool
	execLog  []execEvent
	execID   int
}

func newSession(ctx context.Context, cfg Config) *session { return &session{ctx: ctx, cfg: cfg} }

func (s *session) wait() { s.wg.Wait() }

func (s *session) executing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.busy
}

// rescan starts the detectors and the walk in the background.
func (s *session) rescan() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy || s.scanning {
		return refuse(http.StatusConflict, "đang quét hoặc đang xoá, chờ xong đã")
	}
	if s.cancel != nil {
		s.cancel()
	}
	ctx, cancel := context.WithCancel(s.ctx)
	s.cancel, s.scanning = cancel, true
	s.scanID++
	id := s.scanID
	s.detected, s.items, s.big = nil, nil, nil
	s.version++
	s.roots = nil
	var paths []string
	var progress []*scan.Progress
	for _, p := range s.cfg.Opts.Roots {
		r := &root{path: p, progress: &scan.Progress{}, start: time.Now(), done: s.cfg.Opts.NoScan}
		s.roots = append(s.roots, r)
		paths = append(paths, p)
		progress = append(progress, r.progress)
	}
	s.wg.Add(1)
	go s.collect(ctx, id, paths, progress)
	return nil
}

func (s *session) collect(ctx context.Context, id int, paths []string, progress []*scan.Progress) {
	env := s.cfg.Env
	defer s.wg.Done()
	defer func() {
		if v := recover(); v != nil {
			env.Report.Panic("quét", v, debug.Stack())
		}
		s.mu.Lock()
		if s.scanID == id {
			s.scanning = false
		}
		s.mu.Unlock()
	}()
	measured := *env
	var sizes *detect.Scanned
	if !s.cfg.Opts.NoScan {
		sizes = detect.NewScanned(paths, &s.mu)
		measured.Scanned = sizes
	}
	var both sync.WaitGroup
	both.Add(1)
	go func() {
		defer both.Done()
		defer env.Report.Recover("bộ dò")
		detect.RunDetectors(ctx, env.Report, measured.Detectors(), func(items []detect.Item) {
			s.mu.Lock()
			s.detected = append(s.detected, items...)
			s.mu.Unlock()
			s.assemble(false)
		})
	}()
	if !s.cfg.Opts.NoScan {
		env.ScanRoots(ctx, paths, progress, func(i int, res detect.RootScan) {
			s.mu.Lock()
			r := s.roots[i]
			r.tree, r.elapsed, r.done = res.Tree, res.Duration, true
			if res.Err != nil {
				r.err = res.Err.Error()
			}
			s.mu.Unlock()
			sizes.Set(i, res.Tree)
			s.assemble(false)
		})
		sizes.Close()
	}
	both.Wait()
	s.assemble(true)
}

// assemble rebuilds the two lists from what has arrived so far.
func (s *session) assemble(final bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var trees []*scan.Node
	for _, r := range s.roots {
		if r.tree != nil {
			trees = append(trees, r.tree)
		}
	}
	// Detectors finish in any order; keep the list in a stable one.
	detected := append([]detect.Item(nil), s.detected...)
	sort.SliceStable(detected, func(i, j int) bool { return detected[i].ID < detected[j].ID })
	s.items, s.big = s.cfg.Env.Assemble(detected, trees, s.cfg.Opts, final)
	s.version++
}

type event struct {
	name string
	data any
}

type cursor struct {
	state           []byte
	version, execID int
	exec            int
}

type driveState struct {
	Root      string    `json:"root"`
	Total     int64     `json:"total"`
	Free      int64     `json:"free"`
	DiskError string    `json:"diskError,omitempty"`
	Files     int64     `json:"files"`
	Bytes     int64     `json:"bytes"`
	Elapsed   int64     `json:"elapsedMs"`
	Done      bool      `json:"done"`
	Scanned   bool      `json:"scanned"` // the tree can be browsed
	Error     string    `json:"error,omitempty"`
	Tops      []topSize `json:"tops,omitempty"` // partial sizes while scanning
}

type topSize struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}

type state struct {
	ScanID    int          `json:"scanId"`
	Scanning  bool         `json:"scanning"`
	Executing bool         `json:"executing"`
	DryRun    bool         `json:"dryRun"`
	NoScan    bool         `json:"noScan"`
	Elevated  bool         `json:"elevated"`
	Slow      bool         `json:"slow"` // no administrator rights: folders are walked
	Report    string       `json:"report"`
	Drives    []driveState `json:"drives"`
}

func (s *session) state() state {
	st := state{ScanID: s.scanID, Scanning: s.scanning, Executing: s.busy, DryRun: s.cfg.DryRun, NoScan: s.cfg.Opts.NoScan,
		Elevated: s.cfg.Env.Elevated, Slow: s.cfg.Elevate != nil, Report: s.cfg.Env.Report.HTMLPath()}
	for _, r := range s.roots {
		d := driveState{Root: r.path, Files: r.progress.Files.Load(), Bytes: r.progress.Bytes.Load(), Done: r.done,
			Scanned: r.tree != nil, Error: r.err}
		var err error
		if d.Free, d.Total, err = sys.FreeSpace(r.path); err != nil {
			d.DiskError = err.Error()
		}
		if r.done {
			d.Elapsed = r.elapsed.Milliseconds()
		} else {
			d.Elapsed = time.Since(r.start).Truncate(time.Second).Milliseconds()
			for _, t := range r.progress.Tops() {
				d.Tops = append(d.Tops, topSize{t.Name, t.Bytes.Load()})
			}
			sort.Slice(d.Tops, func(i, j int) bool { return d.Tops[i].Bytes > d.Tops[j].Bytes })
			d.Tops = d.Tops[:min(len(d.Tops), 100)]
		}
		st.Drives = append(st.Drives, d)
	}
	return st
}

// changes returns what the page has not seen yet.
func (s *session) changes(c *cursor) []event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []event
	st := s.state()
	b, err := json.Marshal(st)
	if err != nil {
		s.cfg.Env.Report.Error("mã hoá trạng thái", "error", err)
	} else if !bytes.Equal(b, c.state) {
		c.state = b
		out = append(out, event{"state", st})
	}
	if c.version != s.version {
		c.version = s.version
		out = append(out, event{"items", map[string]any{"smart": notNil(s.items), "big": notNil(s.big)}})
	}
	if c.execID != s.execID {
		c.execID, c.exec = s.execID, 0
	}
	for ; c.exec < len(s.execLog); c.exec++ {
		out = append(out, event{"exec", s.execLog[c.exec]})
	}
	return out
}

func notNil(items []detect.Item) []detect.Item {
	if items == nil {
		return []detect.Item{}
	}
	return items
}

type row struct {
	Type      string  `json:"type"` // dir, file, other
	ID        string  `json:"id,omitempty"`
	Name      string  `json:"name"`
	Path      string  `json:"path,omitempty"`
	Size      int64   `json:"size"`
	Percent   float64 `json:"percent"` // of the parent
	Files     int64   `json:"files"`
	Modified  int64   `json:"modified,omitempty"` // unix seconds
	Safety    string  `json:"safety,omitempty"`
	Note      string  `json:"note,omitempty"`
	Protected string  `json:"protected,omitempty"`
	Expand    bool    `json:"expand"`
}

type listing struct {
	Self     row   `json:"self"`
	Children []row `json:"children"`
}

// known are the current candidates by path, for labels in the tree.
func (s *session) known() map[string]detect.Item {
	m := map[string]detect.Item{}
	for _, it := range s.items {
		for _, p := range it.Paths {
			if it.Action.Kind != detect.ActTemp {
				m[p] = it
			}
		}
	}
	return m
}

// locate finds the node of path in the finished trees.
func (s *session) locate(path string) (*scan.Node, *root) {
	for _, r := range s.roots {
		if r.tree == nil {
			continue
		}
		if n := scan.Find(r.tree, path); n != nil {
			return n, r
		}
	}
	return nil, nil
}

func (s *session) dirRow(n *scan.Node, path, name string, parent int64, known map[string]detect.Item) row {
	safety, note, protected := detect.TreeLabel(n, path, known, s.cfg.Env.Protect, time.Now())
	return row{Type: "dir", ID: "dir:" + path, Name: name, Path: path, Size: n.Size, Percent: percent(n.Size, parent), Files: n.Files,
		Modified: n.Newest.Unix(), Safety: safety.String(), Note: note, Protected: protected,
		Expand: len(n.Children) > 0 || n.Files > 0}
}

func percent(part, whole int64) float64 {
	if whole <= 0 {
		return 0
	}
	return float64(part) * 100 / float64(whole)
}

// tree lists one folder: subfolders and big files by size, the small files together.
func (s *session) tree(path string) (listing, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, _ := s.locate(path)
	if n == nil {
		return listing{}, refuse(http.StatusNotFound, "thư mục chưa quét hoặc không còn trong cây: %s", path)
	}
	path = n.Path()
	known := s.known()
	out := listing{Self: s.dirRow(n, path, path, n.Size, known), Children: []row{}}
	otherSize, otherFiles := n.Size, n.Files
	for _, c := range n.Children {
		out.Children = append(out.Children, s.dirRow(c, filepath.Join(path, c.Name), c.Name, n.Size, known))
		otherSize -= c.Size
		otherFiles -= c.Files
	}
	for _, f := range n.Big {
		full := filepath.Join(path, f.Name)
		it := detect.FileItem(full, f.Size, s.cfg.Env.Protect)
		out.Children = append(out.Children, row{Type: "file", ID: it.ID, Name: f.Name, Path: full, Size: f.Size,
			Percent: percent(f.Size, n.Size), Files: 1, Modified: f.ModTime.Unix(), Safety: it.Safety.String(), Protected: it.Protected})
		otherSize -= f.Size
		otherFiles--
	}
	sort.SliceStable(out.Children, func(i, j int) bool { return out.Children[i].Size > out.Children[j].Size })
	if extra := len(out.Children) - maxRows; extra > 0 {
		var size, files int64
		for _, r := range out.Children[maxRows:] {
			size, files = size+r.Size, files+r.Files
		}
		out.Children = append(out.Children[:maxRows], row{Type: "other", Name: fmt.Sprintf("%d mục nhỏ hơn", extra),
			Size: size, Files: files, Percent: percent(size, n.Size)})
	}
	if otherFiles > 0 {
		out.Children = append(out.Children, row{Type: "other", Name: fmt.Sprintf("%d tệp khác", otherFiles),
			Size: otherSize, Files: otherFiles, Percent: percent(otherSize, n.Size)})
	}
	return out, nil
}

func samePath(a, b string) bool {
	return a == b || (runtime.GOOS == "windows" && strings.EqualFold(a, b))
}

// lookup turns one ID sent by the page into an item. Only what the server itself
// listed or scanned is accepted, and the protection rules are checked again.
func (s *session) lookup(id string) (detect.Item, error) {
	p := s.cfg.Env.Protect
	var it detect.Item
	found := false
	for _, list := range [][]detect.Item{s.items, s.big} {
		for _, x := range list {
			if x.ID == id {
				it, found = x, true
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		if path, ok := strings.CutPrefix(id, "dir:"); ok {
			if n, _ := s.locate(path); n != nil && samePath(n.Path(), path) {
				var claimed []string
				for c := range s.known() {
					claimed = append(claimed, c)
				}
				it, found = detect.FolderItem(n, p, claimed, time.Now()), true
			}
		} else if path, ok := strings.CutPrefix(id, "file:"); ok {
			if n, _ := s.locate(filepath.Dir(path)); n != nil {
				for _, f := range n.Big {
					if full := filepath.Join(n.Path(), f.Name); samePath(full, path) {
						it, found = detect.FileItem(full, f.Size, p), true
					}
				}
			}
		}
	}
	if !found {
		return it, fmt.Errorf("%s: không có trong danh sách hoặc cây đã quét", id)
	}
	if it.Protected != "" {
		return it, fmt.Errorf("%s: được bảo vệ, không xoá (%s)", id, it.Protected)
	}
	if it.Action.Kind == detect.ActDelete || it.Action.Kind == detect.ActTrash {
		for _, path := range it.Paths {
			if v := p.Check(path); v.Protected() {
				return it, fmt.Errorf("%s: được bảo vệ, không xoá (%s)", id, v.Reason)
			}
		}
	}
	return it, nil
}

// resolve turns the ticked IDs into items; one bad ID refuses them all. Ticked
// folders and files inside another ticked folder are dropped.
func (s *session) resolve(ids []string) ([]detect.Item, error) {
	if len(ids) == 0 {
		return nil, refuse(http.StatusBadRequest, "chưa chọn mục nào")
	}
	var items []detect.Item
	var errs []error
	var dirs []string
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		it, err := s.lookup(id)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		items = append(items, it)
		if strings.HasPrefix(id, "dir:") {
			dirs = append(dirs, it.Paths...)
		}
	}
	if len(errs) > 0 {
		return nil, refuse(http.StatusForbidden, "từ chối, không xoá gì: %w", errors.Join(errs...))
	}
	out := items[:0]
	for _, it := range items {
		covered := false
		if path, ok := treePath(it.ID); ok {
			for _, d := range dirs {
				if !samePath(d, path) && detect.Within(path, []string{d}) {
					covered = true
				}
			}
		}
		if !covered {
			out = append(out, it)
		}
	}
	return out, nil
}

func treePath(id string) (string, bool) {
	if p, ok := strings.CutPrefix(id, "dir:"); ok {
		return p, true
	}
	return strings.CutPrefix(id, "file:")
}

type preview struct {
	Items       []detect.Item `json:"items"`
	Total       int64         `json:"total"`
	NeedConfirm bool          `json:"needConfirm"`
	Confirm     string        `json:"confirm"`
}

func summarize(items []detect.Item) preview {
	p := preview{Items: items, Confirm: confirm}
	for _, it := range items {
		p.Total += it.Size
		if it.Safety == detect.DataLoss || it.Safety == detect.Disrupt {
			p.NeedConfirm = true
		}
	}
	return p
}

func (s *session) preview(ids []string) (preview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	items, err := s.resolve(ids)
	if err != nil {
		return preview{}, err
	}
	return summarize(items), nil
}

type execRequest struct {
	IDs     []string `json:"ids"`
	Confirm string   `json:"confirm"`
	DryRun  bool     `json:"dryRun"`
}

type driveResult struct {
	Path   string `json:"path"`
	Before int64  `json:"before"`
	After  int64  `json:"after"`
}

type execEvent struct {
	Type    string              `json:"type"` // start, step, done
	Index   int                 `json:"index,omitempty"`
	Total   int                 `json:"total,omitempty"`
	Title   string              `json:"title,omitempty"`
	Sub     string              `json:"sub,omitempty"`
	Outcome string              `json:"outcome,omitempty"` // running, ok, error, skipped
	Error   string              `json:"error,omitempty"`
	DryRun  bool                `json:"dryRun,omitempty"`
	Drives  []driveResult       `json:"drives,omitempty"`
	Failed  []report.FailedPath `json:"failed,omitempty"`
	Count   int                 `json:"failedCount,omitempty"`
	Errors  int                 `json:"errors,omitempty"`
	Report  string              `json:"report,omitempty"`
	HTML    string              `json:"reportHtml,omitempty"`
}

// execute validates the request and runs it in the background.
func (s *session) execute(q execRequest) (preview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy {
		return preview{}, refuse(http.StatusConflict, "đang có một lượt xoá chạy")
	}
	items, err := s.resolve(q.IDs)
	if err != nil {
		return preview{}, err
	}
	p := summarize(items)
	if p.NeedConfirm && q.Confirm != confirm {
		return preview{}, refuse(http.StatusBadRequest, "có mục mất dữ liệu hoặc gián đoạn, phải gõ %s", confirm)
	}
	dry := q.DryRun || s.cfg.DryRun
	s.busy = true
	s.execID++
	s.execLog = []execEvent{{Type: "start", Total: len(items), DryRun: dry}}
	s.wg.Add(1)
	go s.run(items, dry)
	return p, nil
}

func (s *session) log(e execEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.execLog = append(s.execLog, e)
}

func (s *session) run(items []detect.Item, dry bool) {
	env := s.cfg.Env
	defer s.wg.Done()
	done := execEvent{Type: "done", DryRun: dry, Report: env.Report.Path(), HTML: env.Report.HTMLPath()}
	defer func() {
		if v := recover(); v != nil {
			env.Report.Panic("thực hiện", v, debug.Stack())
			done.Errors++
			done.Error = fmt.Sprintf("panic: %v", v)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.busy = false
		s.execLog = append(s.execLog, done)
	}()
	before := env.Report.Failures()
	x := &clean.Executor{Env: env, DryRun: dry, OnEvent: func(e clean.Event) {
		ev := execEvent{Type: "step", Index: e.Index, Total: e.Total, Title: e.Title, Sub: e.Sub, Outcome: "running"}
		if e.Done {
			ev.Outcome = e.Outcome
		}
		if e.Err != nil {
			ev.Error = e.Err.Error()
		}
		s.log(ev)
	}}
	sum := x.Run(s.ctx, items)
	for _, d := range sum.Drives {
		done.Drives = append(done.Drives, driveResult{d.Path, d.Before, d.After})
	}
	failed := env.Report.FailuresSince(before)
	done.Count, done.Errors = len(failed), sum.Errors
	done.Failed = failed[:min(len(failed), 200)]
	if !dry {
		s.forget(items, sum)
	}
}

// forget drops what was cleaned from the lists and measures touched folders again.
func (s *session) forget(items []detect.Item, sum clean.Summary) {
	okTitle := map[string]bool{}
	for _, st := range sum.Steps {
		if st.Outcome == report.OK {
			okTitle[st.Title] = true
		}
	}
	gone := map[string]bool{}
	var paths []string
	for _, it := range items {
		if okTitle[it.Title] {
			gone[it.ID] = true
		}
		if it.Action.Kind != detect.ActDocker && it.Action.Kind != detect.ActCompact {
			paths = append(paths, it.Paths...)
		}
	}
	for _, p := range paths {
		s.refresh(p)
	}
	s.mu.Lock()
	kept := s.detected[:0]
	for _, it := range s.detected {
		if !gone[it.ID] {
			kept = append(kept, it)
		}
	}
	s.detected = kept
	s.mu.Unlock()
	s.assemble(false)
}

// refresh rescans one deleted or emptied path and fixes the sizes above it.
func (s *session) refresh(path string) {
	rep := s.cfg.Env.Report
	var fresh *scan.Node
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		rep.Warn("không đọc được sau khi xoá, giữ số cũ", "path", path, "error", err)
		return
	case fi.IsDir():
		w := &scan.Walker{OnPanic: rep.Panic}
		if fresh, err = w.Scan(s.ctx, path); err != nil {
			rep.Warn("không quét lại được sau khi xoá", "path", path, "error", err)
			return
		}
	default:
		return // a file that is still there
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	parent, _ := s.locate(filepath.Dir(path))
	if parent == nil {
		return
	}
	name := filepath.Base(path)
	var size, files int64
	found := false
	for i, c := range parent.Children {
		if !samePath(c.Name, name) {
			continue
		}
		found = true
		size, files = c.Size, c.Files
		if fresh == nil {
			parent.Children = append(parent.Children[:i], parent.Children[i+1:]...)
		} else {
			size, files = size-fresh.Size, files-fresh.Files
			fresh.Name, fresh.Parent = c.Name, parent
			parent.Children[i] = fresh
		}
		break
	}
	for i, f := range parent.Big {
		if !found && fresh == nil && samePath(f.Name, name) {
			found, size, files = true, f.Size, 1
			parent.Big = append(parent.Big[:i], parent.Big[i+1:]...)
			break
		}
	}
	if !found {
		return
	}
	for n := parent; n != nil; n = n.Parent {
		n.Size -= size
		n.Files -= files
	}
}
