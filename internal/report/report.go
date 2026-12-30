// Package report records every run so that the file can be sent to an AI for debugging.
package report

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"disksweep/internal/sys"
)

// Meta is the run information shown in the summary.
type Meta struct {
	Version, Commit string
	Args, Roots     []string
}

// Outcome of a step.
const (
	OK      = "ok"
	Failed  = "error"
	Skipped = "skipped"
)

type step struct {
	name, outcome, err string
	start              time.Time
	dur                time.Duration
}

// Detector is the result of one detector.
type detector struct {
	name, err string
	dur       time.Duration
	items     int
}

type failure struct{ step, path, err string }

type space struct{ before, after int64 }

// ScanInfo summarises the folder walk.
type ScanInfo struct {
	Duration     time.Duration
	Files        int64
	Bytes        int64
	PermDenied   int
	PermSamples  []string
	OtherErrors  int
	OtherSamples []string
	Links        int64
	Mounts       int64
	Roots        []RootInfo
}

// RootInfo is the walk of one root.
type RootInfo struct {
	Root     string
	Duration time.Duration
	Files    int64
	Bytes    int64
	Scanner  string // "mft" or "walker"
	Why      string // why the MFT was not used
}

// Report is safe for concurrent use.
type Report struct {
	mu        sync.Mutex
	meta      Meta
	start     time.Time
	mdPath    string
	crashPath string
	jsonl     *os.File
	log       *slog.Logger
	errors    []string
	warnings  []string
	scan      *ScanInfo
	dets      []detector
	steps     []*step
	commands  []sys.Result
	failures  []failure
	skipped   []failure
	blocks    [][2]string
	drives    []string
	free      map[string]*space
}

// New creates <dir>/<timestamp>.md and .jsonl.
func New(dir string, meta Meta) (*Report, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("tạo thư mục báo cáo %s: %w", dir, err)
	}
	now := time.Now()
	base := now.Format("20060102-150405")
	var f *os.File
	var err error
	name := base
	for i := 2; ; i++ {
		f, err = os.OpenFile(filepath.Join(dir, name+".jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			break
		}
		if !os.IsExist(err) || i > 100 {
			return nil, fmt.Errorf("tạo tệp log trong %s: %w", dir, err)
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
	r := &Report{
		meta: meta, start: now, jsonl: f, mdPath: filepath.Join(dir, name+".md"),
		log:  slog.New(slog.NewJSONHandler(f, &slog.HandlerOptions{Level: slog.LevelDebug})),
		free: map[string]*space{},
	}
	// A crash that recover() cannot catch still leaves its stack on disk.
	crash, err := os.Create(filepath.Join(dir, name+".crash.txt"))
	if err != nil {
		return nil, fmt.Errorf("tạo tệp crash: %w", err)
	}
	if err := debug.SetCrashOutput(crash, debug.CrashOptions{}); err != nil {
		return nil, fmt.Errorf("đặt tệp crash: %w", err)
	}
	r.crashPath = crash.Name()
	if err := crash.Close(); err != nil { // SetCrashOutput keeps its own handle
		return nil, fmt.Errorf("đóng tệp crash: %w", err)
	}
	r.log.Info("start", "version", meta.Version, "commit", meta.Commit, "args", meta.Args, "os", runtime.GOOS, "arch", runtime.GOARCH)
	return r, r.Flush()
}

// Path of the markdown report.
func (r *Report) Path() string { return r.mdPath }

// SetRoots records the scanned roots.
func (r *Report) SetRoots(roots []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.meta.Roots = roots
}

func describe(msg string, kv []any) string {
	var b strings.Builder
	b.WriteString(msg)
	for i := 0; i+1 < len(kv); i += 2 {
		fmt.Fprintf(&b, " | %v=%v", kv[i], kv[i+1])
	}
	return b.String()
}

// Info logs an event.
func (r *Report) Info(msg string, kv ...any) { r.log.Info(msg, stringify(kv)...) }

// Warn logs a warning and lists it in the report.
func (r *Report) Warn(msg string, kv ...any) {
	r.log.Warn(msg, stringify(kv)...)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.warnings = append(r.warnings, describe(msg, kv))
}

// Error logs an error and lists it in the report.
func (r *Report) Error(msg string, kv ...any) {
	r.log.Error(msg, stringify(kv)...)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errors = append(r.errors, describe(msg, kv))
}

// stringify keeps original error texts in the JSON log.
func stringify(kv []any) []any {
	out := append([]any(nil), kv...)
	for i := range out {
		if err, ok := out[i].(error); ok {
			out[i] = err.Error()
		}
	}
	return out
}

// Errors returns the number of errors so far.
func (r *Report) Errors() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.errors)
}

// Panic records a recovered panic with its stack and writes the report at once.
func (r *Report) Panic(where string, v any, stack []byte) {
	r.Error("PANIC tại "+where, "panic", fmt.Sprint(v))
	r.Block("Stack trace: "+where, string(stack))
	if err := r.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "không ghi được báo cáo:", err)
	}
}

// Recover is deferred in goroutines: it records a panic instead of crashing.
func (r *Report) Recover(where string) {
	if v := recover(); v != nil {
		r.Panic(where, v, debug.Stack())
	}
}

// Step starts a step; call the returned function once with its outcome.
func (r *Report) Step(name string) func(outcome string, err error) {
	s := &step{name: name, start: time.Now(), outcome: "chưa xong"}
	r.mu.Lock()
	r.steps = append(r.steps, s)
	r.mu.Unlock()
	r.log.Info("step start", "step", name)
	return func(outcome string, err error) {
		r.mu.Lock()
		s.outcome, s.dur = outcome, time.Since(s.start)
		if err != nil {
			s.err = err.Error()
		}
		r.mu.Unlock()
		r.log.Info("step end", "step", name, "outcome", outcome, "duration", s.dur.String(), "error", s.err)
		if outcome == Failed {
			r.Error("bước lỗi: "+name, "error", s.err)
		}
		if err := r.Flush(); err != nil {
			fmt.Fprintln(os.Stderr, "không ghi được báo cáo:", err)
		}
	}
}

// Command records an external command.
func (r *Report) Command(res sys.Result) {
	errText := ""
	if res.Err != nil {
		errText = res.Err.Error()
	}
	r.log.Info("command", "cmd", res.Cmd, "exit", res.ExitCode, "duration", res.Duration.String(), "error", errText,
		"stdout", tail(res.Stdout, 50), "stderr", tail(res.Stderr, 50))
	r.mu.Lock()
	defer r.mu.Unlock()
	r.commands = append(r.commands, res)
}

// Detector records the result of one detector.
func (r *Report) Detector(name string, dur time.Duration, items int, err error) {
	d := detector{name: name, dur: dur, items: items}
	if err != nil {
		d.err = err.Error()
		r.Error("bộ dò lỗi: "+name, "error", err)
	}
	r.log.Info("detector", "name", name, "duration", dur.String(), "items", items, "error", d.err)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dets = append(r.dets, d)
}

// Scan records the folder walk.
func (r *Report) Scan(s ScanInfo) {
	r.log.Info("scan", "info", s, "duration", s.Duration.String())
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scan = &s
}

// DeleteFailure records one path that could not be deleted.
func (r *Report) DeleteFailure(stepName, path string, err error) {
	r.log.Error("delete failed", "step", stepName, "path", path, "error", err.Error())
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = append(r.failures, failure{stepName, path, err.Error()})
}

// SkippedPath records a file left alone because it is in use.
func (r *Report) SkippedPath(stepName, path string, err error) {
	r.log.Warn("skipped", "step", stepName, "path", path, "error", err.Error())
	r.mu.Lock()
	defer r.mu.Unlock()
	r.skipped = append(r.skipped, failure{stepName, path, err.Error()})
}

// Failures returns the number of delete failures.
func (r *Report) Failures() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.failures)
}

// FailedPath is a path that could not be deleted.
type FailedPath struct {
	Step  string `json:"step"`
	Path  string `json:"path"`
	Error string `json:"error"`
}

// FailuresSince lists delete failures recorded after the first n.
func (r *Report) FailuresSince(n int) []FailedPath {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []FailedPath{}
	for _, f := range r.failures[min(n, len(r.failures)):] {
		out = append(out, FailedPath{f.step, f.path, f.err})
	}
	return out
}

// Block attaches a free-form text (log file, volume names, stack trace).
func (r *Report) Block(title, text string) {
	r.log.Info("block", "title", title, "text", text)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blocks = append(r.blocks, [2]string{title, text})
}

// FreeSpace records free bytes of a drive before or after the run.
func (r *Report) FreeSpace(drive string, free int64, after bool) {
	r.log.Info("free space", "drive", drive, "free", free, "after", after)
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.free[drive]
	if s == nil {
		s = &space{before: -1, after: -1}
		r.free[drive] = s
		r.drives = append(r.drives, drive)
	}
	if after {
		s.after = free
	} else {
		s.before = free
	}
}

// Close writes the final report.
func (r *Report) Close() error {
	r.log.Info("end", "duration", time.Since(r.start).String(), "errors", r.Errors())
	err := r.Flush()
	r.mu.Lock()
	defer r.mu.Unlock()
	if serr := debug.SetCrashOutput(nil, debug.CrashOptions{}); serr != nil && err == nil {
		err = serr
	}
	if fi, serr := os.Stat(r.crashPath); serr == nil && fi.Size() == 0 {
		if rerr := os.Remove(r.crashPath); rerr != nil && err == nil {
			err = rerr
		}
	}
	if cerr := r.jsonl.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("đóng log: %w", cerr)
	}
	return err
}

// Flush (re)writes the markdown file.
func (r *Report) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	r.render(&b)
	if err := os.WriteFile(r.mdPath, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("ghi báo cáo %s: %w", r.mdPath, err)
	}
	return nil
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	if len(lines) > n {
		lines = append([]string{fmt.Sprintf("... (bỏ %d dòng đầu)", len(lines)-n)}, lines[len(lines)-n:]...)
	}
	return strings.Join(lines, "\n")
}

func fence(w io.Writer, text string) {
	fmt.Fprintf(w, "~~~~text\n%s\n~~~~\n", strings.ReplaceAll(text, "\r", ""))
}

func cell(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "<br>")
	return strings.ReplaceAll(s, "|", `\|`)
}

func human(n int64) string {
	if n < 0 {
		return "?"
	}
	return sys.HumanSize(n)
}

func (r *Report) render(w io.Writer) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("Gửi file này cho AI để chẩn đoán lỗi")
	p("\n# Báo cáo disksweep %s\n", r.start.Format("2006-01-02 15:04:05"))
	p("## Tổng quan")
	p("- Phiên bản: %s (commit %s), Go %s", r.meta.Version, r.meta.Commit, runtime.Version())
	p("- Hệ điều hành: %s, %s/%s", sys.OSVersion(), runtime.GOOS, runtime.GOARCH)
	p("- Quyền admin/root: %v", sys.IsElevated())
	p("- Tham số: %q", r.meta.Args)
	p("- Gốc quét: %q", r.meta.Roots)
	p("- Tổng thời gian: %s", time.Since(r.start).Round(time.Millisecond))
	p("- Số lỗi: %d, cảnh báo: %d, đường dẫn xoá lỗi: %d, bỏ qua: %d", len(r.errors), len(r.warnings), len(r.failures), len(r.skipped))
	p("- Log chi tiết (JSON): %s", filepath.Base(r.jsonl.Name()))
	p("- Nếu chương trình chết đột ngột, gửi kèm tệp %s", filepath.Base(r.crashPath))
	p("\n### Dung lượng trống\n\n| Ổ | Trước | Sau | Giải phóng |\n|---|---|---|---|")
	for _, d := range r.drives {
		s := r.free[d]
		freed := "?"
		if s.before >= 0 && s.after >= 0 {
			freed = sys.HumanSize(s.after - s.before)
		}
		p("| %s | %s | %s | %s |", d, human(s.before), human(s.after), freed)
	}
	if len(r.errors) > 0 {
		p("\n## Lỗi (nguyên văn)")
		fence(w, strings.Join(r.errors, "\n"))
	}
	if len(r.warnings) > 0 {
		p("\n## Cảnh báo")
		fence(w, strings.Join(r.warnings, "\n"))
	}
	p("\n## Quét")
	if s := r.scan; s == nil {
		p("Không quét thư mục.")
	} else {
		p("- Thời gian: %s, số tệp: %d, dung lượng: %s", s.Duration.Round(time.Millisecond), s.Files, sys.HumanSize(s.Bytes))
		for _, x := range s.Roots {
			how := x.Scanner
			if x.Why != "" {
				how += " (không dùng MFT: " + x.Why + ")"
			}
			p("  - %s: %s, %d tệp, %s, cách quét: %s", x.Root, x.Duration.Round(time.Millisecond), x.Files, sys.HumanSize(x.Bytes), how)
		}
		p("- Bỏ qua link/junction: %d, điểm mount khác: %d", s.Links, s.Mounts)
		p("- Bị từ chối quyền: %d, lỗi đọc khác: %d", s.PermDenied, s.OtherErrors)
		if len(s.PermSamples)+len(s.OtherSamples) > 0 {
			fence(w, strings.Join(append(append([]string{}, s.PermSamples...), s.OtherSamples...), "\n"))
		}
	}
	p("\n### Bộ dò\n\n| Bộ dò | Thời gian | Số mục | Lỗi |\n|---|---|---|---|")
	for _, d := range r.dets {
		p("| %s | %s | %d | %s |", d.name, d.dur.Round(time.Millisecond), d.items, cell(d.err))
	}
	p("\n## Các bước\n\n| Bước | Bắt đầu | Thời gian | Kết quả | Lỗi |\n|---|---|---|---|---|")
	for _, s := range r.steps {
		p("| %s | %s | %s | %s | %s |", cell(s.name), s.start.Format("15:04:05"), s.dur.Round(time.Millisecond), s.outcome, cell(s.err))
	}
	if len(r.failures) > 0 {
		p("\n## Không xoá được\n\n| Bước | Đường dẫn | Lỗi |\n|---|---|---|")
		for i, f := range r.failures {
			if i == 500 {
				p("\n... còn %d dòng, xem tệp .jsonl", len(r.failures)-i)
				break
			}
			p("| %s | %s | %s |", cell(f.step), cell(f.path), cell(f.err))
		}
	}
	if len(r.skipped) > 0 {
		p("\n## Bỏ qua (đang được dùng)")
		for i, f := range r.skipped {
			if i == 50 {
				p("- ... còn %d mục, xem tệp .jsonl", len(r.skipped)-i)
				break
			}
			p("- %s: %s", f.path, f.err)
		}
	}
	p("\n## Lệnh đã chạy")
	for _, c := range r.commands {
		p("\n### `%s`\nexit %d, %s", c.Cmd, c.ExitCode, c.Duration.Round(time.Millisecond))
		if c.Err != nil {
			p("lỗi: %s", c.Err)
		}
		if strings.TrimSpace(c.Stdout) != "" {
			p("stdout:")
			fence(w, tail(c.Stdout, 50))
		}
		if strings.TrimSpace(c.Stderr) != "" {
			p("stderr:")
			fence(w, tail(c.Stderr, 50))
		}
	}
	for _, blk := range r.blocks {
		p("\n## %s", blk[0])
		fence(w, blk[1])
	}
}
