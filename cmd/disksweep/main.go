// Command disksweep finds disk space to free and deletes what the user ticks.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"

	"disksweep/internal/clean"
	"disksweep/internal/detect"
	"disksweep/internal/protect"
	"disksweep/internal/report"
	"disksweep/internal/sys"
	"disksweep/internal/web"
)

// Set by build.sh through -ldflags.
var (
	version = "dev"
	commit  = "unknown"
)

type idList []string

func (l *idList) String() string     { return strings.Join(*l, ",") }
func (l *idList) Set(v string) error { *l = append(*l, clean.SplitIDs(v)...); return nil }

// size is a byte count flag such as 500MB or 2GB.
type size int64

func (s *size) String() string { return sys.HumanSize(int64(*s)) }
func (s *size) Set(v string) error {
	t := strings.TrimSuffix(strings.ToUpper(strings.TrimSpace(v)), "B")
	mul := int64(1)
	if n := len(t); n > 0 {
		if k := strings.IndexByte("KMGT", t[n-1]); k >= 0 {
			mul, t = 1<<(10*(k+1)), t[:n-1]
		}
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil || f < 0 {
		return fmt.Errorf("kích thước không hợp lệ %q (ví dụ 500MB, 2GB)", v)
	}
	*s = size(f * float64(mul))
	return nil
}

type options struct {
	dryRun, noScan, list, json, yes, noOpen bool
	elevate, noElevate, noMFT, child        bool
	portFile, outFile, compare              string
	addr                                    string
	top                                     int
	minSize                                 size
	reportDir                               string
	ids                                     idList
	paths                                   []string
}

func parse(args []string, errOut io.Writer) (options, error) {
	o := options{minSize: 500 << 20}
	fs := flag.NewFlagSet("disksweep", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.BoolVar(&o.dryRun, "dry-run", false, "làm mọi thứ trừ xoá/chạy lệnh phá huỷ")
	fs.IntVar(&o.top, "top", 30, "số thư mục lớn nhất hiển thị")
	fs.Var(&o.minSize, "min-size", "kích thước tối thiểu của thư mục lớn (mặc định 500MB)")
	fs.BoolVar(&o.noScan, "no-scan", false, "chỉ dọn thông minh, không quét thư mục")
	fs.StringVar(&o.reportDir, "report-dir", "", "thư mục báo cáo (mặc định cạnh tệp chạy)")
	fs.BoolVar(&o.list, "list", false, "in danh sách rồi thoát")
	fs.BoolVar(&o.json, "json", false, "cùng --list: in JSON")
	fs.Var(&o.ids, "select", "ID các mục cần dọn, cách nhau bằng dấu phẩy")
	fs.BoolVar(&o.yes, "yes", false, "cùng --select: xác nhận xoá, không hỏi")
	fs.StringVar(&o.addr, "addr", "127.0.0.1:0", "địa chỉ giao diện web (chỉ loopback; cổng 0: tự chọn)")
	fs.BoolVar(&o.noOpen, "no-open", false, "không tự mở trình duyệt, chỉ in địa chỉ")
	fs.BoolVar(&o.noElevate, "no-elevate", false, "Windows: không xin quyền admin (quét chậm hơn)")
	fs.BoolVar(&o.elevate, "elevate", false, "Windows: cùng --list/--select, xin quyền admin để quét nhanh")
	// Internal and diagnostic flags, left out of the help.
	fs.BoolVar(&o.noMFT, "no-mft", false, "")
	fs.BoolVar(&o.child, "elevated-child", false, "")
	fs.StringVar(&o.portFile, "port-file", "", "")
	fs.StringVar(&o.outFile, "out-file", "", "")
	fs.StringVar(&o.compare, "compare-scanners", "", "")
	fs.Usage = func() {
		fmt.Fprintln(errOut, "Cách dùng: disksweep [đường dẫn...] [tuỳ chọn]")
		fs.VisitAll(func(f *flag.Flag) {
			if f.Usage != "" {
				fmt.Fprintf(errOut, "  --%s\n      %s\n", f.Name, f.Usage)
			}
		})
	}
	// Flags may come before and after the paths.
	for {
		if err := fs.Parse(args); err != nil {
			return o, err
		}
		if fs.NArg() == 0 {
			return o, nil
		}
		o.paths = append(o.paths, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// newReport falls back to the temp folder when the program folder is read-only.
func newReport(dir string, meta report.Meta) (*report.Report, string, error) {
	explicit := dir != ""
	if !explicit {
		exe, err := os.Executable()
		if err != nil {
			return nil, "", fmt.Errorf("không biết vị trí tệp chạy: %w", err)
		}
		dir = filepath.Join(filepath.Dir(exe), "disksweep-reports")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, "", err
	}
	rep, err := report.New(dir, meta)
	if err == nil || explicit {
		return rep, dir, err
	}
	fallback := filepath.Join(os.TempDir(), "disksweep-reports")
	rep, ferr := report.New(fallback, meta)
	if ferr != nil {
		return nil, "", errors.Join(err, ferr)
	}
	rep.Warn("không ghi được cạnh tệp chạy, dùng thư mục tạm", "error", err)
	return rep, fallback, nil
}

func run(args []string, stdout, stderr io.Writer) (code int) {
	consoleErr := sys.UTF8Console()
	o, perr := parse(args, stderr)
	if errors.Is(perr, flag.ErrHelp) {
		return 0
	}
	if o.outFile != "" {
		// The elevated copy of a command line mode answers through this file.
		f, err := os.OpenFile(o.outFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(stderr, "Không mở được tệp kết quả:", err)
			return 1
		}
		defer func() {
			if err := f.Close(); err != nil {
				fmt.Fprintln(os.Stderr, "Không đóng được tệp kết quả:", err)
				code = 1
			}
		}()
		stdout, stderr = f, f
	}
	rep, reportDir, err := newReport(o.reportDir, report.Meta{Version: version, Commit: commit, Args: args})
	if err != nil {
		fmt.Fprintln(stderr, "Không tạo được báo cáo:", err)
		return 1
	}
	if consoleErr != nil {
		rep.Info("không đổi được bảng mã cửa sổ dòng lệnh (bình thường khi không có cửa sổ)", "error", consoleErr)
	}
	var drives []string
	defer func() {
		if v := recover(); v != nil {
			rep.Panic("main", v, debug.Stack())
			fmt.Fprintln(stderr, "Chương trình gặp lỗi nghiêm trọng:", v)
			code = 1
		}
		for _, d := range drives {
			if free, _, err := sys.FreeSpace(d); err != nil {
				rep.Warn("không đo được dung lượng trống", "drive", d, "error", err)
			} else {
				rep.FreeSpace(d, free, true)
			}
		}
		if err := rep.Close(); err != nil {
			fmt.Fprintln(stderr, "Không ghi được báo cáo:", err)
			code = 1
		}
		fmt.Fprintln(stderr, "Báo cáo:", rep.Path())
	}()
	fail := func(exit int, msg string, err error) int {
		rep.Error(msg, "error", err)
		fmt.Fprintf(stderr, "%s: %v\n", msg, err)
		return exit
	}
	if perr != nil {
		return fail(2, "Tham số sai", perr)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return fail(1, "Không biết thư mục người dùng", err)
	}
	if drives, err = sys.FixedDrives(); err != nil {
		return fail(1, "Không liệt kê được ổ đĩa", err)
	}
	for _, d := range drives {
		if free, _, err := sys.FreeSpace(d); err != nil {
			rep.Error("không đo được dung lượng trống", "drive", d, "error", err)
		} else {
			rep.FreeSpace(d, free, false)
		}
	}
	distros, err := sys.WSLDistros()
	if err != nil {
		rep.Error("không đọc được danh sách WSL", "error", err)
	}
	uid, err := sys.UserID()
	if err != nil {
		rep.Error("không đọc được ID người dùng", "error", err)
	}
	var bases []string
	for _, d := range distros {
		bases = append(bases, d.BasePath)
	}
	env := &detect.Env{
		OS: runtime.GOOS, Runner: rep.Runner(sys.ExecRunner{}), Report: rep, Home: home, Getenv: os.Getenv,
		Drives: drives, Distros: distros, UserID: uid, Elevated: sys.IsElevated(),
		Protect: &protect.Protector{OS: runtime.GOOS, Home: home, WSLBases: bases, Extra: []string{reportDir}},
	}

	roots := drives
	if len(o.paths) > 0 {
		roots = nil
		for _, p := range o.paths {
			if len(p) == 2 && p[1] == ':' {
				p += `\` // "D:" alone means the current folder of D:
			}
			abs, err := filepath.Abs(p)
			if err != nil {
				return fail(2, "Đường dẫn sai", err)
			}
			if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
				return fail(2, "Gốc quét không phải thư mục", fmt.Errorf("%s: %v", abs, err))
			}
			roots = append(roots, abs)
		}
	}
	rep.SetRoots(roots)
	opts := detect.Options{Roots: roots, MinSize: int64(o.minSize), Top: o.top, NoScan: o.noScan}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	windows := runtime.GOOS == "windows"
	webMode := len(o.ids) == 0 && !o.list && o.compare == ""
	// The NTFS table can only be read by an administrator. The page asks for that
	// by itself; scripts only with --elevate, so that they never meet a prompt.
	if windows && !env.Elevated && !o.child && !o.noElevate && !o.noScan && (webMode || o.elevate) {
		if webMode {
			url, err := elevatedUI(ctx, rep, o)
			if err == nil {
				fmt.Fprintf(stdout, "Giao diện (quyền admin): %s\n", url)
				if !o.noOpen {
					if err := web.OpenBrowser(rep, url); err != nil {
						rep.Warn("không tự mở được trình duyệt, hãy mở địa chỉ đã in", "error", err)
						fmt.Fprintln(stderr, "Không tự mở được trình duyệt, hãy mở địa chỉ trên:", err)
					}
				}
				return 0
			}
			rep.Warn("tiếp tục không có quyền admin", "error", err)
			fmt.Fprintln(stderr, "Tiếp tục không có quyền admin (quét chậm hơn):", err)
		} else {
			exit, err := elevatedCLI(ctx, rep, o, stdout)
			if err == nil {
				return exit
			}
			if !errors.Is(err, sys.ErrElevationDeclined) {
				return fail(1, "Không chạy được bằng quyền admin", err)
			}
			rep.Warn("tiếp tục không có quyền admin", "error", err)
			fmt.Fprintln(stderr, "Tiếp tục không có quyền admin:", err)
		}
	}
	switch {
	case o.noMFT:
		env.MFTOff = "tắt bằng --no-mft"
	case windows && !env.Elevated:
		env.MFTOff = "không có quyền admin"
	case windows:
		env.MFT = true
	}

	switch {
	case o.compare != "":
		if err := compareScanners(ctx, env, o.compare, stdout); err != nil {
			return fail(1, "So sánh không xong", err)
		}
		return 0
	case len(o.ids) > 0:
		return selectRun(ctx, env, opts, o, stdout, fail)
	case o.list:
		found := detect.Collect(ctx, env, opts)
		if o.json {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			items := found.All()
			if items == nil {
				items = []detect.Item{}
			}
			if err := enc.Encode(items); err != nil {
				return fail(1, "Không in được JSON", err)
			}
		} else if err := printTable(stdout, found); err != nil {
			return fail(1, "Không in được bảng", err)
		}
		if n := rep.Errors(); n > 0 {
			fmt.Fprintf(stderr, "Có %d lỗi khi dò, xem báo cáo.\n", n)
		}
		if ctx.Err() != nil {
			return fail(1, "Bị huỷ", ctx.Err())
		}
		return 0
	}
	cfg := web.Config{Env: env, Opts: opts, DryRun: o.dryRun, Addr: o.addr, NoOpen: o.noOpen || o.child}
	if windows && !env.Elevated && !o.noScan {
		cfg.Elevate = func(ctx context.Context) (string, error) {
			again := o
			host, _, err := net.SplitHostPort(o.addr)
			if err != nil {
				return "", err
			}
			again.addr = net.JoinHostPort(host, "0") // this server still holds its port
			return elevatedUI(ctx, rep, again)
		}
	}
	sv, err := web.New(ctx, cfg)
	if err != nil {
		return fail(1, "Không mở được giao diện", err)
	}
	// The URL carries the token: printed here only, never written to the report.
	fmt.Fprintf(stdout, "Giao diện: %s\nGiữ cửa sổ này mở; bấm Thoát trên trang hoặc Ctrl+C để dừng.\n", sv.URL())
	if o.portFile != "" {
		if err := writeAnswer(o.portFile, sv.URL()); err != nil {
			return fail(1, "Không trả được địa chỉ cho tiến trình gọi", err)
		}
	}
	if err := sv.Serve(); err != nil {
		return fail(1, "Lỗi giao diện", err)
	}
	return 0
}

func selectRun(ctx context.Context, env *detect.Env, opts detect.Options, o options, stdout io.Writer,
	fail func(int, string, error) int) int {
	var candidates []detect.Item
	if !clean.OnlyFolders(o.ids) {
		opts.NoScan = true // non folder items come from the detectors
		candidates = detect.Collect(ctx, env, opts).All()
	}
	items, err := clean.Resolve(env, o.ids, candidates)
	if err != nil {
		return fail(2, "Từ chối, không xoá gì", err)
	}
	for _, it := range items {
		fmt.Fprintf(stdout, "%s\t%s\t%s\n", it.ID, it.SizeText(), it.Safety)
	}
	if !o.yes && !o.dryRun {
		return fail(2, "Chưa xác nhận", errors.New("thêm --yes để xoá (hoặc --dry-run để xem trước)"))
	}
	x := &clean.Executor{Env: env, DryRun: o.dryRun, OnEvent: func(e clean.Event) {
		switch {
		case e.Done && e.Err != nil:
			fmt.Fprintf(stdout, "[%d/%d] %s: %s: %v\n", e.Index, e.Total, e.Title, e.Outcome, e.Err)
		case e.Done:
			fmt.Fprintf(stdout, "[%d/%d] %s: %s\n", e.Index, e.Total, e.Title, e.Outcome)
		}
	}}
	s := x.Run(ctx, items)
	for _, d := range s.Drives {
		if d.Before >= 0 && d.After >= 0 {
			fmt.Fprintf(stdout, "%s giải phóng %s\n", d.Path, sys.HumanSize(d.After-d.Before))
		}
	}
	if s.Errors > 0 || s.Failures > 0 {
		fmt.Fprintf(stdout, "Bước lỗi: %d, đường dẫn không xoá được: %d\n", s.Errors, s.Failures)
		return 1
	}
	return 0
}

func printTable(w io.Writer, f detect.Found) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	write := func(title string, items []detect.Item) {
		fmt.Fprintf(tw, "\n== %s ==\n", title)
		if len(items) == 0 {
			fmt.Fprintln(tw, "(không có)")
			return
		}
		fmt.Fprintln(tw, "ID\tDUNG LƯỢNG\tMỨC\tGHI CHÚ")
		for _, it := range items {
			note := it.Note
			if it.Protected != "" {
				note = "[ĐƯỢC BẢO VỆ] " + it.Protected
			}
			if it.NeedsAdmin {
				note = "(cần quyền admin) " + note
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.ID, it.SizeText(), it.Safety, note)
		}
	}
	write("Dọn thông minh", f.Smart)
	write("Thư mục lớn nhất", f.Big)
	return tw.Flush()
}
