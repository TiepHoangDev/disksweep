package detect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"disksweep/internal/scan"
	"disksweep/internal/sys"
)

const minCleanerSize = 1 << 20

// TempAge is how old temp files must be.
const TempAge = 7 * 24 * time.Hour

func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (e *Env) recycleDetectors() []Detector {
	if e.OS != "windows" {
		trash := filepath.Join(e.Home, ".local", "share", "Trash")
		return []Detector{{Name: "trash", Timeout: 5 * time.Minute, Run: func(ctx context.Context) ([]Item, error) {
			paths := []string{filepath.Join(trash, "files"), filepath.Join(trash, "info")}
			if ok, err := exists(paths[0]); !ok {
				return nil, err
			}
			size, _, err := e.sizeOf(ctx, paths[0])
			if err != nil || size < minCleanerSize {
				return nil, err
			}
			return []Item{{ID: "trash:home", Title: "Thùng rác", Section: Smart, Paths: paths, Size: size, Safety: Safe,
				Order: OrderFiles, Protected: e.protectedReason(paths), Action: Action{Kind: ActTrash}}}, nil
		}}}
	}
	var out []Detector
	for _, drive := range e.Drives {
		letter := drive[:1]
		out = append(out, Detector{Name: "recyclebin:" + letter, Timeout: 5 * time.Minute, Run: func(ctx context.Context) ([]Item, error) {
			dir := filepath.Join(drive, "$Recycle.Bin", e.UserID)
			if ok, err := exists(dir); !ok {
				return nil, err
			}
			size, _, err := e.sizeOf(ctx, dir)
			if err != nil || size < minCleanerSize {
				return nil, err
			}
			ps := "Clear-RecycleBin -DriveLetter " + letter + " -Force -ErrorAction Stop"
			return []Item{{ID: "recyclebin:" + letter, Title: "Thùng rác ổ " + letter + ":", Section: Smart,
				Commands: []string{ps}, Size: size, Safety: Safe, Order: OrderFiles,
				Action: Action{Kind: ActCommand, Argv: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", ps}}}}, nil
		}})
	}
	return out
}

// TempDir is the folder cleaned by the temp item.
func (e *Env) TempDir() string {
	if e.OS == "windows" {
		return e.Getenv("TEMP")
	}
	return "/tmp"
}

func (e *Env) tempDetector() Detector {
	return Detector{Name: "temp", Timeout: 5 * time.Minute, Run: func(ctx context.Context) ([]Item, error) {
		dir := e.TempDir()
		if dir == "" {
			return nil, errors.New("biến môi trường TEMP trống")
		}
		var stats scan.Stats
		files, _, err := scan.Old(ctx, dir, time.Now().Add(-TempAge), e.OS != "windows", &stats)
		if err != nil {
			return nil, err
		}
		var size int64
		for _, f := range files {
			size += f.Size
		}
		if size < minCleanerSize {
			return nil, nil
		}
		return []Item{{ID: "temp:user", Title: "Tệp tạm cũ hơn 7 ngày (" + dir + ")", Section: Smart, Paths: []string{dir},
			Size: size, Safety: Safe, Note: fmt.Sprintf("%d mục; tệp đang dùng được bỏ qua", len(files)), Order: OrderFiles,
			Protected: e.protectedReason([]string{dir}), Action: Action{Kind: ActTemp}}}, nil
	}}
}

// toolOutput asks an installed tool for a path; "" when the tool is missing or fails.
func (e *Env) toolOutput(ctx context.Context, name string, args ...string) string {
	if _, err := e.Runner.LookPath(name); err != nil {
		return ""
	}
	r := e.Runner.Run(ctx, sys.Cmd{Name: name, Args: args, Dir: e.Home, Timeout: time.Minute})
	if r.Err != nil {
		e.Report.Warn("không hỏi được đường dẫn cache, dùng mặc định", "error", r.Error())
		return ""
	}
	lines := strings.Split(strings.TrimSpace(r.Stdout), "\n")
	p := strings.TrimSpace(lines[len(lines)-1])
	if !filepath.IsAbs(p) {
		return ""
	}
	return p
}

type cache struct {
	name, title, note string
	paths             func(ctx context.Context) []string
	argv              []string // cleaning command instead of deleting
	tool              string   // argv needs this tool
}

func (e *Env) caches() []cache {
	home := e.Home
	// env returns $key, or the default location.
	env := func(key string, def ...string) string {
		if v := e.Getenv(key); v != "" {
			return v
		}
		return filepath.Join(def...)
	}
	local := env("LOCALAPPDATA", home, "AppData", "Local")
	// pick chooses the Windows location (under %LOCALAPPDATA%) or the Linux one (under home).
	pick := func(win, lin string) string {
		if e.OS == "windows" {
			return filepath.Join(local, filepath.FromSlash(win))
		}
		return filepath.Join(home, filepath.FromSlash(lin))
	}
	one := func(p string) func(context.Context) []string {
		return func(context.Context) []string { return []string{p} }
	}
	// ask prefers what the tool reports.
	ask := func(def string, tool string, args ...string) func(context.Context) []string {
		return func(ctx context.Context) []string {
			if p := e.toolOutput(ctx, tool, args...); p != "" {
				return []string{p}
			}
			return []string{def}
		}
	}
	xdg := env("XDG_CACHE_HOME", home, ".cache")
	hf := env("HF_HOME", xdg, "huggingface")
	return []cache{
		{name: "npm", title: "Cache npm", paths: one(env("npm_config_cache", pick("npm-cache", ".npm")))},
		{name: "pnpm", title: "Kho pnpm", paths: ask(pick("pnpm/store", ".local/share/pnpm/store"), "pnpm", "store", "path")},
		{name: "yarn", title: "Cache yarn", paths: one(pick("Yarn/Cache", ".cache/yarn"))},
		{name: "bun", title: "Cache bun", paths: one(filepath.Join(home, ".bun", "install", "cache"))},
		{name: "pip", title: "Cache pip", paths: one(env("PIP_CACHE_DIR", pick("pip/Cache", ".cache/pip")))},
		{name: "uv", title: "Cache uv", paths: ask(env("UV_CACHE_DIR", pick("uv/cache", ".cache/uv")), "uv", "cache", "dir")},
		{name: "huggingface", title: "Model/dataset HuggingFace", note: "giữ lại token đăng nhập", paths: func(context.Context) []string {
			return []string{filepath.Join(hf, "hub"), filepath.Join(hf, "datasets"), filepath.Join(hf, "xet"), filepath.Join(hf, "assets")}
		}},
		{name: "go-build", title: "Go build cache", paths: ask(env("GOCACHE", pick("go-build", ".cache/go-build")), "go", "env", "GOCACHE"),
			tool: "go", argv: []string{"go", "clean", "-cache"}},
		{name: "go-mod", title: "Go module cache", paths: ask(env("GOMODCACHE", env("GOPATH", home, "go"), "pkg", "mod"), "go", "env", "GOMODCACHE"),
			tool: "go", argv: []string{"go", "clean", "-modcache"}},
		{name: "nuget", title: "Gói NuGet", paths: one(env("NUGET_PACKAGES", home, ".nuget", "packages"))},
		{name: "gradle", title: "Cache Gradle", paths: one(filepath.Join(env("GRADLE_USER_HOME", home, ".gradle"), "caches"))},
		{name: "cargo", title: "Cargo registry", paths: one(filepath.Join(env("CARGO_HOME", home, ".cargo"), "registry"))},
		{name: "playwright", title: "Trình duyệt Playwright", paths: one(env("PLAYWRIGHT_BROWSERS_PATH", pick("ms-playwright", ".cache/ms-playwright")))},
		{name: "puppeteer", title: "Cache puppeteer", paths: one(env("PUPPETEER_CACHE_DIR", home, ".cache", "puppeteer"))},
	}
}

func (e *Env) cacheDetectors() []Detector {
	var out []Detector
	for _, c := range e.caches() {
		out = append(out, Detector{Name: "cache:" + c.name, Timeout: 10 * time.Minute, Run: func(ctx context.Context) ([]Item, error) {
			var paths []string
			var total int64
			var flags scan.Flags
			var errs []error
			for _, p := range c.paths(ctx) {
				if !filepath.IsAbs(p) {
					continue
				}
				fi, err := os.Lstat(p)
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil {
					errs = append(errs, err)
					continue
				}
				if sys.IsLink(fi.Mode()) || !fi.IsDir() {
					e.Report.Info("cache là link hoặc tệp, bỏ qua", "path", p)
					continue
				}
				size, f, err := e.sizeOf(ctx, p)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				paths, total, flags = append(paths, p), total+size, flags|f
			}
			if total < minCleanerSize {
				return nil, errors.Join(errs...)
			}
			it := Item{ID: "cache:" + c.name, Title: c.title, Section: Smart, Paths: paths, Size: total,
				Safety: Redownload, Note: c.note, Order: OrderFiles, Action: Action{Kind: ActDelete}}
			if c.argv != nil {
				if _, err := e.Runner.LookPath(c.tool); err == nil {
					it.Commands = []string{strings.Join(c.argv, " ")}
					it.Action = Action{Kind: ActCommand, Argv: c.argv}
				}
			}
			// The repo-like .git inside package caches is normal for some tools.
			if flags&scan.HasVHDX != 0 {
				it.Note = strings.TrimPrefix(it.Note+"; có tệp .vhdx (được giữ lại)", "; ")
			}
			it.Protected = e.protectedReason(paths)
			return []Item{it}, errors.Join(errs...)
		}})
	}
	return out
}

func (e *Env) linuxDetectors() []Detector {
	sudo := func(argv ...string) []string {
		if e.Elevated {
			return argv
		}
		return append([]string{"sudo", "-n"}, argv...)
	}
	item := func(id, title string, size int64, argv []string) []Item {
		return []Item{{ID: id, Title: title, Section: Smart, Commands: []string{strings.Join(argv, " ")}, Size: size,
			Safety: Safe, NeedsAdmin: !e.Elevated, Order: OrderSystem, Action: Action{Kind: ActCommand, Argv: argv}}}
	}
	return []Detector{
		{Name: "journal", Timeout: time.Minute, Run: func(ctx context.Context) ([]Item, error) {
			if _, err := e.Runner.LookPath("journalctl"); err != nil {
				return nil, nil
			}
			r := e.Runner.Run(ctx, sys.Cmd{Name: "journalctl", Args: []string{"--disk-usage"}})
			if r.Err != nil {
				return nil, r.Error()
			}
			used, err := parseJournalUsage(r.Stdout)
			if err != nil || used <= 200<<20 {
				return nil, err
			}
			return item("journal:vacuum", "Log hệ thống journald (giữ 200 MB)", used-200<<20, sudo("journalctl", "--vacuum-size=200M")), nil
		}},
		{Name: "apt", Timeout: time.Minute, Run: func(ctx context.Context) ([]Item, error) {
			const dir = "/var/cache/apt/archives"
			if _, err := e.Runner.LookPath("apt-get"); err != nil {
				return nil, nil
			}
			if ok, err := exists(dir); !ok {
				return nil, err
			}
			size, _, err := e.sizeOf(ctx, dir)
			if err != nil || size < minCleanerSize {
				return nil, err
			}
			return item("apt:clean", "Gói apt đã tải", size, sudo("apt-get", "clean")), nil
		}},
	}
}

// parseJournalUsage reads "... take up 1.2G in the file system."
func parseJournalUsage(out string) (int64, error) {
	f := strings.Fields(out)
	for i := 1; i+1 < len(f); i++ {
		if f[i] == "up" {
			s := strings.TrimSuffix(f[i+1], "B")
			mul := int64(1)
			if n := len(s); n > 0 {
				if k := strings.IndexByte("KMGT", s[n-1]); k >= 0 {
					mul, s = 1<<(10*(k+1)), s[:n-1]
				}
			}
			v, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return 0, fmt.Errorf("không hiểu journalctl --disk-usage: %q: %w", out, err)
			}
			return int64(v * float64(mul)), nil
		}
	}
	return 0, fmt.Errorf("không hiểu journalctl --disk-usage: %q", out)
}
