package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"disksweep/internal/report"
	"disksweep/internal/sys"
)

// childArgs rebuilds the command line for the elevated copy. Paths are made
// absolute: an elevated process may start in another folder.
func childArgs(o options) ([]string, error) {
	args := []string{"--elevated-child", "--top", strconv.Itoa(o.top), "--min-size", strconv.FormatInt(int64(o.minSize), 10),
		"--addr", o.addr}
	for flag, on := range map[string]bool{"--dry-run": o.dryRun, "--no-scan": o.noScan, "--list": o.list, "--json": o.json,
		"--yes": o.yes, "--no-mft": o.noMFT} {
		if on {
			args = append(args, flag)
		}
	}
	if len(o.ids) > 0 {
		args = append(args, "--select", strings.Join(o.ids, ","))
	}
	abs := func(p string) (string, error) {
		if len(p) == 2 && p[1] == ':' {
			p += `\`
		}
		return filepath.Abs(p)
	}
	if o.reportDir != "" {
		p, err := abs(o.reportDir)
		if err != nil {
			return nil, err
		}
		args = append(args, "--report-dir", p)
	}
	if o.compare != "" {
		var roots []string
		for _, r := range strings.Split(o.compare, ",") {
			p, err := abs(r)
			if err != nil {
				return nil, err
			}
			roots = append(roots, p)
		}
		args = append(args, "--compare-scanners", strings.Join(roots, ","))
	}
	for _, path := range o.paths {
		p, err := abs(path)
		if err != nil {
			return nil, err
		}
		args = append(args, p)
	}
	return args, nil
}

// startElevated runs this program as administrator with one more flag naming a
// file in a fresh folder, through which the child answers.
func startElevated(o options, fileFlag string, hidden bool) (sys.Process, string, func() error, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, "", nil, fmt.Errorf("không biết vị trí tệp chạy: %w", err)
	}
	args, err := childArgs(o)
	if err != nil {
		return nil, "", nil, err
	}
	dir, err := os.MkdirTemp("", "disksweep-elevated-*")
	if err != nil {
		return nil, "", nil, err
	}
	cleanup := func() error { return os.RemoveAll(dir) }
	file := filepath.Join(dir, "answer")
	p, err := sys.RunElevated(exe, append([]string{fileFlag, file}, args...), hidden)
	if err != nil {
		return nil, "", nil, errors.Join(err, cleanup())
	}
	return p, file, cleanup, nil
}

// elevatedUI starts an elevated copy serving the interface and returns its URL.
// The caller opens the browser, so that the browser does not run as administrator.
func elevatedUI(ctx context.Context, rep *report.Report, o options) (url string, err error) {
	done := rep.Step("chạy lại bằng quyền admin")
	defer func() {
		if err != nil {
			done(report.Failed, err)
		} else {
			done(report.OK, nil)
		}
	}()
	p, file, cleanup, err := startElevated(o, "--port-file", false)
	if err != nil {
		return "", err
	}
	defer func() {
		if cerr := errors.Join(p.Close(), cleanup()); cerr != nil {
			rep.Warn("dọn tệp tạm sau khi nâng quyền", "error", cerr)
		}
	}()
	deadline := time.Now().Add(time.Minute)
	for {
		code, ended, err := p.Wait(100 * time.Millisecond)
		if err != nil {
			return "", err
		}
		b, rerr := os.ReadFile(file)
		switch {
		case rerr == nil && strings.HasSuffix(string(b), "\n"):
			return strings.TrimSpace(string(b)), nil
		case rerr != nil && !errors.Is(rerr, os.ErrNotExist):
			return "", rerr
		case ended:
			return "", fmt.Errorf("tiến trình quyền admin đã dừng (mã %d) trước khi mở giao diện, xem báo cáo của nó", code)
		case time.Now().After(deadline):
			return "", errors.New("tiến trình quyền admin không trả địa chỉ sau 60 giây")
		case ctx.Err() != nil:
			return "", ctx.Err()
		}
	}
}

// elevatedCLI runs a command line mode as administrator and relays its output.
func elevatedCLI(ctx context.Context, rep *report.Report, o options, stdout io.Writer) (code int, err error) {
	done := rep.Step("chạy lệnh bằng quyền admin")
	defer func() {
		if err != nil {
			done(report.Failed, err)
		} else {
			done(report.OK, nil)
		}
	}()
	p, file, cleanup, err := startElevated(o, "--out-file", true)
	if err != nil {
		return 0, err
	}
	defer func() {
		if cerr := errors.Join(p.Close(), cleanup()); cerr != nil {
			rep.Warn("dọn tệp tạm sau khi nâng quyền", "error", cerr)
		}
	}()
	for {
		code, ended, err := p.Wait(200 * time.Millisecond)
		if err != nil {
			return 0, err
		}
		if ended {
			b, err := os.ReadFile(file)
			if err != nil {
				return 0, fmt.Errorf("tiến trình quyền admin (mã %d) không để lại kết quả: %w", code, err)
			}
			_, err = stdout.Write(b)
			return code, err
		}
		if ctx.Err() != nil {
			return 0, fmt.Errorf("ngừng chờ tiến trình quyền admin (nó vẫn đang chạy): %w", ctx.Err())
		}
	}
}

// writeAnswer publishes the child's URL. The file appears complete and closed:
// the parent removes it as soon as it has read it.
func writeAnswer(path, url string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(url+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
