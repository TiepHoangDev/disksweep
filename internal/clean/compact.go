package clean

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf16"

	"disksweep/internal/detect"
	"disksweep/internal/report"
	"disksweep/internal/sys"
)

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// encodePS is the -EncodedCommand form, immune to quoting problems.
func encodePS(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, r := range u {
		binary.LittleEndian.PutUint16(b[2*i:], r)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// optimizeScript attaches the disk read-only, runs Optimize-VHD -Mode Full and
// detaches it, all output into logPath. Full mode scans for zero blocks only on
// a disk mounted read-only; on a detached one it reclaims next to nothing (seen:
// 71,7 -> 71,1 GB). Every step's error goes to the log; the disk is always
// detached once attached.
func optimizeScript(vhd, logPath string) string {
	v, l := psQuote(vhd), psQuote(logPath)
	fail := "catch { $_ | Out-String | Out-File -Append -FilePath " + l + "; "
	return "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; $rc = 0; " +
		"try { Mount-VHD -Path " + v + " -ReadOnly -NoDriveLetter *>> " + l + " } " + fail + "exit 1 }; " +
		"try { Optimize-VHD -Path " + v + " -Mode Full *>> " + l + " } " + fail + "$rc = 1 }; " +
		"try { Dismount-VHD -Path " + v + " *>> " + l + " } " + fail + "$rc = 1 }; " +
		"exit $rc"
}

// optimizeCmd runs optimizeScript with administrator rights (UAC prompt when needed).
func optimizeCmd(vhd, logPath string, elevated bool) sys.Cmd {
	script := optimizeScript(vhd, logPath)
	args := []string{"-NoProfile", "-NonInteractive", "-EncodedCommand", encodePS(script)}
	if !elevated {
		wrap := "$ProgressPreference='SilentlyContinue'; try { $p = Start-Process powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand'," +
			psQuote(encodePS(script)) + "; exit $p.ExitCode } catch { Write-Output $_.Exception.Message; exit 1 }"
		args = []string{"-NoProfile", "-NonInteractive", "-Command", wrap}
	}
	return sys.Cmd{Name: "powershell", Args: args, Timeout: 3 * time.Hour}
}

// step runs one recorded sub-step of an item.
func (x *Executor) step(id, name string, f func() error) error {
	x.sub(name)
	end := x.Env.Report.Step(id + ": " + name)
	err := f()
	switch {
	case errors.Is(err, errDryRun):
		end(report.Skipped, err)
		return nil
	case err != nil:
		end(report.Failed, err)
		return fmt.Errorf("%s: %w", name, err)
	}
	end(report.OK, nil)
	return nil
}

func (x *Executor) compact(ctx context.Context, it detect.Item) (result error) {
	rep, run := x.Env.Report, x.Env.Runner
	distro, vhd := it.Action.Distro, it.Action.VHD
	sizes := func(label string) error {
		fi, err := os.Stat(vhd)
		if err != nil {
			return err
		}
		rep.Block("Ổ ảo "+distro+" "+label, fmt.Sprintf("%s\ndài %s, chiếm trên đĩa %s",
			vhd, sys.HumanSize(fi.Size()), sys.HumanSize(sys.AllocatedSize(vhd, fi))))
		return nil
	}
	if err := x.step(it.ID, "đo ổ ảo", func() error {
		if err := sizes("trước khi nén"); err != nil {
			return err
		}
		used, err := detect.UsedBytes(ctx, run, distro)
		if err == nil {
			rep.Info("dung lượng dùng bên trong", "distro", distro, "used", used)
		}
		return err
	}); err != nil {
		return err
	}

	// Distros running now are started again afterwards.
	restart := []string{distro}
	if r := run.Run(ctx, sys.Cmd{Name: "wsl", Args: []string{"-l", "--running", "-q"}, Timeout: time.Minute}); r.Err != nil {
		rep.Warn("không liệt kê được distro đang chạy", "error", r.Error())
	} else {
		for _, l := range strings.Split(r.Stdout, "\n") {
			if l = strings.TrimSpace(l); l != "" && l != distro {
				restart = append(restart, l)
			}
		}
	}

	if err := x.step(it.ID, "fstrim", func() error {
		return x.command(ctx, detect.FstrimCmd(distro))
	}); err != nil {
		return err
	}

	// From here WSL is down: always bring it back, even on failure or cancel.
	defer func() {
		for _, d := range restart {
			err := x.step(it.ID, "khởi động lại "+d, func() error {
				c := detect.WSLCmd(d, "", 3*time.Minute, "true")
				return x.command(context.WithoutCancel(ctx), c)
			})
			result = errors.Join(result, err)
		}
		if result == nil && x.DryRun {
			result = errDryRun
		}
	}()
	if err := x.step(it.ID, "wsl --shutdown", func() error {
		return x.command(ctx, sys.Cmd{Name: "wsl", Args: []string{"--shutdown"}, Timeout: 5 * time.Minute})
	}); err != nil {
		return err
	}
	if err := x.step(it.ID, "tắt chế độ sparse", func() error {
		sparse, err := sys.IsSparse(vhd)
		if err != nil {
			return err
		}
		if !sparse {
			rep.Info("tệp không sparse, bỏ qua", "vhd", vhd)
			return nil
		}
		// A non-sparse file needs its full length on disk.
		fi, err := os.Stat(vhd)
		if err != nil {
			return err
		}
		free, _, err := sys.FreeSpace(vhd[:3])
		if err != nil {
			return err
		}
		if need := fi.Size() - sys.AllocatedSize(vhd, fi); need > free {
			return fmt.Errorf("không đủ chỗ để tắt sparse: cần thêm %s, ổ còn %s", sys.HumanSize(need), sys.HumanSize(free))
		}
		return x.command(ctx, sys.Cmd{Name: "wsl", Args: []string{"--manage", distro, "--set-sparse", "false"}, Timeout: time.Hour})
	}); err != nil {
		return err
	}
	if err := x.step(it.ID, "gắn chỉ đọc + Optimize-VHD (quyền admin)", func() error {
		f, err := os.CreateTemp("", "disksweep-optimize-*.log")
		if err != nil {
			return err
		}
		logPath := f.Name()
		if err := f.Close(); err != nil {
			return err
		}
		if x.DryRun {
			rep.Block("Dry-run, lệnh sẽ chạy", optimizeScript(vhd, logPath))
			return errors.Join(errDryRun, os.Remove(logPath))
		}
		cmdErr := run.Run(ctx, optimizeCmd(vhd, logPath, x.Env.Elevated)).Error()
		b, readErr := os.ReadFile(logPath)
		if readErr != nil {
			rep.Error("không đọc được log Optimize-VHD", "path", logPath, "error", readErr)
		}
		text := strings.TrimSpace(sys.DecodeText(b))
		rep.Block("Log Optimize-VHD", text)
		if err := os.Remove(logPath); err != nil {
			rep.Warn("không xoá được log tạm", "path", logPath, "error", err)
		}
		if cmdErr != nil {
			return fmt.Errorf("%w\nlog: %s", cmdErr, text)
		}
		return nil
	}); err != nil {
		return err
	}
	return x.step(it.ID, "đo lại ổ ảo", func() error { return sizes("sau khi nén") })
}
