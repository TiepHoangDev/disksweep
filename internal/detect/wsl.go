package detect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"disksweep/internal/sys"
)

// CompactThreshold is the smallest gain worth a WSL restart.
const CompactThreshold = 5 << 30

// UsedBytes returns the bytes used on / inside a distro.
func UsedBytes(ctx context.Context, r sys.CommandRunner, distro string) (int64, error) {
	res := r.Run(ctx, WSLCmd(distro, "root", 2*time.Minute, "df", "-B1", "/"))
	if res.Err != nil {
		return 0, res.Error()
	}
	lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
	f := strings.Fields(lines[len(lines)-1])
	if len(f) < 4 {
		return 0, fmt.Errorf("không hiểu kết quả df: %q", res.Stdout)
	}
	// Columns from the end: ... Used Available Use% Mounted-on
	used, err := strconv.ParseInt(f[len(f)-4], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("không hiểu kết quả df %q: %w", res.Stdout, err)
	}
	return used, nil
}

// fstrimScript finds fstrim in sbin: `wsl --exec` searches only the default
// PATH, which lacks /sbin (execvpe(fstrim) failed: No such file or directory).
const fstrimScript = `PATH="$PATH:/usr/sbin:/sbin"; exec fstrim -av`

// FstrimCmd discards the free blocks of a distro's disk so the VHDX can shrink.
func FstrimCmd(distro string) sys.Cmd {
	return WSLCmd(distro, "root", 30*time.Minute, "sh", "-c", fstrimScript)
}

func (e *Env) compactDetectors() []Detector {
	var out []Detector
	for _, d := range e.Distros {
		if d.Version != 2 || strings.HasPrefix(d.Name, "docker-desktop") {
			e.Report.Info("không nén distro này", "distro", d.Name, "version", d.Version)
			continue
		}
		out = append(out, Detector{Name: "wsl-compact@" + d.Name, Timeout: 3 * time.Minute, Run: func(ctx context.Context) ([]Item, error) {
			vhd := filepath.Join(d.BasePath, d.VHDFile)
			fi, err := os.Stat(vhd)
			if err != nil {
				return nil, fmt.Errorf("không đọc được ổ ảo của %s: %w", d.Name, err)
			}
			size := sys.AllocatedSize(vhd, fi)
			used, err := UsedBytes(ctx, e.Runner, d.Name)
			if err != nil {
				return nil, err
			}
			e.Report.Info("ổ ảo WSL", "distro", d.Name, "vhd", vhd, "size", size, "used", used)
			return []Item{{
				ID: "wsl-compact@" + d.Name, Title: "Nén ổ ảo WSL " + d.Name + " (" + vhd + ")", Section: Smart,
				Commands: []string{
					"wsl -d " + d.Name + " -u root -- fstrim -av", "wsl --shutdown",
					"wsl --manage " + d.Name + " --set-sparse false (nếu tệp sparse)",
					"Optimize-VHD -Path '" + vhd + "' -Mode Full (quyền admin)",
				},
				Size: max(size-used, 0), Safety: Disrupt, NeedsAdmin: true, Order: OrderCompact,
				Note:   fmt.Sprintf("tệp %s, bên trong dùng %s; tắt toàn bộ WSL trong lúc nén", sys.HumanSize(size), sys.HumanSize(used)),
				Action: Action{Kind: ActCompact, Distro: d.Name, VHD: vhd},
			}}, nil
		}})
	}
	return out
}

// CompactNote explains the gain: size-used is an upper bound. ext4 spreads
// files over the disk and the VHDX frees only whole blocks with no data left,
// so the file often shrinks less.
func CompactNote(size, used int64) string {
	return fmt.Sprintf("tệp %s, bên trong dùng %s; giảm tối đa %s, thực tế thường ít hơn (chỉ thu hồi được khối ổ ảo trống hoàn toàn); tắt toàn bộ WSL trong lúc nén",
		sys.HumanSize(size), sys.HumanSize(used), sys.HumanSize(max(size-used, 0)))
}
