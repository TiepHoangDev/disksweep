package detect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"disksweep/internal/sys"
)

// DockerCmd builds a docker command for this machine or for a WSL distro.
func DockerCmd(distro, user string, timeout time.Duration, args ...string) sys.Cmd {
	if distro == "" {
		return sys.Cmd{Name: "docker", Args: args, Timeout: timeout}
	}
	q := []string{"docker"}
	for _, a := range args {
		if strings.ContainsAny(a, " {}'\"$&;|<>()*") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		q = append(q, a)
	}
	return WSLCmd(distro, user, timeout, "bash", "-lc", strings.Join(q, " "))
}

// WSLCmd runs a command inside a distro without an extra shell.
func WSLCmd(distro, user string, timeout time.Duration, argv ...string) sys.Cmd {
	a := []string{"-d", distro}
	if user != "" {
		a = append(a, "-u", user)
	}
	return sys.Cmd{Name: "wsl", Args: append(append(a, "--exec"), argv...), Timeout: timeout}
}

// Usage is one row of `docker system df`.
type Usage struct{ Size, Reclaimable int64 }

// ParseSize reads docker's decimal sizes: "236.7GB", "162.8GB (68%)", "0B".
func ParseSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '('); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	units := []struct {
		suffix string
		mul    float64
	}{{"PB", 1e15}, {"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"kB", 1e3}, {"KB", 1e3}, {"B", 1}}
	for _, u := range units {
		if num, ok := strings.CutSuffix(s, u.suffix); ok {
			f, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
			if err != nil {
				return 0, fmt.Errorf("kích thước docker không hợp lệ %q: %w", s, err)
			}
			return int64(f * u.mul), nil
		}
	}
	return 0, fmt.Errorf("kích thước docker không hợp lệ %q", s)
}

// ParseDF parses `docker system df --format '{{json .}}'`, keyed by Type.
func ParseDF(out string) (map[string]Usage, error) {
	res := map[string]Usage{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue // warnings printed by docker
		}
		var row struct{ Type, Size, Reclaimable string }
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return nil, fmt.Errorf("đọc docker system df: %w: %s", err, line)
		}
		size, err := ParseSize(row.Size)
		if err != nil {
			return nil, err
		}
		rec, err := ParseSize(row.Reclaimable)
		if err != nil {
			return nil, err
		}
		res[row.Type] = Usage{size, rec}
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("docker system df không trả về dữ liệu: %q", out)
	}
	return res, nil
}

var dockerItems = []struct {
	id, dfType, title, note string
	safety                  Safety
	order                   int
	args                    []string
}{
	{"docker-containers", "Containers", "Container Docker đã dừng", "xoá container đang dừng", Redownload, OrderContainers, []string{"container", "prune", "-f"}},
	{"docker-volumes", "Local Volumes", "Volume Docker không dùng", "dữ liệu trong volume mất hẳn", DataLoss, OrderVolumes, []string{"volume", "prune", "-af"}},
	{"docker-images", "Images", "Image Docker không dùng", "tải hoặc build lại khi cần", Redownload, OrderImages, []string{"image", "prune", "-af"}},
	{"docker-buildcache", "Build Cache", "Build cache Docker", "lần build sau chậm hơn", Safe, OrderBuildCache, []string{"builder", "prune", "-af"}},
}

func (e *Env) dockerDetectors() []Detector {
	var out []Detector
	add := func(name, distro string) {
		out = append(out, Detector{Name: name, Timeout: 4 * time.Minute, Run: func(ctx context.Context) ([]Item, error) {
			return e.dockerItems(ctx, distro)
		}})
	}
	if _, err := e.Runner.LookPath("docker"); err == nil {
		add("docker@host", "")
	} else {
		e.Report.Info("không có docker trên PATH", "error", err)
	}
	for _, d := range e.Distros {
		if !strings.HasPrefix(d.Name, "docker-desktop") {
			add("docker@wsl:"+d.Name, d.Name)
		}
	}
	return out
}

func (e *Env) dockerItems(ctx context.Context, distro string) ([]Item, error) {
	user := ""
	if distro != "" {
		r := e.Runner.Run(ctx, WSLCmd(distro, "", 2*time.Minute, "bash", "-lc", "command -v docker"))
		if r.ExitCode == 1 && strings.TrimSpace(r.Stderr) == "" && strings.TrimSpace(r.Stdout) == "" {
			return nil, nil // docker not installed in this distro
		}
		if r.Err != nil {
			return nil, r.Error()
		}
	}
	df := func() sys.Result {
		return e.Runner.Run(ctx, DockerCmd(distro, user, 3*time.Minute, "system", "df", "--format", "{{json .}}"))
	}
	r := df()
	if r.Err != nil && distro != "" && strings.Contains(r.Stderr+r.Stdout, "permission denied") {
		e.Report.Warn("docker trong WSL từ chối quyền, thử lại bằng root", "distro", distro, "error", r.Error())
		user = "root"
		r = df()
	}
	if r.Err != nil {
		return nil, r.Error()
	}
	usage, err := ParseDF(r.Stdout)
	if err != nil {
		return nil, err
	}
	daemon := ""
	if info := e.Runner.Run(ctx, DockerCmd(distro, user, time.Minute, "info", "--format", "{{.ID}}")); info.Err != nil {
		e.Report.Warn("không đọc được ID docker daemon", "error", info.Error())
	} else {
		daemon = strings.TrimSpace(info.Stdout)
	}
	where, label := "host", "máy này"
	if distro != "" {
		where, label = "wsl:"+distro, "WSL "+distro
	}
	var out []Item
	var missing []error
	for _, k := range dockerItems {
		u, ok := usage[k.dfType]
		if !ok {
			missing = append(missing, fmt.Errorf("docker system df thiếu dòng %q", k.dfType))
			continue
		}
		if u.Reclaimable < 1e6 {
			continue
		}
		out = append(out, Item{
			ID: k.id + "@" + where, Title: k.title + " (" + label + ")", Section: Smart,
			Commands: []string{"docker " + strings.Join(k.args, " ")},
			Size:     u.Reclaimable, Safety: k.safety, Note: k.note, Order: k.order,
			Action: Action{Kind: ActDocker, Argv: k.args, Distro: distro, User: user},
			daemon: daemon,
		})
	}
	return out, errors.Join(missing...)
}
