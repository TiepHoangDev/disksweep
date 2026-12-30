// Package protect is the single place that decides what may never be deleted.
package protect

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"disksweep/internal/sys"
)

// Kind of protection.
type Kind int

const (
	// None: may be deleted.
	None Kind = iota
	// Container: this folder itself may not be deleted, but folders inside it may.
	Container
	// Subtree: neither this path nor anything inside it may be deleted.
	Subtree
)

// Verdict is the answer of Check.
type Verdict struct {
	Kind   Kind
	Reason string
}

// Protected reports whether deleting is refused.
func (v Verdict) Protected() bool { return v.Kind != None }

// Protector holds the machine facts the rules depend on.
type Protector struct {
	OS       string // "windows" or "linux"
	Home     string
	WSLBases []string
	Extra    []string // e.g. the report folder
}

const (
	wslNote    = `dùng mục "Nén ổ ảo WSL"`
	dockerNote = "dùng mục Docker"
)

// Check is used by both the UI and the executor. For paths that exist on this
// machine it also resolves short names and refuses paths going through links.
func (p *Protector) Check(target string) Verdict {
	v := p.match(target)
	if v.Protected() || p.OS != runtime.GOOS {
		return v
	}
	abs := filepath.Clean(target)
	if _, err := os.Lstat(abs); err != nil {
		return v // does not exist: nothing to resolve
	}
	for dir := filepath.Dir(abs); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		fi, err := os.Lstat(dir)
		if err != nil {
			return Verdict{Subtree, "không kiểm tra được thư mục cha: " + err.Error()}
		}
		if sys.IsLink(fi.Mode()) {
			return Verdict{Subtree, "đường dẫn đi qua symlink/junction: " + dir}
		}
	}
	fi, err := os.Lstat(abs)
	if err != nil || sys.IsLink(fi.Mode()) {
		return v // a link itself is removed as a link
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return Verdict{Subtree, "không chuẩn hoá được đường dẫn: " + err.Error()}
	}
	return p.match(real)
}

// CheckEntry applies the string rules only. The deleter uses it for entries
// below a target that already passed Check, without crossing any link.
func (p *Protector) CheckEntry(target string) Verdict { return p.match(target) }

// norm returns a slash path without trailing slash; lower-cased on Windows.
func (p *Protector) norm(s string) (string, bool) {
	if p.OS != "windows" {
		if !strings.HasPrefix(s, "/") {
			return "", false
		}
		return path.Clean(s), true
	}
	s = strings.ReplaceAll(s, `\`, "/")
	s = strings.TrimPrefix(s, "//?/")
	if len(s) < 2 || s[1] != ':' || strings.Contains(s[2:], ":") || (len(s) > 2 && s[2] != '/') {
		return "", false // relative, UNC, device or alternate-stream path
	}
	rest := path.Clean("/" + s[2:])
	parts := strings.Split(rest, "/")
	for i := range parts {
		parts[i] = strings.TrimRight(parts[i], ". ") // Windows ignores these
	}
	rest = strings.TrimRight(strings.Join(parts, "/"), "/")
	return strings.ToLower(s[:2] + rest), true
}

func inside(child, parent string) bool {
	return strings.HasPrefix(child, strings.TrimRight(parent, "/")+"/")
}

// match applies the static rules (string only, cheap enough for every deleted entry).
func (p *Protector) match(target string) Verdict {
	s, ok := p.norm(target)
	if !ok {
		return Verdict{Subtree, "chỉ chấp nhận đường dẫn tuyệt đối trên ổ đĩa cục bộ"}
	}
	if s == "/" || (p.OS == "windows" && len(s) == 2) {
		return Verdict{Container, "gốc ổ đĩa"}
	}
	seg := strings.Split(s, "/")[1:]
	for _, b := range p.WSLBases {
		if nb, ok := p.norm(b); ok {
			if s == nb || inside(s, nb) {
				return Verdict{Subtree, "thư mục ổ ảo WSL: " + wslNote}
			}
			if inside(nb, s) {
				return Verdict{Container, "chứa ổ ảo WSL: " + wslNote}
			}
		}
	}
	for _, e := range p.Extra {
		if ne, ok := p.norm(e); ok {
			if s == ne || inside(s, ne) {
				return Verdict{Subtree, "thư mục báo cáo của disksweep"}
			}
			if inside(ne, s) {
				return Verdict{Container, "chứa thư mục báo cáo của disksweep"}
			}
		}
	}
	if strings.HasSuffix(strings.ToLower(s), ".vhdx") {
		return Verdict{Subtree, "tệp ổ ảo .vhdx: " + wslNote}
	}
	if p.OS == "windows" {
		first := seg[0]
		switch {
		case first == "windows", strings.HasPrefix(first, "program files"), first == "programdata",
			first == "system volume information", first == "recovery":
			return Verdict{Subtree, "thư mục hệ thống Windows"}
		case strings.HasPrefix(s, "c:") && (first == "boot" || first == "efi" || first == "bootmgr" || first == "bootnxt"):
			return Verdict{Subtree, "tệp khởi động Windows"}
		case first == "$recycle.bin":
			return Verdict{Subtree, `thùng rác: dùng mục "Thùng rác"`}
		}
		switch seg[len(seg)-1] {
		case "pagefile.sys", "hiberfil.sys", "swapfile.sys":
			return Verdict{Subtree, "tệp hệ thống Windows"}
		}
		if seg[0] == "users" {
			switch {
			case len(seg) <= 2:
				return Verdict{Container, "thư mục gốc của người dùng"}
			case len(seg) == 3 && seg[2] == "appdata",
				len(seg) == 4 && seg[2] == "appdata" && (seg[3] == "local" || seg[3] == "roaming" || seg[3] == "locallow"):
				return Verdict{Container, "thư mục AppData"}
			}
		}
	} else {
		first := seg[0]
		switch {
		case first == "usr", first == "bin", first == "sbin", strings.HasPrefix(first, "lib"), first == "etc",
			first == "boot", first == "proc", first == "sys", first == "dev", first == "run", first == "snap":
			return Verdict{Subtree, "thư mục hệ thống Linux"}
		}
		for _, d := range []string{"/var/lib/docker", "/var/lib/containerd"} {
			if s == d || inside(s, d) {
				return Verdict{Subtree, "dữ liệu Docker: " + dockerNote}
			}
			if inside(d, s) {
				return Verdict{Container, "chứa dữ liệu Docker: " + dockerNote}
			}
		}
		if s == "/root" || (seg[0] == "home" && len(seg) <= 2) {
			return Verdict{Container, "thư mục gốc của người dùng"}
		}
	}
	if h, ok := p.norm(p.Home); ok && p.Home != "" {
		if s == h || inside(h, s) {
			return Verdict{Container, "thư mục gốc của người dùng"}
		}
		if p.OS == "windows" && (s == h+"/appdata" || s == h+"/appdata/local" || s == h+"/appdata/roaming") {
			return Verdict{Container, "thư mục AppData"}
		}
	}
	return Verdict{}
}
