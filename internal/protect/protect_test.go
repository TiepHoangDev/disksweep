package protect

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWindowsRules(t *testing.T) {
	p := &Protector{OS: "windows", Home: `C:\Users\AM4`, WSLBases: []string{`D:\WSL\Debian`}, Extra: []string{`E:\tools\disksweep-reports`}}
	cases := map[string]Kind{
		`C:\`: Container, `D:`: Container, `c:/users/am4`: Container, `C:\Users`: Container, `C:\Users\Other`: Container,
		`C:\Users\AM4\AppData`: Container, `C:\Users\AM4\AppData\Local`: Container,
		`C:\Windows`: Subtree, `c:\WINDOWS\System32`: Subtree, `C:\Windows.\x`: Subtree, `\\?\C:\Windows`: Subtree,
		`C:\Program Files (x86)\App`: Subtree, `D:\Program Files`: Subtree, `C:\ProgramData`: Subtree,
		`D:\System Volume Information`: Subtree, `D:\$Recycle.Bin\S-1`: Subtree, `C:\pagefile.sys`: Subtree,
		`D:\WSL\Debian`: Subtree, `D:\WSL\Debian\sub`: Subtree, `D:\WSL`: Container, `D:\vm\disk.VHDX`: Subtree,
		`E:\tools`: Container, `relative\path`: Subtree, `\\server\share`: Subtree, `C:\a\..\Windows`: Subtree,
		`D:\n100-work\hf-cache`: None, `C:\Users\AM4\AppData\Local\Temp\x`: None, `D:\WSL2-old`: None,
		`C:\Boot`: Subtree, `C:\EFI\Microsoft`: Subtree, `c:\bootmgr`: Subtree, `D:\boot`: None,
		`C:\Users\AM4\.cache\huggingface`: None,
	}
	for path, want := range cases {
		if got := p.Check(path); got.Kind != want {
			t.Errorf("%s: got %d (%s), want %d", path, got.Kind, got.Reason, want)
		}
	}
}

func TestLinuxRules(t *testing.T) {
	p := &Protector{OS: "linux", Home: "/home/me"}
	cases := map[string]Kind{
		"/": Container, "/home": Container, "/home/me": Container, "/root": Container, "/var": Container, "/var/lib": Container,
		"/usr": Subtree, "/usr/share/x": Subtree, "/bin": Subtree, "/sbin": Subtree, "/lib64": Subtree, "/etc/x": Subtree,
		"/boot": Subtree, "/proc/1": Subtree, "/sys": Subtree, "/dev": Subtree, "/run/x": Subtree, "/snap": Subtree,
		"/var/lib/docker/overlay2": Subtree, "/var/lib/containerd": Subtree, "rel": Subtree,
		"/home/me/.cache": None, "/var/log/old": None, "/tmp/x": None, "/opt/data": None,
	}
	for path, want := range cases {
		if got := p.Check(path); got.Kind != want {
			t.Errorf("%s: got %d (%s), want %d", path, got.Kind, got.Reason, want)
		}
	}
}

func TestPathThroughLinkRefused(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real", "child")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := makeLink(filepath.Join(dir, "real"), link); err != nil {
		t.Skip("không tạo được link:", err)
	}
	p := &Protector{OS: runtime.GOOS}
	if v := p.Check(filepath.Join(link, "child")); !v.Protected() {
		t.Error("path through a link must be refused")
	}
	if v := p.Check(real); v.Protected() {
		t.Error("real path refused:", v.Reason)
	}
}
