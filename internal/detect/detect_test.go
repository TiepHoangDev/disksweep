package detect

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"disksweep/internal/protect"
	"disksweep/internal/scan"
)

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{
		"236.7GB": 236700000000, "162.8GB (68%)": 162800000000, "0B": 0, "0B (0%)": 0, "1.5kB": 1500, "12MB": 12000000, "2TB": 2e12,
	} {
		got, err := ParseSize(in)
		if err != nil || got != want {
			t.Errorf("%q: %d %v, want %d", in, got, err, want)
		}
	}
	if _, err := ParseSize("abc"); err == nil {
		t.Error("want error")
	}
}

func TestParseDF(t *testing.T) {
	out := `WARNING: something
{"Active":"2","Reclaimable":"10GB (50%)","Size":"20GB","TotalCount":"5","Type":"Images"}
{"Active":"0","Reclaimable":"162.8GB","Size":"236.7GB","TotalCount":"900","Type":"Build Cache"}
`
	u, err := ParseDF(out)
	if err != nil || u["Images"].Reclaimable != 10e9 || u["Build Cache"].Size != 236700000000 {
		t.Fatal(u, err)
	}
	if _, err := ParseDF("Cannot connect to the Docker daemon"); err == nil {
		t.Error("want error")
	}
}

func TestParseJournalUsage(t *testing.T) {
	n, err := parseJournalUsage("Archived and active journals take up 1.5G in the file system.")
	if err != nil || n != 3<<29 {
		t.Fatal(n, err)
	}
}

func TestPatterns(t *testing.T) {
	const big = 300 << 20
	now := time.Now()
	old := now.Add(-60 * 24 * time.Hour)
	root := &scan.Node{Name: t.TempDir(), Size: 10 * big}
	add := func(parent *scan.Node, name string, flags scan.Flags, mod time.Time) *scan.Node {
		n := &scan.Node{Name: name, Parent: parent, Size: big, Flags: flags, Newest: mod}
		parent.Children = append(parent.Children, n)
		return n
	}
	stale := add(root, "stale", scan.HasPackageJSON, old)
	add(add(stale, "node_modules", 0, old), "node_modules", 0, old)
	add(add(root, "fresh", scan.HasPackageJSON, now), "node_modules", 0, old)
	add(root, ".venv", scan.HasPyvenv, now)
	add(root, "hf-cache", scan.HasGit, now)
	add(add(root, "rs", scan.HasCargo, now), "target", 0, now)
	add(add(root, "norust", 0, now), "target", 0, now)
	// A venv follows its project like node_modules: edited last week -> kept.
	add(add(root, "freshpy", 0, now.Add(-7*24*time.Hour)), ".venv", scan.HasPyvenv, old)
	add(add(root, "oldpy", 0, old), "venv", scan.HasPyvenv, old)
	add(root, ".next", scan.HasGit, now)

	got := map[string]Safety{}
	p := &protect.Protector{OS: runtime.GOOS}
	for _, it := range Patterns([]*scan.Node{root}, nil, p, now) {
		got[filepath.ToSlash(it.ID[len("dir:")+len(root.Name)+1:])] = it.Safety
	}
	// A cache's .git is a downloaded checkout (uv): no data loss. Elsewhere it is source.
	if len(got) != 6 || got[".venv"] != Redownload || got["oldpy/venv"] != Redownload ||
		got["hf-cache"] != Redownload || got[".next"] != DataLoss {
		t.Fatal(got)
	}
}

func TestCacheWithGitIsNotDataLoss(t *testing.T) {
	root := &scan.Node{Name: t.TempDir(), Size: 300 << 20}
	n := &scan.Node{Name: "uv-cache", Parent: root, Size: 300 << 20, Flags: scan.HasGit}
	root.Children = []*scan.Node{n}
	it := Patterns([]*scan.Node{root}, nil, &protect.Protector{OS: runtime.GOOS}, time.Now())
	if len(it) != 1 || it[0].Safety != Redownload || strings.Contains(it[0].Note, ".git") {
		t.Fatalf("%+v", it)
	}
}

func TestTreeLabelUsesRealProjectAge(t *testing.T) {
	now := time.Now()
	p := &protect.Protector{OS: runtime.GOOS}
	root := &scan.Node{Name: t.TempDir()}
	label := func(project time.Time, name string, flags scan.Flags) (Safety, string) {
		proj := &scan.Node{Name: "p", Parent: root, Flags: scan.HasPackageJSON, Newest: project}
		n := &scan.Node{Name: name, Parent: proj, Flags: flags}
		s, note, _ := TreeLabel(n, filepath.Join(root.Name, "p", name), nil, p, now)
		return s, note
	}
	s, note := label(now.Add(-2*24*time.Hour), "node_modules", 0)
	if s != Redownload || strings.Contains(note, "không đổi hơn 30 ngày") || !strings.Contains(note, "mới đổi") {
		t.Errorf("fresh project: %v %q", s, note)
	}
	if _, note = label(now.Add(-60*24*time.Hour), "node_modules", 0); !strings.Contains(note, "không đổi hơn 30 ngày") {
		t.Errorf("stale project: %q", note)
	}
	if s, note = label(now, "uv-cache", scan.HasGit); s != Redownload || strings.Contains(note, ".git") {
		t.Errorf("cache with .git: %v %q", s, note)
	}
	if s, _ = label(now, "src", scan.HasGit); s != DataLoss {
		t.Errorf("plain folder with .git: %v", s)
	}
}

// A Big folder matching a pattern is labelled like the tree, even when its project
// is active (Patterns does not propose it then); its ID stays "dir:"+path.
func TestBigItemsLabelPatternsLikeTree(t *testing.T) {
	now := time.Now()
	p := &protect.Protector{OS: runtime.GOOS}
	root := &scan.Node{Name: t.TempDir()}
	add := func(parent *scan.Node, name string, size int64, flags scan.Flags, newest time.Time) *scan.Node {
		n := &scan.Node{Name: name, Parent: parent, Size: size, Flags: flags, Newest: newest}
		parent.Children = append(parent.Children, n)
		for a := parent; a != nil; a = a.Parent {
			a.Size += size
		}
		return n
	}
	recent := now.Add(-2 * 24 * time.Hour)
	web := add(root, "web", 0, scan.HasPackageJSON, recent)
	nm := add(web, "node_modules", 600<<20, 0, recent)
	py := add(root, "py", 0, 0, recent)
	venv := add(py, ".venv", 500<<20, scan.HasPyvenv, recent)
	uv := add(root, "uv-cache", 400<<20, scan.HasGit, now)
	src := add(root, "src", 300<<20, scan.HasGit, now)
	held := add(root, "huggingface", 300<<20, 0, now)
	claimed := []string{filepath.Join(held.Path(), "hub")}

	if got := Patterns([]*scan.Node{root}, claimed, p, now); len(got) != 1 || got[0].Paths[0] != uv.Path() {
		t.Fatalf("only the cache is proposed, active projects are not: %+v", got)
	}
	byPath := map[string]Item{}
	for _, it := range BigItems([]*scan.Node{root}, 100<<20, 0, claimed, p, now) {
		byPath[it.Paths[0]] = it
	}
	known := map[string]Item{claimed[0]: {}}
	for _, c := range []struct {
		n      *scan.Node
		safety Safety
		want   []string
		not    []string
	}{
		{nm, Redownload, []string{"node_modules", "mới đổi trong 30 ngày", "cài lại"}, nil},
		{venv, Redownload, []string{"Python venv", "mới đổi trong 30 ngày"}, nil},
		{uv, Redownload, []string{"tải lại được"}, []string{".git"}},
		{src, DataLoss, []string{"chứa .git"}, nil},
		{held, DataLoss, nil, []string{"tải lại"}},
	} {
		path := c.n.Path()
		it, ok := byPath[path]
		if !ok {
			t.Errorf("%s: not in Big", path)
			continue
		}
		if it.ID != "dir:"+path || it.Protected != "" {
			t.Errorf("%s: ID %q protected %q", path, it.ID, it.Protected)
		}
		if it.Safety != c.safety {
			t.Errorf("%s: safety %v, want %v (%q)", path, it.Safety, c.safety, it.Note)
		}
		for _, w := range c.want {
			if !strings.Contains(it.Note, w) {
				t.Errorf("%s: note %q lacks %q", path, it.Note, w)
			}
		}
		for _, w := range c.not {
			if strings.Contains(it.Note, w) {
				t.Errorf("%s: note %q has %q", path, it.Note, w)
			}
		}
		if s, note, _ := TreeLabel(c.n, path, known, p, now); s != it.Safety || note != it.Note {
			t.Errorf("%s: tree says %v %q, Big says %v %q", path, s, note, it.Safety, it.Note)
		}
	}
}

func TestCompactNoteIsAnUpperBound(t *testing.T) {
	note := CompactNote(71<<30, 57<<30)
	if !strings.Contains(note, "tối đa") || !strings.Contains(note, "ít hơn") {
		t.Error(note)
	}
	if c := FstrimCmd("Debian"); !strings.Contains(c.String(), "/sbin") || c.Args[len(c.Args)-3] != "sh" {
		t.Error("fstrim must be found in /sbin:", c.String())
	}
}

func TestHolds(t *testing.T) {
	claimed := []string{"/c/huggingface/hub"}
	if !holds("/c/huggingface", claimed) {
		t.Error("a folder holding a claimed path must not be listed again")
	}
	if holds("/c/huggingface-old", claimed) || holds("/c/huggingface/datasets", claimed) {
		t.Error("siblings are not holders")
	}
}

func TestScannedSize(t *testing.T) {
	root := filepath.Join(t.TempDir(), "r")
	tree := &scan.Node{Name: root}
	tree.Children = []*scan.Node{{Name: "cache", Parent: tree, Size: 42}}
	s := NewScanned([]string{root}, &sync.Mutex{})
	s.Set(0, tree)
	s.Close() // must not replace the tree
	if n, _, ok := s.Size(context.Background(), filepath.Join(root, "cache")); !ok || n != 42 {
		t.Fatal(n, ok)
	}
	for _, p := range []string{filepath.Join(root, "missing"), root + "-other"} {
		if _, _, ok := s.Size(context.Background(), p); ok {
			t.Error("covered:", p)
		}
	}
}
