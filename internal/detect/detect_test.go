package detect

import (
	"context"
	"path/filepath"
	"runtime"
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

	got := map[string]Safety{}
	p := &protect.Protector{OS: runtime.GOOS}
	for _, it := range Patterns([]*scan.Node{root}, nil, p, now) {
		got[filepath.ToSlash(it.ID[len("dir:")+len(root.Name)+1:])] = it.Safety
	}
	if len(got) != 4 || got[".venv"] != Redownload || got["hf-cache"] != DataLoss {
		t.Fatal(got)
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
