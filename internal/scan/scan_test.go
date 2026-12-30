package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"disksweep/internal/sys"
)

// tree builds a node whose size is own plus its children.
func tree(name string, own int64, children ...*Node) *Node {
	n := &Node{Name: name, Size: own, Children: children}
	for _, c := range children {
		c.Parent = n
		n.Size += c.Size
	}
	return n
}

func names(nodes []*Node) (out []string) {
	for _, n := range nodes {
		out = append(out, filepath.ToSlash(n.Path()))
	}
	return
}

func TestBigFolders(t *testing.T) {
	root := tree("/r", 0,
		// dominant chain: only "deep" is listed, its big sibling stays visible
		tree("work", 0, tree("main", 5, tree("deep", 70)), tree("side", 20)),
		// no dominant child: listed as a whole
		tree("even", 0, tree("a", 30), tree("b", 30)),
		tree("small", 4),
		tree("home", 0, tree("x", 40), tree("y", 40)),
	)
	got := names(BigFolders([]*Node{root}, 10, 10, func(p string) bool { return filepath.Base(p) == "home" }))
	want := []string{"/r/work/main/deep", "/r/even", "/r/home/x", "/r/home/y", "/r/work/side"}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	if got := BigFolders([]*Node{root}, 10, 2, nil); len(got) != 2 {
		t.Fatal("top ignored", names(got))
	}
}

func TestScanSizesAndFlags(t *testing.T) {
	dir := t.TempDir()
	for name, size := range map[string]int{"a/b/f": 100, "a/.git/x": 10, "c/g": 1} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Sizes are what the files take on disk, which depends on the filesystem.
	disk := func(name string) int64 {
		p := filepath.Join(dir, filepath.FromSlash(name))
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return sys.AllocatedSize(p, fi)
	}
	inA := disk("a/b/f") + disk("a/.git/x")
	w := &Walker{}
	n, err := w.Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	a := Find(n, filepath.Join(dir, "a"))
	if n.Size != inA+disk("c/g") || n.Files != 3 || a == nil || a.Size != inA || a.Flags&HasGit == 0 {
		t.Fatal(n.Size, n.Files, a)
	}
}

func TestOld(t *testing.T) {
	dir := t.TempDir()
	past := time.Now().Add(-30 * 24 * time.Hour)
	for _, name := range []string{"sub/old", "sub/new", "gone/old"} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if filepath.Base(p) == "old" {
			if err := os.Chtimes(p, past, past); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Chtimes(filepath.Join(dir, "gone"), past, past); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().Add(-7 * 24 * time.Hour)
	files, dirs, err := Old(context.Background(), dir, cutoff, false, &Stats{})
	if err != nil || len(files) != 2 || len(dirs) != 1 {
		t.Fatal(files, dirs, err)
	}
	// Whole entries: "sub" has a new file, so only "gone" qualifies.
	files, _, err = Old(context.Background(), dir, cutoff, true, &Stats{})
	if err != nil || len(files) != 1 || filepath.Base(files[0].Path) != "gone" {
		t.Fatal(files, err)
	}
}
