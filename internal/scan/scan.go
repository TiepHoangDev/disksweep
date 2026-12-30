// Package scan walks directory trees in parallel without ever following links.
package scan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"disksweep/internal/sys"
)

// Flags describe what a directory directly contains; some propagate to parents.
type Flags uint16

const (
	HasGit  Flags = 1 << iota // propagates
	HasVHDX                   // propagates
	HasCargo
	HasCsproj
	HasPyvenv
	HasPackageJSON
	HasHub
	// Virtual marks a row that stands for no folder on disk.
	Virtual
	propagated = HasGit | HasVHDX
)

// Node is one directory.
type Node struct {
	Name     string // full path for a root
	Parent   *Node
	Children []*Node
	Size     int64 // recursive after Scan returns
	Files    int64
	Newest   time.Time // newest change, node_modules excluded
	Flags    Flags
	Big      []File // own files of at least BigFile; smaller ones are only counted
}

// BigFile is the size from which a file is remembered individually.
const BigFile = 50 << 20

// File is one big file of a directory.
type File struct {
	Name    string
	Size    int64
	ModTime time.Time
}

// Top is the live size of one direct child folder of a root.
type Top struct {
	Name  string
	Bytes atomic.Int64
}

// Path rebuilds the full path.
func (n *Node) Path() string {
	if n.Parent == nil {
		return n.Name
	}
	return filepath.Join(n.Parent.Path(), n.Name)
}

// Progress is updated live and can be read from another goroutine.
type Progress struct {
	Files, Bytes atomic.Int64
	current      atomic.Value
	mu           sync.Mutex
	tops         []*Top
}

// Tops returns the direct child folders of the root met so far.
func (p *Progress) Tops() []*Top {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*Top(nil), p.tops...)
}

func (p *Progress) addTop(name string) *Top {
	t := &Top{Name: name}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tops = append(p.tops, t)
	return t
}

// Current is the directory being read.
func (p *Progress) Current() string {
	s, _ := p.current.Load().(string)
	return s
}

const maxSamples = 20

// Stats collects the errors met while walking.
type Stats struct {
	mu            sync.Mutex
	PermDenied    int
	PermSamples   []string
	OtherErrors   int
	OtherSamples  []string
	SkippedLinks  atomic.Int64
	SkippedMounts atomic.Int64
}

func (s *Stats) add(path string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if errors.Is(err, fs.ErrPermission) {
		s.PermDenied++
		if len(s.PermSamples) < maxSamples {
			s.PermSamples = append(s.PermSamples, path)
		}
		return
	}
	s.OtherErrors++
	if len(s.OtherSamples) < maxSamples {
		s.OtherSamples = append(s.OtherSamples, fmt.Sprintf("%s: %v", path, err))
	}
}

// Walker scans trees. OnPanic receives panics of walker goroutines.
type Walker struct {
	Progress *Progress
	Stats    *Stats
	OnPanic  func(where string, v any, stack []byte)
	Workers  int // size of the pool shared by all scans of this walker

	once sync.Once
	sem  chan struct{}
}

// DefaultWorkers is the pool size picked by measuring 2, 4 and 8 per CPU.
func DefaultWorkers() int { return 4 * runtime.NumCPU() }

type walk struct {
	w      *Walker
	p      *Progress
	ctx    context.Context
	wg     sync.WaitGroup
	dev    uint64
	useDev bool
}

// Scan returns the tree below root. On cancellation the partial tree is returned with the error.
// Concurrent calls share the pool.
func (w *Walker) Scan(ctx context.Context, root string) (*Node, error) {
	return w.ScanWith(ctx, root, nil)
}

// ScanWith is Scan with a progress of its own (nil: the walker's).
func (w *Walker) ScanWith(ctx context.Context, root string, p *Progress) (*Node, error) {
	w.once.Do(func() {
		if w.Workers <= 0 {
			w.Workers = DefaultWorkers()
		}
		w.sem = make(chan struct{}, w.Workers)
		if w.Progress == nil {
			w.Progress = &Progress{}
		}
		if w.Stats == nil {
			w.Stats = &Stats{}
		}
	})
	fi, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("không đọc được %s: %w", root, err)
	}
	if sys.IsLink(fi.Mode()) || !fi.IsDir() {
		return nil, fmt.Errorf("%s không phải thư mục thật (link hoặc tệp), không quét", root)
	}
	if p == nil {
		p = w.Progress
	}
	wk := &walk{w: w, p: p, ctx: ctx}
	wk.dev, wk.useDev = sys.DeviceID(fi)
	n := &Node{Name: root, Newest: fi.ModTime()}
	wk.dir(n, root, nil)
	wk.wg.Wait()
	Aggregate(n)
	return n, ctx.Err()
}

func skipLinux(path string) bool {
	switch path {
	case "/proc", "/sys", "/dev", "/run":
		return true
	}
	// WSL drvfs mounts of Windows drives.
	rest, ok := strings.CutPrefix(path, "/mnt/")
	return ok && len(rest) == 1
}

func (wk *walk) dir(n *Node, path string, top *Top) {
	if wk.ctx.Err() != nil {
		return
	}
	w := wk.w
	wk.p.current.Store(path)
	entries, err := readDir(path)
	if err != nil {
		w.Stats.add(path, err) // entries read before the failure are still used
	}
	var size, files int64
	for _, e := range entries {
		name := e.Name()
		full := filepath.Join(path, name)
		if sys.IsLink(e.Type()) {
			w.Stats.SkippedLinks.Add(1)
			continue
		}
		info, err := e.Info()
		if err != nil {
			w.Stats.add(full, err)
			continue
		}
		if sys.IsLink(info.Mode()) {
			w.Stats.SkippedLinks.Add(1)
			continue
		}
		if name != "node_modules" && info.ModTime().After(n.Newest) {
			n.Newest = info.ModTime()
		}
		n.Flags |= EntryFlags(name, info.IsDir())
		if info.IsDir() {
			if runtime.GOOS == "linux" && skipLinux(full) {
				w.Stats.SkippedMounts.Add(1)
				continue
			}
			if dev, ok := sys.DeviceID(info); ok && wk.useDev && dev != wk.dev {
				w.Stats.SkippedMounts.Add(1)
				continue
			}
			c := &Node{Name: name, Parent: n, Newest: info.ModTime()}
			n.Children = append(n.Children, c)
			t := top
			if n.Parent == nil {
				t = wk.p.addTop(name)
			}
			wk.spawn(c, full, t)
			continue
		}
		s := sys.AllocatedSize(full, info)
		if s >= BigFile {
			n.Big = append(n.Big, File{Name: name, Size: s, ModTime: info.ModTime()})
		}
		size += s
		files++
	}
	// Only this goroutine writes the node's own fields; children write their own.
	n.Size, n.Files = size, files
	wk.p.Files.Add(files)
	wk.p.Bytes.Add(size)
	if top != nil {
		top.Bytes.Add(size)
	}
}

// readDir is os.ReadDir without the sort, which nothing here needs.
func readDir(path string) ([]os.DirEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	entries, err := f.ReadDir(-1)
	if cerr := f.Close(); cerr != nil && err == nil {
		err = cerr
	}
	return entries, err
}

// spawn runs the child in a new goroutine when a slot is free, else inline.
func (wk *walk) spawn(c *Node, path string, top *Top) {
	select {
	case wk.w.sem <- struct{}{}:
		wk.wg.Add(1)
		go func() {
			defer wk.wg.Done()
			defer func() { <-wk.w.sem }()
			defer func() {
				if v := recover(); v != nil {
					wk.w.Stats.add(path, fmt.Errorf("panic: %v", v))
					if wk.w.OnPanic != nil {
						wk.w.OnPanic("scan "+path, v, debug.Stack())
					}
				}
			}()
			wk.dir(c, path, top)
		}()
	default:
		wk.dir(c, path, top)
	}
}

// EntryFlags is what an entry of that name says about the folder holding it.
func EntryFlags(name string, isDir bool) Flags {
	if strings.EqualFold(name, ".git") {
		return HasGit
	}
	if isDir {
		if strings.EqualFold(name, "hub") {
			return HasHub
		}
		return 0
	}
	switch lower := strings.ToLower(name); {
	case lower == "cargo.toml":
		return HasCargo
	case lower == "pyvenv.cfg":
		return HasPyvenv
	case lower == "package.json":
		return HasPackageJSON
	case strings.HasSuffix(lower, ".csproj"):
		return HasCsproj
	case strings.HasSuffix(lower, ".vhdx"):
		return HasVHDX
	}
	return 0
}

// Aggregate adds every folder's children to it, once, bottom up.
func Aggregate(n *Node) {
	for _, c := range n.Children {
		Aggregate(c)
		n.Size += c.Size
		n.Files += c.Files
		n.Flags |= c.Flags & propagated
		if c.Name != "node_modules" && c.Newest.After(n.Newest) {
			n.Newest = c.Newest
		}
	}
}

// Find returns the node of path inside the tree, or nil.
func Find(root *Node, path string) *Node {
	rel, err := filepath.Rel(root.Name, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}
	if rel == "." {
		return root
	}
	n := root
next:
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		for _, c := range n.Children {
			if c.Name == part || (runtime.GOOS == "windows" && strings.EqualFold(c.Name, part)) {
				n = c
				continue next
			}
		}
		return nil
	}
	return n
}
