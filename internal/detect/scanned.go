package detect

import (
	"context"
	"sync"

	"disksweep/internal/scan"
)

// Scanned hands the detectors the sizes the folder walk measures anyway, so
// that no folder is walked twice (which made the walk three times slower).
type Scanned struct {
	mu    sync.Locker // guards the trees against changes after a cleanup
	roots []string
	ready []chan struct{}
	once  []sync.Once
	trees []*scan.Node
}

// NewScanned prepares for one walk of roots.
func NewScanned(roots []string, mu sync.Locker) *Scanned {
	s := &Scanned{mu: mu, roots: roots, once: make([]sync.Once, len(roots)), trees: make([]*scan.Node, len(roots))}
	for range roots {
		s.ready = append(s.ready, make(chan struct{}))
	}
	return s
}

// Set publishes the tree of root i (nil: it could not be walked). Only the first call counts.
func (s *Scanned) Set(i int, tree *scan.Node) {
	s.once[i].Do(func() {
		s.trees[i] = tree
		close(s.ready[i])
	})
}

// Close releases whoever still waits for a root that never finished.
func (s *Scanned) Close() {
	for i := range s.roots {
		s.Set(i, nil)
	}
}

// Size waits for the root holding path and returns what the walk found there;
// false when the walk does not cover path.
func (s *Scanned) Size(ctx context.Context, path string) (int64, scan.Flags, bool) {
	for i, root := range s.roots {
		if !Within(path, []string{root}) {
			continue
		}
		select {
		case <-s.ready[i]:
		case <-ctx.Done():
			return 0, 0, false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.trees[i] == nil {
			return 0, 0, false
		}
		if n := scan.Find(s.trees[i], path); n != nil {
			return n.Size, n.Flags, true
		}
		return 0, 0, false
	}
	return 0, 0, false
}
