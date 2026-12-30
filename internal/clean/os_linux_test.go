package clean

import (
	"os"
	"path/filepath"
	"testing"
)

func makeLink(target, link string) error { return os.Symlink(target, link) }

// lock makes the file undeletable. The deleter repairs a read-only parent it
// owns, so the immutable case needs a non-root user and a read-only grandparent.
func lock(t *testing.T, path string) func() {
	t.Helper()
	t.Skip("tệp bị khoá chỉ kiểm được trên Windows: " + filepath.Base(path))
	return func() {}
}
