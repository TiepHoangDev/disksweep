package sys

import (
	"fmt"
	"io/fs"
)

// IsLink reports symlinks, junctions and other reparse points. They are never followed.
func IsLink(m fs.FileMode) bool { return m&(fs.ModeSymlink|fs.ModeIrregular) != 0 }

// Distro is a registered WSL distribution.
type Distro struct {
	Name     string
	BasePath string
	VHDFile  string
	Version  uint64
}

// HumanSize formats bytes with 1024-based units (same as Windows Explorer).
func HumanSize(n int64) string {
	if n < 0 {
		return "-" + HumanSize(-n)
	}
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	v, i := float64(n)/1024, 0
	for v >= 1024 && i < 3 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", v, []string{"KB", "MB", "GB", "TB"}[i])
}
