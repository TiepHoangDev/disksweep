package sys

import (
	"errors"
	"fmt"
	"io/fs"
	"time"
)

// ErrElevationDeclined is returned when the user says no to the UAC prompt.
var ErrElevationDeclined = errors.New("người dùng từ chối cấp quyền admin")

// Process is an elevated child process.
type Process interface {
	// Wait waits up to d (negative: forever) and reports the exit code once it ended.
	Wait(d time.Duration) (code int, ended bool, err error)
	Close() error
}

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
