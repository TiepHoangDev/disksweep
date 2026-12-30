//go:build linux

package sys

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// FixedDrives returns the root filesystem.
func FixedDrives() ([]string, error) { return []string{"/"}, nil }

// FreeSpace returns free (available to the user) and total bytes of the filesystem holding path.
func FreeSpace(path string) (free, total int64, err error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return 0, 0, fmt.Errorf("statfs %s: %w", path, err)
	}
	return int64(s.Bavail) * int64(s.Bsize), int64(s.Blocks) * int64(s.Bsize), nil
}

// UserID returns the numeric uid.
func UserID() (string, error) { return strconv.Itoa(os.Getuid()), nil }

// IsElevated reports whether the process runs as root.
func IsElevated() bool { return os.Geteuid() == 0 }

// OSVersion describes the distribution and kernel.
func OSVersion() string {
	name := "Linux"
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
				name = strings.Trim(v, `"`)
			}
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		name += " (kernel " + strings.TrimSpace(string(b)) + ")"
	}
	return name
}

// WSLDistros: none on Linux.
func WSLDistros() ([]Distro, error) { return nil, nil }

// AllocatedSize is the space a file really takes (sparse files count only their blocks).
func AllocatedSize(_ string, info fs.FileInfo) int64 {
	if s, ok := info.Sys().(*syscall.Stat_t); ok {
		return s.Blocks * 512
	}
	return info.Size()
}

// IsSparse is a Windows concept.
func IsSparse(string) (bool, error) { return false, nil }

// DeviceID returns the filesystem id, used to stay on one filesystem.
func DeviceID(info fs.FileInfo) (uint64, bool) {
	if s, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(s.Dev), true
	}
	return 0, false
}

// OwnedByMe reports whether the current user owns the file.
func OwnedByMe(info fs.FileInfo) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Getuid()
}

// IsInUse reports errors caused by another process holding the file.
func IsInUse(err error) bool { return errors.Is(err, syscall.EBUSY) || errors.Is(err, syscall.ETXTBSY) }

// UTF8Console is only needed on Windows.
func UTF8Console() error { return nil }
