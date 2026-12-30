//go:build windows

package sys

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// FixedDrives returns every local fixed drive root, e.g. `C:\`.
func FixedDrives() ([]string, error) {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil, fmt.Errorf("GetLogicalDrives: %w", err)
	}
	var out []string
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, err := windows.UTF16PtrFromString(root)
		if err != nil {
			return nil, err
		}
		if windows.GetDriveType(p) == windows.DRIVE_FIXED {
			out = append(out, root)
		}
	}
	return out, nil
}

// FreeSpace returns free and total bytes of the volume holding path.
func FreeSpace(path string) (free, total int64, err error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	var avail, tot, all uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &tot, &all); err != nil {
		return 0, 0, fmt.Errorf("GetDiskFreeSpaceEx %s: %w", path, err)
	}
	return int64(all), int64(tot), nil
}

// UserID returns the current user's SID.
func UserID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("GetTokenUser: %w", err)
	}
	return u.User.Sid.String(), nil
}

// IsElevated reports whether the process runs as administrator.
func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// OSVersion describes the running Windows.
func OSVersion() string {
	v := windows.RtlGetVersion()
	return fmt.Sprintf("Windows %d.%d build %d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
}

// WSLDistros reads the registered distributions of the current user.
func WSLDistros() ([]Distro, error) {
	const base = `Software\Microsoft\Windows\CurrentVersion\Lxss`
	k, err := registry.OpenKey(registry.CURRENT_USER, base, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("mở registry HKCU\\%s: %w", base, err)
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, fmt.Errorf("đọc registry HKCU\\%s: %w", base, err)
	}
	var out []Distro
	var errs []error
	for _, n := range names {
		sk, err := registry.OpenKey(registry.CURRENT_USER, base+`\`+n, registry.QUERY_VALUE)
		if err != nil {
			errs = append(errs, fmt.Errorf("mở khoá WSL %s: %w", n, err))
			continue
		}
		name, _, e1 := sk.GetStringValue("DistributionName")
		bp, _, e2 := sk.GetStringValue("BasePath")
		vhd, _, _ := sk.GetStringValue("VhdFileName") // optional
		ver, _, e3 := sk.GetIntegerValue("Version")
		sk.Close()
		if e1 != nil || e2 != nil {
			errs = append(errs, fmt.Errorf("khoá WSL %s thiếu DistributionName/BasePath: %v %v", n, e1, e2))
			continue
		}
		if e3 != nil {
			ver = 2
		}
		if vhd == "" {
			vhd = "ext4.vhdx"
		}
		out = append(out, Distro{Name: name, BasePath: strings.TrimPrefix(bp, `\\?\`), VHDFile: vhd, Version: ver})
	}
	return out, errors.Join(errs...)
}

func attributes(info fs.FileInfo) uint32 {
	if d, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes
	}
	return 0
}

var procGetCompressedFileSize = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetCompressedFileSizeW")

// AllocatedSize is the space a file really takes: sparse and compressed files
// can be much smaller on disk than their length.
func AllocatedSize(path string, info fs.FileInfo) int64 {
	if attributes(info)&(windows.FILE_ATTRIBUTE_SPARSE_FILE|windows.FILE_ATTRIBUTE_COMPRESSED) == 0 {
		return info.Size()
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return info.Size()
	}
	var high uint32
	low, _, callErr := procGetCompressedFileSize.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&high)))
	if uint32(low) == 0xFFFFFFFF && callErr != windows.ERROR_SUCCESS {
		return info.Size() // best effort: the logical size is the upper bound
	}
	return int64(high)<<32 | int64(uint32(low))
}

// IsSparse reports the sparse attribute (what `fsutil sparse queryflag` shows).
func IsSparse(path string) (bool, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	a, err := windows.GetFileAttributes(p)
	if err != nil {
		return false, fmt.Errorf("GetFileAttributes %s: %w", path, err)
	}
	return a&windows.FILE_ATTRIBUTE_SPARSE_FILE != 0, nil
}

// DeviceID is only meaningful on Linux.
func DeviceID(fs.FileInfo) (uint64, bool) { return 0, false }

// OwnedByMe is only checked on Linux; %TEMP% is already per user.
func OwnedByMe(fs.FileInfo) bool { return true }

// IsInUse reports errors caused by another process holding the file.
func IsInUse(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) ||
		errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

// UTF8Console makes the console show Vietnamese instead of boxes.
func UTF8Console() error {
	if err := windows.SetConsoleOutputCP(65001); err != nil {
		return fmt.Errorf("SetConsoleOutputCP: %w", err)
	}
	return nil
}
